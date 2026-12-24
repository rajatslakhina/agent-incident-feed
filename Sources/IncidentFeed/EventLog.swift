#if DEBUG
import Foundation

/// The record an agent receives. Its JSON shape (`jsonData()`) is versioned by `schemaVersion`.
public struct AgentEvent: Sendable, Equatable, Codable {
    public static let currentSchemaVersion = 1

    public let schemaVersion: Int
    /// Random per `IncidentPipeline` instance, so a new app launch is a new epoch. Sequence numbers
    /// only mean something inside one epoch.
    public let epoch: UUID
    /// 1, 2, 3 … with no gaps inside an epoch. A jump in the numbers a subscriber sees means it
    /// missed events (its buffer overflowed); it can fill the gap from the log with `subscribe(after:)`.
    public let sequence: UInt64
    public let kind: IncidentKind
    /// `IncidentFingerprint.hex`.
    public let fingerprint: String
    public let site: String
    public let signature: String
    public let attributes: [String: String]
    public let occurrences: UInt64
    public let firstSeenMs: UInt64
    public let lastSeenMs: UInt64
    public let reason: EmissionReason
    /// Reports refused by the full intake queue since the previous event. Non-zero means the
    /// counts in this and later events are lower bounds.
    public let intakeDropsSincePreviousEvent: UInt64

    public init(schemaVersion: Int = AgentEvent.currentSchemaVersion, epoch: UUID, sequence: UInt64, kind: IncidentKind, fingerprint: String, site: String, signature: String, attributes: [String: String], occurrences: UInt64, firstSeenMs: UInt64, lastSeenMs: UInt64, reason: EmissionReason, intakeDropsSincePreviousEvent: UInt64) {
        self.schemaVersion = schemaVersion
        self.epoch = epoch
        self.sequence = sequence
        self.kind = kind
        self.fingerprint = fingerprint
        self.site = site
        self.signature = signature
        self.attributes = attributes
        self.occurrences = occurrences
        self.firstSeenMs = firstSeenMs
        self.lastSeenMs = lastSeenMs
        self.reason = reason
        self.intakeDropsSincePreviousEvent = intakeDropsSincePreviousEvent
    }

    /// Where this event sits, for resuming after it.
    public var cursor: EventCursor { EventCursor(epoch: epoch, sequence: sequence) }

    /// Byte-stable JSON (sorted keys), for an MCP server to put in its event payload.
    public func jsonData() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(self)
    }

    /// Decodes one event and refuses any `schemaVersion` other than `currentSchemaVersion`, so a
    /// consumer never reads a newer shape as if it were this one.
    public static func decode(_ data: Data) throws -> AgentEvent {
        let event = try JSONDecoder().decode(AgentEvent.self, from: data)
        guard event.schemaVersion == currentSchemaVersion else {
            throw AgentEventDecodingError.unsupportedSchemaVersion(event.schemaVersion)
        }
        return event
    }
}

public enum AgentEventDecodingError: Error, Equatable {
    case unsupportedSchemaVersion(Int)
}

/// "I have seen everything up to and including this event."
public struct EventCursor: Sendable, Hashable, Codable {
    public let epoch: UUID
    public let sequence: UInt64

    public init(epoch: UUID, sequence: UInt64) {
        self.epoch = epoch
        self.sequence = sequence
    }
}

/// What a (re)subscribing agent gets before live events start.
public struct FeedReplay: Sendable, Equatable {
    /// Retained events after the cursor, oldest first.
    public let events: [AgentEvent]
    /// Events after the cursor that were already evicted from the log, so the agent knows
    /// exactly how much it cannot recover.
    public let missed: UInt64
    /// The cursor came from another epoch (the app relaunched). `events` is then everything
    /// retained in this epoch, `missed` counts this epoch's evictions, and whatever the old epoch
    /// held after the cursor is gone and cannot be counted.
    public let epochChanged: Bool
    /// The newest sequence number assigned when the subscription was registered (0 if none yet).
    /// The first live event is always `headSequence + 1`, so a transport can check the very first
    /// live event for a gap even when `events` is empty or the cursor came from another launch.
    public let headSequence: UInt64

    public init(events: [AgentEvent], missed: UInt64, epochChanged: Bool, headSequence: UInt64) {
        self.events = events
        self.missed = missed
        self.epochChanged = epochChanged
        self.headSequence = headSequence
    }
}

/// A fixed-capacity ring of the newest events. When full, the oldest is overwritten and counted.
struct EventRing: Sendable {
    let capacity: Int
    private var buffer: [AgentEvent] = []
    /// Index of the oldest element once the buffer is full. Always in `0..<capacity`.
    private var head = 0
    private(set) var lastSequence: UInt64 = 0
    private(set) var evicted: UInt64 = 0

    /// `capacity` is clamped to at least 1, so the modulo below never divides by zero.
    init(capacity: Int) {
        self.capacity = max(1, capacity)
        // Reserve lazily beyond a small start, so a huge capacity cannot trap or allocate up front.
        buffer.reserveCapacity(min(self.capacity, 1_024))
    }

    var count: Int { buffer.count }

    /// Assigns the next sequence number and stores the event. Sequence numbers saturate at
    /// `UInt64.max` (unreachable in a debugging session: one per nanosecond for 584 years).
    mutating func append(_ make: (UInt64) -> AgentEvent) -> AgentEvent {
        lastSequence = Saturating.add(lastSequence, 1)
        let event = make(lastSequence)
        if buffer.count < capacity {
            buffer.append(event)
        } else {
            buffer[head] = event
            head = (head + 1) % capacity
            evicted = Saturating.add(evicted, 1)
        }
        return event
    }

    /// Oldest first.
    var ordered: [AgentEvent] {
        guard buffer.count == capacity else { return buffer }
        return Array(buffer[head...]) + Array(buffer[..<head])
    }

    var oldestRetainedSequence: UInt64? { ordered.first?.sequence }

    func replay(after cursor: EventCursor?, epoch: UUID) -> FeedReplay {
        var after: UInt64 = 0
        var epochChanged = false
        if let cursor {
            if cursor.epoch == epoch {
                after = cursor.sequence
            } else {
                epochChanged = true
            }
        }
        let events = ordered.filter { $0.sequence > after }
        // The first sequence still in the log. The log is only empty before the first append
        // (eviction always leaves the newest event), so the next sequence to be assigned is then 1.
        let oldest = oldestRetainedSequence ?? 1
        // Sequences strictly between `after` and `oldest` were evicted. Written without `after + 1`
        // so a forged cursor at UInt64.max cannot trap.
        let missed: UInt64 = oldest > after ? oldest - after - 1 : 0
        return FeedReplay(events: events, missed: missed, epochChanged: epochChanged, headSequence: lastSequence)
    }

    func newest(_ limit: Int) -> [AgentEvent] {
        Array(ordered.suffix(max(0, limit)))
    }
}

/// Checks the coalescer's one promise: after `flush()`, the occurrences in the published events
/// add up to exactly the number of reports the pipeline processed. Not one lost, not one counted twice.
///
/// It only accepts a complete record: one epoch, sequences 1, 2, 3 … with no gap and no
/// duplicate. Anything else (a replay that missed events, a mix of launches) is not balanced,
/// because a duplicated ×1 event and a missing ×1 event would otherwise cancel out.
public enum OccurrenceAudit {
    public static func isBalanced(events: [AgentEvent], accepted: UInt64) -> Bool {
        guard let epoch = events.first?.epoch else { return accepted == 0 }
        var total: UInt64 = 0
        var expected: UInt64 = 1
        for event in events {
            guard event.epoch == epoch, event.sequence == expected else { return false }
            let (sum, overflow) = total.addingReportingOverflow(event.occurrences)
            if overflow { return false }
            total = sum
            expected = Saturating.add(expected, 1)
        }
        return total == accepted
    }
}
#endif
