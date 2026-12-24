#if DEBUG
import Foundation

/// Milliseconds on a monotonic clock, starting near zero.
public enum FeedClock {
    /// A clock backed by `ContinuousClock`, which keeps counting while the device sleeps.
    public static func live() -> @Sendable () -> UInt64 {
        let origin = ContinuousClock.now
        return { milliseconds(ContinuousClock.now - origin) }
    }

    /// Whole milliseconds in a duration; 0 for a negative one, `UInt64.max` if it does not fit.
    public static func milliseconds(_ duration: Duration) -> UInt64 {
        let (seconds, attoseconds) = duration.components
        guard seconds >= 0, attoseconds >= 0 else { return 0 }
        let (ms, overflow) = UInt64(seconds).multipliedReportingOverflow(by: 1_000)
        return overflow ? .max : Saturating.add(ms, UInt64(attoseconds / 1_000_000_000_000_000))
    }
}

/// Who drains the intake queue.
public enum FeedDrainMode: Sendable, Equatable {
    /// The first report of a batch schedules one `processPending()` on the actor.
    case automatic
    /// Nothing is scheduled; the host calls `processPending()` or `tick()` from its own loop
    /// (an MCP server's poll, a test). Reports still never block.
    case manual
}

public struct FeedConfiguration: Sendable, Equatable {
    /// Reports waiting to be processed. When full, new reports are refused and counted.
    public let intakeCapacity: Int
    /// Events kept for replay after a reconnect.
    public let logCapacity: Int
    public let redaction: RedactionPolicy
    public let drain: FeedDrainMode

    /// Both capacities are clamped to at least 1.
    public init(intakeCapacity: Int = 512, logCapacity: Int = 256, redaction: RedactionPolicy = .standard, drain: FeedDrainMode = .automatic) {
        self.intakeCapacity = max(1, intakeCapacity)
        self.logCapacity = max(1, logCapacity)
        self.redaction = redaction
        self.drain = drain
    }
}

/// Counters for the feed's own health. An agent should read these before trusting a quiet feed.
public struct FeedStats: Sendable, Equatable {
    public var reportsOffered: UInt64 = 0
    public var reportsDroppedAtIntake: UInt64 = 0
    public var droppedAtIntakeByKind: [IncidentKind: UInt64] = [:]
    /// Reports waiting in the intake queue right now.
    public var pendingInIntake: Int = 0
    /// Reports redacted, fingerprinted and handed to the coalescer.
    public var reportsProcessed: UInt64 = 0
    public var attributeKeysDropped: UInt64 = 0
    public var eventsPublished: UInt64 = 0
    public var eventsEvictedFromLog: UInt64 = 0
    /// Events a slow subscriber's buffer had to drop (it can recover them from the log).
    public var subscriberDrops: UInt64 = 0
    public var activeSubscribers: Int = 0
    public var trackedFingerprints: Int = 0
    public var lastSequence: UInt64 = 0

    public init() {}
}

/// Thread-safe, never-blocking intake. App code reports from any thread (a hang watchdog, a
/// URLSession delegate queue) without awaiting; the actor drains the queue in order.
///
/// The timestamp is taken inside the lock, so timestamps never decrease in queue order (for a
/// monotonic clock), which the coalescer relies on.
final class Intake: @unchecked Sendable {
    struct Item: Sendable {
        let report: IncidentReport
        let atMs: UInt64
    }

    // `@unchecked Sendable` is safe because every stored var below is read and written only
    // while `lock` is held.
    private let lock = NSLock()
    private let capacity: Int
    private let clock: @Sendable () -> UInt64
    private var items: [Item] = []
    private var drainScheduled = false
    private var droppedSinceDrain: UInt64 = 0
    private var offered: UInt64 = 0
    private var dropped: UInt64 = 0
    private var droppedByKind: [IncidentKind: UInt64] = [:]

    /// `capacity` comes from `FeedConfiguration`, which already clamps it to at least 1.
    init(capacity: Int, clock: @escaping @Sendable () -> UInt64) {
        self.capacity = capacity
        self.clock = clock
    }

    /// `accepted` is false when the queue was full. `scheduleDrain` is true for exactly one
    /// accepted report per batch, so a storm schedules one drain, not one per report.
    func offer(_ report: IncidentReport) -> (accepted: Bool, scheduleDrain: Bool) {
        lock.lock()
        defer { lock.unlock() }
        offered = Saturating.add(offered, 1)
        guard items.count < capacity else {
            dropped = Saturating.add(dropped, 1)
            droppedSinceDrain = Saturating.add(droppedSinceDrain, 1)
            droppedByKind[report.kind] = Saturating.add(droppedByKind[report.kind] ?? 0, 1)
            return (false, false)
        }
        items.append(Item(report: report, atMs: clock()))
        guard !drainScheduled else { return (true, false) }
        drainScheduled = true
        return (true, true)
    }

    func drain() -> (items: [Item], droppedSinceLastDrain: UInt64) {
        lock.lock()
        defer { lock.unlock() }
        let out = items
        items.removeAll(keepingCapacity: true)
        drainScheduled = false
        let droppedNow = droppedSinceDrain
        droppedSinceDrain = 0
        return (out, droppedNow)
    }

    func counters() -> (offered: UInt64, dropped: UInt64, byKind: [IncidentKind: UInt64], pending: Int) {
        lock.lock()
        defer { lock.unlock() }
        return (offered, dropped, droppedByKind, items.count)
    }
}

/// What `flush()` returns: the events still in the log and the counters, read together.
public struct FlushSnapshot: Sendable, Equatable {
    public let retainedEvents: [AgentEvent]
    public let reportsProcessed: UInt64
    public let eventsEvictedFromLog: UInt64

    public init(retainedEvents: [AgentEvent], reportsProcessed: UInt64, eventsEvictedFromLog: UInt64) {
        self.retainedEvents = retainedEvents
        self.reportsProcessed = reportsProcessed
        self.eventsEvictedFromLog = eventsEvictedFromLog
    }

    /// `OccurrenceAudit` over the snapshot; false when events were evicted (the record is incomplete).
    public var isBalanced: Bool {
        eventsEvictedFromLog == 0 && OccurrenceAudit.isBalanced(events: retainedEvents, accepted: reportsProcessed)
    }
}

/// A live event stream for one subscriber, plus what it missed while away.
public struct FeedSubscription: Sendable {
    public let id: UUID
    /// Delivered before anything in `events`; together they have no gap and no duplicate, unless
    /// this subscriber's buffer overflowed (a jump in `sequence` shows where).
    public let replay: FeedReplay
    public let events: AsyncStream<AgentEvent>

    /// Public so a transport can be tested against a hand-made subscription.
    public init(id: UUID, replay: FeedReplay, events: AsyncStream<AgentEvent>) {
        self.id = id
        self.replay = replay
        self.events = events
    }
}

/// The pipeline: intake → redaction → fingerprint → coalescing → sequenced log → subscribers.
///
/// Debug builds only. An in-process MCP server (or any transport) subscribes, forwards each
/// `AgentEvent` to the agent, and remembers the last `cursor` it forwarded, so after a reconnect
/// it resumes with `subscribe(after:)` and learns exactly how many events it missed within the same app launch.
public actor IncidentPipeline {
    public nonisolated let epoch: UUID
    public nonisolated let configuration: FeedConfiguration
    private nonisolated let intake: Intake
    private nonisolated let clock: @Sendable () -> UInt64
    /// Runs a scheduled drain. Production uses `Task`; tests inject a recorder.
    private nonisolated let scheduleDrain: @Sendable (@escaping @Sendable () async -> Void) -> Void

    private var coalescer: any IncidentCoalescing
    private var ring: EventRing
    private var subscribers: [UUID: Subscriber] = [:]
    private var pendingIntakeDrops: UInt64 = 0
    private var processed: UInt64 = 0
    private var attributeKeysDropped: UInt64 = 0
    private var published: UInt64 = 0
    private var subscriberDrops: UInt64 = 0

    private struct Subscriber {
        let continuation: AsyncStream<AgentEvent>.Continuation
    }

    /// - Parameter clock: monotonic milliseconds. It is called while the intake lock is held, so it
    ///   must be fast and must never call `report(_:)` (that would deadlock).
    public init(
        configuration: FeedConfiguration = FeedConfiguration(),
        coalescer: any IncidentCoalescing = WindowCoalescer(),
        clock: @escaping @Sendable () -> UInt64 = FeedClock.live(),
        epoch: UUID = UUID()
    ) {
        self.init(configuration: configuration, coalescer: coalescer, clock: clock, epoch: epoch, scheduleDrain: { work in Task { await work() } })
    }

    init(
        configuration: FeedConfiguration,
        coalescer: any IncidentCoalescing,
        clock: @escaping @Sendable () -> UInt64,
        epoch: UUID,
        scheduleDrain: @escaping @Sendable (@escaping @Sendable () async -> Void) -> Void
    ) {
        self.scheduleDrain = scheduleDrain
        self.configuration = configuration
        self.coalescer = coalescer
        self.clock = clock
        self.epoch = epoch
        self.intake = Intake(capacity: configuration.intakeCapacity, clock: clock)
        self.ring = EventRing(capacity: configuration.logCapacity)
    }

    /// Call from any thread, synchronously. Never blocks on the actor and never throws.
    /// Returns false if the intake queue was full and the report was dropped (and counted).
    @discardableResult
    public nonisolated func report(_ report: IncidentReport) -> Bool {
        let (accepted, firstOfBatch) = intake.offer(report)
        if Self.schedulesDrain(firstOfBatch: firstOfBatch, mode: configuration.drain) {
            scheduleDrain { await self.processPending() }
        }
        return accepted
    }

    /// One drain per batch, and none in `.manual` mode.
    static func schedulesDrain(firstOfBatch: Bool, mode: FeedDrainMode) -> Bool {
        firstOfBatch && mode == .automatic
    }

    /// Drains the intake queue now. `report` schedules this on its own; tests and callers that
    /// need to observe the result call it directly.
    public func processPending() {
        let batch = intake.drain()
        pendingIntakeDrops = Saturating.add(pendingIntakeDrops, batch.droppedSinceLastDrain)
        let policy = configuration.redaction
        for item in batch.items {
            let (attributes, droppedKeys) = policy.redact(item.report.attributes)
            attributeKeysDropped = Saturating.add(attributeKeysDropped, UInt64(droppedKeys))
            // The fingerprint uses the sanitized text without the length cap, so two long
            // signatures that differ only past the cap stay two incidents; the event shows the capped copy.
            let identity = IncidentFingerprint.of(
                kind: item.report.kind,
                site: policy.sanitizedUncapped(item.report.site),
                signature: policy.sanitizedUncapped(item.report.signature)
            )
            let site = policy.sanitize(item.report.site)
            let signature = policy.sanitize(item.report.signature)
            let occurrence = IncidentOccurrence(
                fingerprint: identity,
                kind: item.report.kind, site: site, signature: signature,
                attributes: attributes, atMs: item.atMs
            )
            processed = Saturating.add(processed, 1)
            publish(coalescer.ingest(occurrence))
        }
        publish(coalescer.sweep(nowMs: clock()))
    }

    /// Closes expired windows when no new reports arrive. Call it on a timer (the demo uses
    /// 250 ms); without it, a storm's `windowClosed` count waits for the next report.
    public func tick() {
        processPending()
    }

    /// Processes pending reports, then closes every open window. After this,
    /// `OccurrenceAudit.isBalanced(events:accepted:)` holds for the published events.
    /// The returned snapshot is taken in the same actor step, so the events and the count it
    /// holds belong together (no `tick()` can run in between).
    @discardableResult
    public func flush() -> FlushSnapshot {
        processPending()
        publish(coalescer.flushAll())
        return FlushSnapshot(retainedEvents: ring.newest(ring.count), reportsProcessed: processed, eventsEvictedFromLog: ring.evicted)
    }

    /// Subscribes from `cursor` (nil: from the start of what the log retains). The replay and the
    /// registration happen in one actor step with no suspension point between them, so no event
    /// can fall between `replay` and `events` or appear in both.
    ///
    /// `bufferLimit` (clamped to at least 1) bounds how many undelivered events this subscriber
    /// may hold. When it is full the oldest undelivered event is dropped and counted in
    /// `FeedStats.subscriberDrops`; the gap shows as a jump in `sequence`.
    public func subscribe(after cursor: EventCursor?, bufferLimit: Int = 64) -> FeedSubscription {
        let id = UUID()
        let replay = ring.replay(after: cursor, epoch: epoch)
        let (stream, continuation) = AsyncStream<AgentEvent>.makeStream(bufferingPolicy: .bufferingNewest(max(1, bufferLimit)))
        continuation.onTermination = { [weak self] _ in
            guard let feed = self else { return }
            Task { await feed.removeSubscriber(id) }
        }
        subscribers[id] = Subscriber(continuation: continuation)
        return FeedSubscription(id: id, replay: replay, events: stream)
    }

    public func unsubscribe(_ id: UUID) {
        subscribers.removeValue(forKey: id)?.continuation.finish()
    }

    /// The newest events in the log, oldest first. A read-only view for an "inspect" tool.
    public func recentEvents(limit: Int = 20) -> [AgentEvent] {
        ring.newest(limit)
    }

    public func stats() -> FeedStats {
        let intakeCounters = intake.counters()
        var stats = FeedStats()
        stats.reportsOffered = intakeCounters.offered
        stats.reportsDroppedAtIntake = intakeCounters.dropped
        stats.droppedAtIntakeByKind = intakeCounters.byKind
        stats.pendingInIntake = intakeCounters.pending
        stats.reportsProcessed = processed
        stats.attributeKeysDropped = attributeKeysDropped
        stats.eventsPublished = published
        stats.eventsEvictedFromLog = ring.evicted
        stats.subscriberDrops = subscriberDrops
        stats.activeSubscribers = subscribers.count
        stats.trackedFingerprints = coalescer.trackedCount
        stats.lastSequence = ring.lastSequence
        return stats
    }

    private func removeSubscriber(_ id: UUID) {
        subscribers[id] = nil
    }

    private func publish(_ emissions: [IncidentEmission]) {
        for emission in emissions {
            let drops = pendingIntakeDrops
            pendingIntakeDrops = 0
            let event = ring.append { sequence in
                AgentEvent(
                    epoch: epoch, sequence: sequence, kind: emission.kind,
                    fingerprint: emission.fingerprint.hex, site: emission.site,
                    signature: emission.signature, attributes: emission.attributes,
                    occurrences: emission.occurrences, firstSeenMs: emission.firstSeenMs,
                    lastSeenMs: emission.lastSeenMs, reason: emission.reason,
                    intakeDropsSincePreviousEvent: drops
                )
            }
            published = Saturating.add(published, 1)
            for (id, subscriber) in subscribers {
                switch subscriber.continuation.yield(event) {
                case .enqueued:
                    break
                case .dropped:
                    subscriberDrops = Saturating.add(subscriberDrops, 1)
                case .terminated:
                    subscribers[id] = nil
                @unknown default:
                    break
                }
            }
        }
    }
}
#endif
