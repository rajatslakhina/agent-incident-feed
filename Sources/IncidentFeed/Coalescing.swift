#if DEBUG
import Foundation

/// One redacted, fingerprinted incident, ready for coalescing.
public struct IncidentOccurrence: Sendable, Equatable {
    public let fingerprint: IncidentFingerprint
    public let kind: IncidentKind
    public let site: String
    public let signature: String
    public let attributes: [String: String]
    /// Milliseconds on the feed's monotonic clock.
    public let atMs: UInt64

    public init(fingerprint: IncidentFingerprint, kind: IncidentKind, site: String, signature: String, attributes: [String: String], atMs: UInt64) {
        self.fingerprint = fingerprint
        self.kind = kind
        self.site = site
        self.signature = signature
        self.attributes = attributes
        self.atMs = atMs
    }
}

/// Why an event was emitted.
public enum EmissionReason: String, Sendable, Codable, Equatable {
    /// The first occurrence of a fingerprint in a new window. Sent at once, so the agent hears
    /// about a regression within one report, not one window.
    case opened
    /// The window closed and more occurrences arrived after the first one; `occurrences` counts them.
    case windowClosed = "window_closed"
    /// The coalescer was tracking its maximum number of fingerprints and dropped the least
    /// recently seen one to make room; its pending count is sent rather than lost.
    case evicted
    /// `IncidentPipeline.flush()` closed every open window early.
    case flushed
}

/// What the coalescer decided to send.
public struct IncidentEmission: Sendable, Equatable {
    public let fingerprint: IncidentFingerprint
    public let kind: IncidentKind
    public let site: String
    public let signature: String
    /// The newest occurrence's attributes.
    public let attributes: [String: String]
    /// How many reports this emission accounts for. Every accepted report is counted in exactly
    /// one emission once the feed is flushed (see `OccurrenceAudit`).
    public let occurrences: UInt64
    public let firstSeenMs: UInt64
    public let lastSeenMs: UInt64
    public let reason: EmissionReason

    public init(fingerprint: IncidentFingerprint, kind: IncidentKind, site: String, signature: String, attributes: [String: String], occurrences: UInt64, firstSeenMs: UInt64, lastSeenMs: UInt64, reason: EmissionReason) {
        self.fingerprint = fingerprint
        self.kind = kind
        self.site = site
        self.signature = signature
        self.attributes = attributes
        self.occurrences = occurrences
        self.firstSeenMs = firstSeenMs
        self.lastSeenMs = lastSeenMs
        self.reason = reason
    }
}

/// The coalescing strategy behind an `IncidentPipeline`. Swap it to change the policy (token bucket,
/// exponential back-off); `OccurrenceAudit` checks any implementation keeps the counts honest.
public protocol IncidentCoalescing: Sendable {
    /// Called once per accepted report, in intake order.
    mutating func ingest(_ occurrence: IncidentOccurrence) -> [IncidentEmission]
    /// Closes every window that has expired at `nowMs`.
    mutating func sweep(nowMs: UInt64) -> [IncidentEmission]
    /// Closes every open window now.
    mutating func flushAll() -> [IncidentEmission]
    /// How many fingerprints are being tracked (bounded by the implementation).
    var trackedCount: Int { get }
}

/// Leading-edge, fixed-window coalescing per fingerprint.
///
/// The first report of a fingerprint is emitted at once (`opened`). Repeats inside the next
/// `windowMs` are counted, not sent. When the window closes, one `windowClosed` emission carries
/// the count, if there was any repeat. A storm of 400 identical 503s inside one window therefore
/// costs the agent two events, not 400.
///
/// Memory is bounded: at most `maxTracked` fingerprints are tracked. Making room evicts the least
/// recently seen one (ties broken by fingerprint) and emits its pending count (`evicted`), so the
/// bound never loses a count. Each call is O(`maxTracked` · log `maxTracked`) in the worst case
/// (expired windows are sorted), which is why the bound is small.
///
/// A storm that lasts longer than one window costs two events per window (`opened` and
/// `window_closed`), so a long failure still produces a steady trickle of events.
///
/// Time comes from the caller and is expected to be monotonic. If it goes backwards, elapsed time
/// is treated as zero (no trap, the window simply stays open longer).
public struct WindowCoalescer: IncidentCoalescing {
    public let windowMs: UInt64
    public let maxTracked: Int

    struct Entry: Sendable {
        var latest: IncidentOccurrence
        let openedAtMs: UInt64
        var lastSeenMs: UInt64
        var repeats: UInt64
        var firstRepeatMs: UInt64?
    }

    private var entries: [IncidentFingerprint: Entry] = [:]

    /// `windowMs` is clamped to at least 1 and `maxTracked` to at least 1.
    public init(windowMs: UInt64 = 2_000, maxTracked: Int = 128) {
        self.windowMs = max(1, windowMs)
        self.maxTracked = max(1, maxTracked)
    }

    public var trackedCount: Int { entries.count }

    public mutating func ingest(_ occurrence: IncidentOccurrence) -> [IncidentEmission] {
        var out = sweep(nowMs: occurrence.atMs)
        if var entry = entries[occurrence.fingerprint] {
            entry.repeats = Saturating.add(entry.repeats, 1)
            entry.lastSeenMs = max(entry.lastSeenMs, occurrence.atMs)
            if entry.firstRepeatMs == nil { entry.firstRepeatMs = occurrence.atMs }
            entry.latest = occurrence
            entries[occurrence.fingerprint] = entry
            return out
        }
        if entries.count >= maxTracked, let victim = leastRecentlySeen(),
           let evicted = entries.removeValue(forKey: victim),
           let summary = Self.summary(of: evicted, reason: .evicted) {
            out.append(summary)
        }
        entries[occurrence.fingerprint] = Entry(latest: occurrence, openedAtMs: occurrence.atMs, lastSeenMs: occurrence.atMs, repeats: 0, firstRepeatMs: nil)
        out.append(IncidentEmission(
            fingerprint: occurrence.fingerprint, kind: occurrence.kind, site: occurrence.site,
            signature: occurrence.signature, attributes: occurrence.attributes, occurrences: 1,
            firstSeenMs: occurrence.atMs, lastSeenMs: occurrence.atMs, reason: .opened
        ))
        return out
    }

    public mutating func sweep(nowMs: UInt64) -> [IncidentEmission] {
        let expired = entries
            .filter { Self.elapsed(since: $0.value.openedAtMs, now: nowMs) >= windowMs }
            .sorted { ($0.value.openedAtMs, $0.key) < ($1.value.openedAtMs, $1.key) }
        var out: [IncidentEmission] = []
        for (key, entry) in expired {
            entries[key] = nil
            if let summary = Self.summary(of: entry, reason: .windowClosed) { out.append(summary) }
        }
        return out
    }

    public mutating func flushAll() -> [IncidentEmission] {
        let all = entries.sorted { ($0.value.openedAtMs, $0.key) < ($1.value.openedAtMs, $1.key) }
        entries.removeAll()
        return all.compactMap { Self.summary(of: $0.value, reason: .flushed) }
    }

    /// No emission when there were no repeats: the `opened` emission already counted the first one.
    static func summary(of entry: Entry, reason: EmissionReason) -> IncidentEmission? {
        guard entry.repeats > 0 else { return nil }
        let latest = entry.latest
        return IncidentEmission(
            fingerprint: latest.fingerprint, kind: latest.kind, site: latest.site,
            signature: latest.signature, attributes: latest.attributes, occurrences: entry.repeats,
            firstSeenMs: entry.firstRepeatMs ?? entry.openedAtMs, lastSeenMs: entry.lastSeenMs, reason: reason
        )
    }

    static func elapsed(since start: UInt64, now: UInt64) -> UInt64 {
        now >= start ? now - start : 0
    }

    private func leastRecentlySeen() -> IncidentFingerprint? {
        entries.min { ($0.value.lastSeenMs, $0.key) < ($1.value.lastSeenMs, $1.key) }?.key
    }
}
#endif
