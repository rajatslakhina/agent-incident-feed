import Foundation
import XCTest
@testable import IncidentFeed

/// A clock the test moves by hand.
final class ManualClock: @unchecked Sendable {
    // `@unchecked Sendable` is safe: `value` is only touched while `lock` is held.
    private let lock = NSLock()
    private var value: UInt64

    init(_ start: UInt64 = 1_000) { value = start }

    var now: UInt64 {
        lock.lock()
        defer { lock.unlock() }
        return value
    }

    func set(_ ms: UInt64) {
        lock.lock()
        value = ms
        lock.unlock()
    }

    func advance(_ ms: UInt64) {
        lock.lock()
        value += ms
        lock.unlock()
    }

    var closure: @Sendable () -> UInt64 { { [self] in self.now } }
}

func occurrence(_ signature: String = "GET api.example.com/users/{n} 503", kind: IncidentKind = .serverError, at ms: UInt64) -> IncidentOccurrence {
    IncidentOccurrence(
        fingerprint: IncidentFingerprint.of(kind: kind, site: "Loader.fetch", signature: signature),
        kind: kind, site: "Loader.fetch", signature: signature, attributes: [:], atMs: ms
    )
}

func storm(count: Int) -> IncidentReport {
    IncidentReport.serverError(site: "Loader.fetch", method: "GET", url: "https://api.example.com/users/\(count)?token=abc", status: 503)
}

/// Reads up to `count` events from a stream, giving up after `seconds`. Two unstructured tasks race
/// for a once-continuation, so a stream that never yields fails the test instead of hanging it.
func collect(_ stream: AsyncStream<AgentEvent>, count: Int, seconds: Double = 5) async -> [AgentEvent] {
    let box = OnceBox()
    return await withCheckedContinuation { (continuation: CheckedContinuation<[AgentEvent], Never>) in
        box.set(continuation)
        Task {
            var out: [AgentEvent] = []
            for await event in stream {
                out.append(event)
                if out.count >= count { break }
            }
            box.resume(out)
        }
        Task {
            try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
            box.resume([])
        }
    }
}

/// True if the stream finishes within `seconds`, false on timeout. Bounded the same way as `collect`.
func streamEnds(_ stream: AsyncStream<AgentEvent>, seconds: Double = 3) async -> Bool {
    let box = OnceBox()
    let events = await withCheckedContinuation { (continuation: CheckedContinuation<[AgentEvent], Never>) in
        box.set(continuation)
        Task {
            for await _ in stream {}
            box.resume([])
        }
        Task {
            try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
            box.resume([AgentEvent(epoch: UUID(), sequence: 0, kind: .hang, fingerprint: "timeout", site: "", signature: "", attributes: [:], occurrences: 0, firstSeenMs: 0, lastSeenMs: 0, reason: .opened, intakeDropsSincePreviousEvent: 0)])
        }
    }
    return events.isEmpty
}

final class OnceBox: @unchecked Sendable {
    // `@unchecked Sendable` is safe: both vars are only touched while `lock` is held.
    private let lock = NSLock()
    private var continuation: CheckedContinuation<[AgentEvent], Never>?
    private var done = false

    func set(_ continuation: CheckedContinuation<[AgentEvent], Never>) {
        lock.lock()
        self.continuation = continuation
        lock.unlock()
    }

    func resume(_ value: [AgentEvent]) {
        lock.lock()
        let pending = done ? nil : continuation
        done = true
        continuation = nil
        lock.unlock()
        pending?.resume(returning: value)
    }
}

/// A deliberately broken coalescer: it reports the first occurrence and silently forgets every
/// repeat. Used to prove `OccurrenceAudit` catches a lossy implementation.
struct LossyCoalescer: IncidentCoalescing {
    private var seen: Set<IncidentFingerprint> = []
    var trackedCount: Int { seen.count }

    mutating func ingest(_ occurrence: IncidentOccurrence) -> [IncidentEmission] {
        guard seen.insert(occurrence.fingerprint).inserted else { return [] }
        return [IncidentEmission(fingerprint: occurrence.fingerprint, kind: occurrence.kind, site: occurrence.site, signature: occurrence.signature, attributes: occurrence.attributes, occurrences: 1, firstSeenMs: occurrence.atMs, lastSeenMs: occurrence.atMs, reason: .opened)]
    }

    mutating func sweep(nowMs: UInt64) -> [IncidentEmission] { [] }
    mutating func flushAll() -> [IncidentEmission] { [] }
}

/// A deliberately broken coalescer that counts every repeat twice.
struct DoubleCountingCoalescer: IncidentCoalescing {
    var inner = WindowCoalescer(windowMs: 1_000)
    var trackedCount: Int { inner.trackedCount }

    mutating func ingest(_ occurrence: IncidentOccurrence) -> [IncidentEmission] { inner.ingest(occurrence).map(Self.double) }
    mutating func sweep(nowMs: UInt64) -> [IncidentEmission] { inner.sweep(nowMs: nowMs).map(Self.double) }
    mutating func flushAll() -> [IncidentEmission] { inner.flushAll().map(Self.double) }

    static func double(_ e: IncidentEmission) -> IncidentEmission {
        guard e.reason != .opened else { return e }
        return IncidentEmission(fingerprint: e.fingerprint, kind: e.kind, site: e.site, signature: e.signature, attributes: e.attributes, occurrences: e.occurrences * 2, firstSeenMs: e.firstSeenMs, lastSeenMs: e.lastSeenMs, reason: e.reason)
    }
}

/// Records scheduled drains instead of starting tasks, so a test can count them.
final class DrainRecorder: @unchecked Sendable {
    // `@unchecked Sendable` is safe: `work` is only touched while `lock` is held.
    private let lock = NSLock()
    private var work: [@Sendable () async -> Void] = []
    private var total = 0
    private var finished = 0
    private let runImmediately: Bool

    init(runImmediately: Bool = false) { self.runImmediately = runImmediately }

    func record(_ job: @escaping @Sendable () async -> Void) {
        lock.lock()
        total += 1
        if !runImmediately { work.append(job) }
        lock.unlock()
        if runImmediately {
            Task {
                await job()
                self.markFinished()
            }
        }
    }

    private func markFinished() {
        lock.lock()
        finished += 1
        lock.unlock()
    }

    /// Jobs that ran to completion.
    var completed: Int {
        lock.lock()
        defer { lock.unlock() }
        return finished
    }

    var count: Int {
        lock.lock()
        defer { lock.unlock() }
        return total
    }

    func runAll() async {
        for job in takeAll() { await job() }
    }

    private func takeAll() -> [@Sendable () async -> Void] {
        lock.lock()
        defer { lock.unlock() }
        let jobs = work
        work.removeAll()
        return jobs
    }
}

/// The README's transport loop, verbatim except that `forward` records the sequence, `tellAgent`
/// records what it was told, `persist` records the cursor, the loop
/// stops after `stopAfter` forwarded events (a real transport runs until it is cancelled), and
/// `afterFirstSubscribe` runs once between the first subscribe and the first read, so a test can
/// publish a burst while nothing is consuming (a deterministic buffer overflow).
func readmeTransportLoop(_ incidents: IncidentPipeline, from saved: EventCursor?, bufferLimit: Int, stopAfter: Int, afterFirstSubscribe: () async -> Void = {}) async -> (forwarded: [UInt64], resubscribes: Int, told: [String]) {
    var forwarded: [UInt64] = []
    var told: [String] = []
    var persisted: EventCursor? = nil
    defer { _ = persisted }
    var resubscribes = -1
    var cursor = saved
    while true {
        resubscribes += 1
        let subscription = await incidents.subscribe(after: cursor, bufferLimit: bufferLimit)
        if resubscribes == 0 { await afterFirstSubscribe() }
        let replay = subscription.replay
        if replay.missed > 0 || replay.epochChanged {
            told.append("missed \(replay.missed)" + (replay.epochChanged ? ", new launch" : ""))
        }
        var expected = (subscription.replay.events.last?.sequence ?? subscription.replay.headSequence) &+ 1
        for event in subscription.replay.events {
            forwarded.append(event.sequence)
            cursor = event.cursor
            persisted = cursor
        }
        if forwarded.count >= stopAfter {
            await incidents.unsubscribe(subscription.id)
            return (forwarded, resubscribes, told)
        }
        var gap = false
        for await event in subscription.events {
            guard event.sequence == expected else { gap = true; break }
            forwarded.append(event.sequence)
            cursor = event.cursor
            persisted = cursor
            expected &+= 1
            if forwarded.count >= stopAfter { break }
        }
        await incidents.unsubscribe(subscription.id)
        if !gap { return (forwarded, resubscribes, told) }
    }
}

/// Runs `operation`, giving up after `seconds`: two unstructured tasks race for a once-continuation,
/// so an operation that never finishes fails the test instead of hanging the run.
func bounded<T: Sendable>(seconds: Double = 5, _ operation: @escaping @Sendable () async -> T) async -> T? {
    let box = GenericOnceBox<T?>()
    return await withCheckedContinuation { (continuation: CheckedContinuation<T?, Never>) in
        box.set(continuation)
        Task { box.resume(await operation()) }
        Task {
            try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
            box.resume(nil)
        }
    }
}

final class GenericOnceBox<T: Sendable>: @unchecked Sendable {
    // `@unchecked Sendable` is safe: both vars are only touched while `lock` is held.
    private let lock = NSLock()
    private var continuation: CheckedContinuation<T, Never>?
    private var done = false

    func set(_ continuation: CheckedContinuation<T, Never>) {
        lock.lock()
        self.continuation = continuation
        lock.unlock()
    }

    func resume(_ value: T) {
        lock.lock()
        let pending = done ? nil : continuation
        done = true
        continuation = nil
        lock.unlock()
        pending?.resume(returning: value)
    }
}
