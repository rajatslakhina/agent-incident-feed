import Foundation
import XCTest
@testable import IncidentFeed

final class WindowCoalescerTests: XCTestCase {
    func testStormInOneWindowCostsTwoEmissions() {
        var coalescer = WindowCoalescer(windowMs: 1_000)
        var out: [IncidentEmission] = []
        for i in 0..<400 { out += coalescer.ingest(occurrence(at: 10 + UInt64(i))) }
        XCTAssertEqual(out.count, 1)
        guard out.count == 1 else { return }
        XCTAssertEqual(out[0].reason, .opened)
        XCTAssertEqual(out[0].occurrences, 1)
        let closed = coalescer.sweep(nowMs: 1_010)
        XCTAssertEqual(closed.count, 1)
        guard closed.count == 1 else { return }
        XCTAssertEqual(closed[0].reason, .windowClosed)
        XCTAssertEqual(closed[0].occurrences, 399)
        XCTAssertEqual(closed[0].firstSeenMs, 11)
        XCTAssertEqual(closed[0].lastSeenMs, 409)
        XCTAssertEqual(coalescer.trackedCount, 0)
    }

    /// Pins the stated limit: a storm longer than one window costs two events per window.
    func testASustainedStormCostsTwoEventsPerWindow() {
        var coalescer = WindowCoalescer(windowMs: 2_000)
        var events: [IncidentEmission] = []
        for step in 0..<100 { events += coalescer.ingest(occurrence(at: UInt64(step) * 100)) } // 10 s, every 100 ms
        events += coalescer.flushAll()
        XCTAssertEqual(events.count, 10, "5 windows: 5 opened + 5 window_closed/flushed")
        XCTAssertEqual(events.reduce(0) { $0 + $1.occurrences }, 100)
    }

    func testTheSummaryCarriesTheNewestAttributes() {
        var coalescer = WindowCoalescer(windowMs: 100)
        for (ms, at) in [("10", UInt64(0)), ("20", 1), ("30", 2)] {
            let o = occurrence(at: at)
            _ = coalescer.ingest(IncidentOccurrence(fingerprint: o.fingerprint, kind: o.kind, site: o.site, signature: o.signature, attributes: ["durationMs": ms], atMs: at))
        }
        XCTAssertEqual(coalescer.sweep(nowMs: 100).first?.attributes, ["durationMs": "30"])
    }

    func testWindowBoundaryIsExactlyWindowMs() {
        var coalescer = WindowCoalescer(windowMs: 100)
        _ = coalescer.ingest(occurrence(at: 0))
        XCTAssertTrue(coalescer.ingest(occurrence(at: 99)).isEmpty, "99 ms after opening is still inside the window")
        XCTAssertEqual(coalescer.sweep(nowMs: 99), [], "the window has not closed at 99 ms")
        let atBoundary = coalescer.ingest(occurrence(at: 100))
        XCTAssertEqual(atBoundary.map(\.reason), [.windowClosed, .opened], "at exactly 100 ms the old window closes and a new one opens")
        XCTAssertEqual(atBoundary.first?.occurrences, 1)
    }

    func testNoSummaryWhenThereWasNoRepeat() {
        var coalescer = WindowCoalescer(windowMs: 100)
        _ = coalescer.ingest(occurrence(at: 0))
        XCTAssertEqual(coalescer.sweep(nowMs: 500), [])
        XCTAssertEqual(coalescer.trackedCount, 0, "the expired entry is removed even without a summary")
    }

    func testClockGoingBackwardsDoesNotTrapOrCloseTheWindow() {
        var coalescer = WindowCoalescer(windowMs: 100)
        _ = coalescer.ingest(occurrence(at: 1_000))
        XCTAssertTrue(coalescer.ingest(occurrence(at: 5)).isEmpty)
        XCTAssertEqual(coalescer.sweep(nowMs: 0), [])
        XCTAssertEqual(WindowCoalescer.elapsed(since: 10, now: 3), 0)
        XCTAssertEqual(WindowCoalescer.elapsed(since: 3, now: 10), 7)
        XCTAssertEqual(coalescer.flushAll().first?.lastSeenMs, 1_000, "lastSeen never moves backwards")
    }

    func testEvictionSendsThePendingCountOfTheLeastRecentlySeen() {
        var coalescer = WindowCoalescer(windowMs: 10_000, maxTracked: 2)
        _ = coalescer.ingest(occurrence("A", at: 0))
        _ = coalescer.ingest(occurrence("A", at: 1))
        _ = coalescer.ingest(occurrence("B", at: 2))
        _ = coalescer.ingest(occurrence("B", at: 3))
        _ = coalescer.ingest(occurrence("A", at: 4)) // A is now the most recently seen
        let out = coalescer.ingest(occurrence("C", at: 5))
        XCTAssertEqual(out.map(\.reason), [.evicted, .opened])
        XCTAssertEqual(out.first?.signature, "B")
        XCTAssertEqual(out.first?.occurrences, 1)
        XCTAssertEqual(coalescer.trackedCount, 2)
    }

    func testEvictionWithoutRepeatsEmitsOnlyTheNewOpening() {
        var coalescer = WindowCoalescer(windowMs: 10_000, maxTracked: 1)
        _ = coalescer.ingest(occurrence("A", at: 0))
        let out = coalescer.ingest(occurrence("B", at: 1))
        XCTAssertEqual(out.map(\.reason), [.opened])
        XCTAssertEqual(coalescer.trackedCount, 1)
    }

    func testEvictionTieIsBrokenByFingerprint() {
        var coalescer = WindowCoalescer(windowMs: 10_000, maxTracked: 2)
        _ = coalescer.ingest(occurrence("A", at: 7))
        _ = coalescer.ingest(occurrence("A", at: 7))
        _ = coalescer.ingest(occurrence("B", at: 7))
        _ = coalescer.ingest(occurrence("B", at: 7))
        let a = IncidentFingerprint.of(kind: .serverError, site: "Loader.fetch", signature: "A")
        let b = IncidentFingerprint.of(kind: .serverError, site: "Loader.fetch", signature: "B")
        let out = coalescer.ingest(occurrence("C", at: 7))
        XCTAssertEqual(out.first?.fingerprint, min(a, b))
    }

    func testSweepClosesExpiredWindowsInOpeningOrder() {
        var coalescer = WindowCoalescer(windowMs: 100)
        for (signature, at) in [("B", UInt64(0)), ("A", 5), ("B", 6), ("A", 7)] {
            _ = coalescer.ingest(occurrence(signature, at: at))
        }
        XCTAssertEqual(coalescer.sweep(nowMs: 1_000).map(\.signature), ["B", "A"])
    }

    func testFlushAllClosesEveryWindowInOpeningOrder() {
        var coalescer = WindowCoalescer(windowMs: 10_000)
        for (signature, at) in [("B", UInt64(0)), ("A", 1), ("B", 2), ("A", 3), ("C", 4)] {
            _ = coalescer.ingest(occurrence(signature, at: at))
        }
        let out = coalescer.flushAll()
        XCTAssertEqual(out.map(\.signature), ["B", "A"])
        XCTAssertTrue(out.allSatisfy { $0.reason == .flushed && $0.occurrences == 1 })
        XCTAssertEqual(coalescer.trackedCount, 0)
    }

    /// Pins the stated limit: when distinct fingerprints churn past `maxTracked`, a report can cost
    /// an `evicted` and an `opened` event.
    func testChurnPastTheTrackingCapCostsUpToTwoEventsPerReport() {
        var coalescer = WindowCoalescer(windowMs: 10_000, maxTracked: 1)
        var reasons: [EmissionReason] = []
        for (signature, at) in [("A", UInt64(0)), ("A", 1), ("B", 2), ("B", 3), ("A", 4)] {
            reasons += coalescer.ingest(occurrence(signature, at: at)).map(\.reason)
        }
        XCTAssertEqual(reasons, [.opened, .evicted, .opened, .evicted, .opened])
    }

    func testClamps() {
        let coalescer = WindowCoalescer(windowMs: 0, maxTracked: 0)
        XCTAssertEqual(coalescer.windowMs, 1)
        XCTAssertEqual(coalescer.maxTracked, 1)
        XCTAssertEqual(WindowCoalescer(maxTracked: -3).maxTracked, 1)
    }

    /// The property behind "every report counted exactly once", over a pseudo-random mix of
    /// signatures, times, window closes and evictions.
    func testEveryOccurrenceIsCountedExactlyOnce() {
        var rng: UInt64 = 0x9E37_79B9_7F4A_7C15
        func next() -> UInt64 {
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17
            return rng
        }
        var coalescer = WindowCoalescer(windowMs: 50, maxTracked: 3)
        var total: UInt64 = 0
        var t: UInt64 = 0
        for _ in 0..<5_000 {
            t += next() % 20
            total += coalescer.ingest(occurrence("S\(next() % 6)", at: t)).reduce(0) { $0 + $1.occurrences }
        }
        total += coalescer.flushAll().reduce(0) { $0 + $1.occurrences }
        XCTAssertEqual(total, 5_000)
    }
}

final class EventRingTests: XCTestCase {
    let epoch = UUID(uuidString: "00000000-0000-0000-0000-0000000000AA") ?? UUID()

    func ring(capacity: Int, appending count: Int) -> EventRing {
        var ring = EventRing(capacity: capacity)
        for _ in 0..<count {
            _ = ring.append { sequence in
                AgentEvent(epoch: self.epoch, sequence: sequence, kind: .hang, fingerprint: "f", site: "s", signature: "x", attributes: [:], occurrences: 1, firstSeenMs: 0, lastSeenMs: 0, reason: .opened, intakeDropsSincePreviousEvent: 0)
            }
        }
        return ring
    }

    func testSequencesStartAtOneAndAreContiguous() {
        let r = ring(capacity: 10, appending: 4)
        XCTAssertEqual(r.ordered.map(\.sequence), [1, 2, 3, 4])
        XCTAssertEqual(r.lastSequence, 4)
    }

    func testEvictsOldestWhenFull() {
        let r = ring(capacity: 3, appending: 5)
        XCTAssertEqual(r.ordered.map(\.sequence), [3, 4, 5])
        XCTAssertEqual(r.evicted, 2)
        XCTAssertEqual(r.oldestRetainedSequence, 3)
    }

    func testReplayFromNilCountsEvictions() {
        let replay = ring(capacity: 3, appending: 5).replay(after: nil, epoch: epoch)
        XCTAssertEqual(replay.events.map(\.sequence), [3, 4, 5])
        XCTAssertEqual(replay.missed, 2)
        XCTAssertFalse(replay.epochChanged)
    }

    func testReplayFromACursorInsideTheLog() {
        let replay = ring(capacity: 3, appending: 5).replay(after: EventCursor(epoch: epoch, sequence: 3), epoch: epoch)
        XCTAssertEqual(replay.events.map(\.sequence), [4, 5])
        XCTAssertEqual(replay.missed, 0)
    }

    func testReplayFromTheEventJustBeforeTheOldest() {
        let replay = ring(capacity: 3, appending: 5).replay(after: EventCursor(epoch: epoch, sequence: 2), epoch: epoch)
        XCTAssertEqual(replay.events.map(\.sequence), [3, 4, 5])
        XCTAssertEqual(replay.missed, 0, "nothing after 2 was evicted")
    }

    func testReplayFromAnEvictedCursorCountsExactlyWhatIsGone() {
        let replay = ring(capacity: 3, appending: 9).replay(after: EventCursor(epoch: epoch, sequence: 2), epoch: epoch)
        XCTAssertEqual(replay.events.map(\.sequence), [7, 8, 9])
        XCTAssertEqual(replay.missed, 4, "3, 4, 5 and 6 are gone")
    }

    func testReplayAtTheHeadIsEmpty() {
        let replay = ring(capacity: 3, appending: 5).replay(after: EventCursor(epoch: epoch, sequence: 5), epoch: epoch)
        XCTAssertEqual(replay, FeedReplay(events: [], missed: 0, epochChanged: false, headSequence: 5))
    }

    func testForgedCursorAtMaxDoesNotTrap() {
        let replay = ring(capacity: 3, appending: 5).replay(after: EventCursor(epoch: epoch, sequence: .max), epoch: epoch)
        XCTAssertEqual(replay, FeedReplay(events: [], missed: 0, epochChanged: false, headSequence: 5))
    }

    func testCursorFromAnotherEpochReplaysEverythingAndSaysSo() {
        let replay = ring(capacity: 3, appending: 5).replay(after: EventCursor(epoch: UUID(), sequence: 4), epoch: epoch)
        XCTAssertTrue(replay.epochChanged)
        XCTAssertEqual(replay.headSequence, 5)
        XCTAssertEqual(replay.events.map(\.sequence), [3, 4, 5])
        XCTAssertEqual(replay.missed, 2)
    }

    func testEmptyLog() {
        let replay = ring(capacity: 3, appending: 0).replay(after: nil, epoch: epoch)
        XCTAssertEqual(replay, FeedReplay(events: [], missed: 0, epochChanged: false, headSequence: 0))
    }

    func testCapacityIsClampedToOne() {
        let r = ring(capacity: 0, appending: 3)
        XCTAssertEqual(r.capacity, 1)
        XCTAssertEqual(r.ordered.map(\.sequence), [3])
        XCTAssertEqual(r.evicted, 2)
    }

    func testNewestReturnsTheTailOldestFirst() {
        let r = ring(capacity: 4, appending: 6)
        XCTAssertEqual(r.newest(2).map(\.sequence), [5, 6])
        XCTAssertEqual(r.newest(10).map(\.sequence), [3, 4, 5, 6])
        XCTAssertEqual(r.newest(-1), [])
    }
}

final class AgentEventJSONTests: XCTestCase {
    func testEncodeIsByteStableWithSortedKeys() throws {
        let event = AgentEvent(epoch: UUID(uuidString: "E621E1F8-C36C-495A-93FC-0C247A3E6E5F") ?? UUID(), sequence: 7, kind: .serverError, fingerprint: "00000000000000ab", site: "Loader.fetch", signature: "GET api.example.com/users/{n} 503", attributes: ["status": "503", "method": "GET"], occurrences: 399, firstSeenMs: 11, lastSeenMs: 409, reason: .windowClosed, intakeDropsSincePreviousEvent: 2)
        let json = String(decoding: try event.jsonData(), as: UTF8.self)
        XCTAssertEqual(json, #"{"attributes":{"method":"GET","status":"503"},"epoch":"E621E1F8-C36C-495A-93FC-0C247A3E6E5F","fingerprint":"00000000000000ab","firstSeenMs":11,"intakeDropsSincePreviousEvent":2,"kind":"network.5xx","lastSeenMs":409,"occurrences":399,"reason":"window_closed","schemaVersion":1,"sequence":7,"signature":"GET api.example.com/users/{n} 503","site":"Loader.fetch"}"#)
        XCTAssertEqual(try AgentEvent.decode(Data(json.utf8)), event)
    }

    func testDecodeTheDocumentedShape() throws {
        let json = #"{"schemaVersion":1,"epoch":"E621E1F8-C36C-495A-93FC-0C247A3E6E5F","sequence":1,"kind":"mainActor.blocked","fingerprint":"ff","site":"Feed.render","signature":"layout","attributes":{},"occurrences":1,"firstSeenMs":5,"lastSeenMs":5,"reason":"opened","intakeDropsSincePreviousEvent":0}"#
        let event = try AgentEvent.decode(Data(json.utf8))
        XCTAssertEqual(event.kind, .mainActorBlocked)
        XCTAssertEqual(event.reason, .opened)
        XCTAssertEqual(event.cursor, EventCursor(epoch: event.epoch, sequence: 1))
    }

    func testOtherSchemaVersionsAreRefused() {
        let json = #"{"schemaVersion":99,"epoch":"E621E1F8-C36C-495A-93FC-0C247A3E6E5F","sequence":1,"kind":"hang.detected","fingerprint":"ff","site":"s","signature":"x","attributes":{},"occurrences":1,"firstSeenMs":5,"lastSeenMs":5,"reason":"opened","intakeDropsSincePreviousEvent":0}"#
        XCTAssertThrowsError(try AgentEvent.decode(Data(json.utf8))) { error in
            XCTAssertEqual(error as? AgentEventDecodingError, .unsupportedSchemaVersion(99))
        }
    }

    func testUnknownKindIsRejected() {
        let json = #"{"schemaVersion":1,"epoch":"E621E1F8-C36C-495A-93FC-0C247A3E6E5F","sequence":1,"kind":"made.up","fingerprint":"ff","site":"s","signature":"x","attributes":{},"occurrences":1,"firstSeenMs":5,"lastSeenMs":5,"reason":"opened","intakeDropsSincePreviousEvent":0}"#
        XCTAssertThrowsError(try AgentEvent.decode(Data(json.utf8)))
    }
}
