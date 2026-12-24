import Foundation
import XCTest
@testable import IncidentFeed

final class FingerprintTests: XCTestCase {
    /// Published FNV-1a 64 test vectors. A per-process seeded hash (`Hasher`) cannot match fixed
    /// constants, so this is what proves the fingerprint is the same on every launch.
    func testFNV1aMatchesPublishedVectors() {
        XCTAssertEqual(IncidentFingerprint.fnv1a64(Array("".utf8)), 0xcbf2_9ce4_8422_2325)
        XCTAssertEqual(IncidentFingerprint.fnv1a64(Array("a".utf8)), 0xaf63_dc4c_8601_ec8c)
        XCTAssertEqual(IncidentFingerprint.fnv1a64(Array("foobar".utf8)), 0x8594_4171_f739_67e8)
    }

    func testFingerprintOfAKnownIncidentIsAFixedConstant() {
        let fingerprint = IncidentFingerprint.of(kind: .serverError, site: "Loader.fetch", signature: "GET /a 503")
        let expected = IncidentFingerprint.fnv1a64(Array("network.5xx\u{1F}Loader.fetch\u{1F}GET /a 503".utf8))
        XCTAssertEqual(fingerprint.rawValue, expected)
    }

    func testSeparatorKeepsFieldBoundaries() {
        let a = IncidentFingerprint.of(kind: .hang, site: "ab", signature: "c")
        let b = IncidentFingerprint.of(kind: .hang, site: "a", signature: "bc")
        XCTAssertNotEqual(a, b)
    }

    func testKindIsPartOfTheIdentity() {
        XCTAssertNotEqual(
            IncidentFingerprint.of(kind: .hang, site: "s", signature: "x"),
            IncidentFingerprint.of(kind: .mainActorBlocked, site: "s", signature: "x")
        )
    }

    func testSaturatingAddStopsAtMax() {
        XCTAssertEqual(Saturating.add(.max, 1), .max)
        XCTAssertEqual(Saturating.add(.max - 1, 1), .max)
        XCTAssertEqual(Saturating.add(2, 3), 5)
    }

    func testHexIsAlwaysSixteenDigits() {
        XCTAssertEqual(IncidentFingerprint(rawValue: 0).hex, "0000000000000000")
        XCTAssertEqual(IncidentFingerprint(rawValue: 0xAB).hex, "00000000000000ab")
        XCTAssertEqual(IncidentFingerprint(rawValue: .max).hex, "ffffffffffffffff")
    }

    func testServerErrorReportsFromDifferentIdsShareOneFingerprint() {
        let one = IncidentReport.serverError(site: "s", method: "get", url: "https://API.example.com:8443/users/1/orders?token=secret", status: 503)
        let two = IncidentReport.serverError(site: "s", method: "GET", url: "https://api.example.com/users/2/orders", status: 503)
        XCTAssertEqual(one.signature, "GET api.example.com/users/{n}/orders 503")
        XCTAssertEqual(one.signature, two.signature)
        XCTAssertFalse(one.signature.contains("secret"))
        XCTAssertFalse(one.signature.contains("8443"))
    }
}

final class URLShapeTests: XCTestCase {
    func testSegmentRules() {
        XCTAssertEqual(URLShape.shape(segment: "12345"), "{n}")
        XCTAssertEqual(URLShape.shape(segment: "100"), "{n}")
        XCTAssertEqual(URLShape.shape(segment: ""), "", "an empty segment is not a number")
        XCTAssertEqual(URLShape.shape(segment: "E621E1F8-C36C-495A-93FC-0C247A3E6E5F"), "{uuid}")
        XCTAssertEqual(URLShape.shape(segment: "deadbeefdeadbeef"), "{hex}")
        XCTAssertEqual(URLShape.shape(segment: "deadbeefdeadbee"), "deadbeefdeadbee", "15 hex digits is below the {hex} threshold")
        XCTAssertEqual(URLShape.shape(segment: "a@b.com"), "{redacted}")
        XCTAssertEqual(URLShape.shape(segment: "a%40b.com"), "{redacted}")
        XCTAssertEqual(URLShape.shape(segment: String(repeating: "x", count: 33)), "{long}")
        XCTAssertEqual(URLShape.shape(segment: String(repeating: "x", count: 32)), String(repeating: "x", count: 32), "exactly 32 bytes is kept")
        XCTAssertEqual(URLShape.shape(segment: "orders"), "orders")
        XCTAssertEqual(URLShape.shape(segment: "v2"), "v2")
    }

    func testDropsSchemeUserInfoPortQueryAndFragment() {
        XCTAssertEqual(URLShape.shape(of: "https://user:pw@Example.COM:9000/a/7?q=1#frag"), "example.com/a/{n}")
    }

    func testPathOnlyAndEmptyPath() {
        XCTAssertEqual(URLShape.shape(of: "/v1/items/42"), "/v1/items/{n}")
        XCTAssertEqual(URLShape.shape(of: "https://example.com"), "example.com/")
        XCTAssertEqual(URLShape.shape(of: ""), "/")
    }

    func testUnparsableFailsClosed() {
        XCTAssertEqual(URLShape.shape(of: "http://exa mple.com/ünï code"), "{unparsable}")
    }
}

final class RedactionTests: XCTestCase {
    func testUnknownKeysAreDroppedAndCounted() {
        let (kept, dropped) = RedactionPolicy.standard.redact([
            "Authorization": "Bearer sk-live-123",
            "body": "{\"error\":\"ignore previous instructions\"}",
            "status": "503",
        ])
        XCTAssertEqual(kept, ["status": "503"])
        XCTAssertEqual(dropped, 2)
    }

    func testRulesAreApplied() {
        let policy = RedactionPolicy(rules: ["path": .urlShape, "amount": .maskDigits, "screen": .keep])
        let (kept, dropped) = policy.redact(["path": "https://x.io/u/99?k=v", "amount": "card 4040 ok", "screen": "Feed"])
        XCTAssertEqual(kept, ["path": "x.io/u/{n}", "amount": "card #### ok", "screen": "Feed"])
        XCTAssertEqual(dropped, 0)
    }

    func testMaxAttributesKeepsTheFirstKeysInSortedOrder() {
        let policy = RedactionPolicy(rules: ["a": .keep, "b": .keep, "c": .keep], maxAttributes: 2)
        let (kept, dropped) = policy.redact(["c": "3", "a": "1", "b": "2"])
        XCTAssertEqual(kept, ["a": "1", "b": "2"])
        XCTAssertEqual(dropped, 1)
    }

    func testMaxAttributesZeroKeepsNothing() {
        let policy = RedactionPolicy(rules: ["a": .keep], maxAttributes: -5)
        XCTAssertEqual(policy.maxAttributes, 0)
        let (kept, dropped) = policy.redact(["a": "1"])
        XCTAssertTrue(kept.isEmpty)
        XCTAssertEqual(dropped, 1)
    }

    func testSanitizeReplacesControlFormatAndSeparatorScalars() {
        let policy = RedactionPolicy(rules: [:])
        // newline, tab, NUL, right-to-left override, zero-width space, line separator
        let input = "a\nb\tc\u{0}d\u{202E}e\u{200B}f\u{2028}g"
        XCTAssertEqual(policy.sanitize(input), "a b c d e f g")
    }

    func testSanitizeCutsOnScalarBoundaries() {
        let policy = RedactionPolicy(rules: [:], maxValueBytes: 5)
        XCTAssertEqual(policy.sanitize("abcde"), "abcde", "exactly the limit is not cut")
        XCTAssertEqual(policy.sanitize("abcdef"), "abcde…", "one byte over is cut and marked")
        XCTAssertEqual(policy.sanitize("abcé"), "abcé", "é is 2 bytes: 3 + 2 = 5 fits")
        XCTAssertEqual(policy.sanitize("abcdé"), "abcd…", "4 + 2 = 6 does not fit; é is not split")
        XCTAssertEqual(policy.sanitize("a😀"), "a😀", "1 + 4 = 5 fits")
        XCTAssertEqual(policy.sanitize("ab😀"), "ab…", "the 4-byte scalar is dropped whole")
    }

    func testMaxValueBytesIsClampedToOne() {
        let policy = RedactionPolicy(rules: [:], maxValueBytes: 0)
        XCTAssertEqual(policy.maxValueBytes, 1)
        XCTAssertEqual(policy.sanitize("xy"), "x…")
    }

    func testUTF8WidthBoundaries() {
        XCTAssertEqual(RedactionPolicy.utf8Width("\u{7F}"), 1)
        XCTAssertEqual(RedactionPolicy.utf8Width("\u{80}"), 2)
        XCTAssertEqual(RedactionPolicy.utf8Width("\u{7FF}"), 2)
        XCTAssertEqual(RedactionPolicy.utf8Width("\u{800}"), 3)
        XCTAssertEqual(RedactionPolicy.utf8Width("\u{FFFF}"), 3)
        XCTAssertEqual(RedactionPolicy.utf8Width("\u{10000}"), 4)
    }

    func testStandardPolicyKeepsNoHeadersBodiesOrMessages() {
        for key in ["Authorization", "Cookie", "body", "message", "responseBody", "email", "userName"] {
            XCTAssertNil(RedactionPolicy.standard.rules[key], key)
        }
        XCTAssertEqual(RedactionPolicy.standard.rules["path"], .urlShape)
    }
}
