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

    func testServerErrorStoresTheShapeNotTheRawURL() {
        let report = IncidentReport.serverError(site: "s", method: "GET", url: "https://api.example.com/users/7?token=secretquery", status: 500)
        XCTAssertEqual(report.attributes["path"], "api.example.com/users/{n}")
        XCTAssertFalse(report.attributes.values.contains { $0.contains("secretquery") })
        // Even a policy that keeps `path` verbatim cannot leak the query.
        let keepAll = RedactionPolicy(rules: ["path": .keep])
        XCTAssertEqual(keepAll.redact(report.attributes).attributes["path"], "api.example.com/users/{n}")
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
        XCTAssertEqual(EndpointShape.shape(segment: "12345"), "{n}")
        XCTAssertEqual(EndpointShape.shape(segment: "100"), "{n}")
        XCTAssertEqual(EndpointShape.shape(segment: ""), "", "an empty segment is not a number")
        XCTAssertEqual(EndpointShape.shape(segment: "E621E1F8-C36C-495A-93FC-0C247A3E6E5F"), "{uuid}")
        XCTAssertEqual(EndpointShape.shape(segment: "deadbeefdeadbeef"), "{hex}")
        XCTAssertEqual(EndpointShape.shape(segment: "deadbeefdeadbee"), "deadbeefdeadbee", "15 hex digits is below the {hex} threshold")
        XCTAssertEqual(EndpointShape.shape(segment: "a@b.com"), "{redacted}")
        XCTAssertEqual(EndpointShape.shape(segment: "a%40b.com"), "{redacted}")
        XCTAssertEqual(EndpointShape.shape(segment: String(repeating: "x", count: 33)), "{long}")
        XCTAssertEqual(EndpointShape.shape(segment: String(repeating: "x", count: 32)), String(repeating: "x", count: 32), "exactly 32 bytes is kept")
        XCTAssertEqual(EndpointShape.shape(segment: "orders"), "orders")
        XCTAssertEqual(EndpointShape.shape(segment: "v2"), "v2")
    }

    func testDropsSchemeUserInfoPortQueryAndFragment() {
        XCTAssertEqual(EndpointShape.shape(of: "https://user:pw@Example.COM:9000/a/7?q=1#frag"), "example.com/a/{n}")
    }

    func testPathOnlyAndEmptyPath() {
        XCTAssertEqual(EndpointShape.shape(of: "/v1/items/42"), "/v1/items/{n}")
        XCTAssertEqual(EndpointShape.shape(of: "https://example.com"), "example.com/")
        XCTAssertEqual(EndpointShape.shape(of: ""), "/")
    }

    func testTokenRule() {
        XCTAssertEqual(EndpointShape.shape(segment: "Ab3dE9fGh2JkLmN0pQrS"), "{token}")
        XCTAssertEqual(EndpointShape.shape(segment: "abc123def456"), "{token}", "12 characters containing a digit")
        XCTAssertEqual(EndpointShape.shape(segment: "1234-5678-9012"), "{token}", "digits with punctuation (card- or phone-like)")
        XCTAssertEqual(EndpointShape.shape(segment: "abc123def45"), "abc123def45", "11 characters is below the threshold")
        XCTAssertEqual(EndpointShape.shape(segment: "abcdefghijkl"), "abcdefghijkl", "no digit: kept")
    }

    /// Pins the stated limit: slugs and usernames are not ids, so they are kept.
    func testUsernamesAndSlugsAreKept() {
        XCTAssertEqual(EndpointShape.shape(of: "https://api.example.com/users/rajat.lakhina/feed"), "api.example.com/users/rajat.lakhina/feed")
    }

    func testShapingIsIdempotent() {
        for raw in ["https://API.example.com:8443/users/1042/feed?token=x", "/v1/items/42", "https://example.com",
                    "https://x.io/r/Ab3dE9fGh2JkLmN0pQrS/E621E1F8-C36C-495A-93FC-0C247A3E6E5F", "api.example.com/users/{n}",
                    "http://localhost:8080/users/1", "http://[::1]:8080/v1/items/3", "{unparsable}", "http://exa mple.com/x"] {
            let once = EndpointShape.shape(of: raw)
            XCTAssertEqual(EndpointShape.shape(of: once), once, raw)
        }
        XCTAssertEqual(EndpointShape.shape(of: "api.example.com/users/{n}"), "api.example.com/users/{n}")
        XCTAssertEqual(EndpointShape.shape(of: "localhost/users/{n}"), "localhost/users/{n}")
        XCTAssertEqual(EndpointShape.shape(of: "[::1]/v1/items/{n}"), "[::1]/v1/items/{n}")
        XCTAssertEqual(EndpointShape.shape(of: "{unparsable}"), "{unparsable}")
        // The documented exception: a single-label host is read as a path on a second pass.
        XCTAssertEqual(EndpointShape.shape(of: "http://intranet/users/1"), "intranet/users/{n}")
        XCTAssertEqual(EndpointShape.shape(of: "intranet/users/{n}"), "/intranet/users/{n}")
    }

    /// Foundation repairs a URL with invalid characters by re-encoding `%` as `%25`; the rules match
    /// the fully decoded segment, so an encoded email cannot slip past `{redacted}`.
    func testEncodedEmailIsRedactedEvenAfterFoundationReencodes() {
        XCTAssertEqual(EndpointShape.shape(of: "https://example.com/u/a%40b.co/x y"), "example.com/u/{redacted}/x%20y")
        XCTAssertEqual(EndpointShape.shape(of: "https://example.com/u/a%40b.co/x|y"), "example.com/u/{redacted}/x%7Cy")
        XCTAssertEqual(EndpointShape.shape(segment: "a%2540b.co"), "{redacted}")
        XCTAssertEqual(EndpointShape.shape(segment: "%31%32%33"), "{n}", "an encoded number is a number")
        XCTAssertEqual(EndpointShape.fullyDecoded("%252540"), "@")
        XCTAssertEqual(EndpointShape.fullyDecoded("%6a%6A%4F%4f"), "jjOO", "lower- and upper-case hex")
        XCTAssertEqual(EndpointShape.fullyDecoded("%4"), "%4", "an escape cut short at the end is kept")
    }

    func testMalformedEscapesDeepEncodingAndLookalikeAtSignsAreRedacted() {
        XCTAssertEqual(EndpointShape.shape(of: "https://example.com/u/a%40b.co%ZZ/x"), "example.com/u/{redacted}/x", "a malformed escape does not stop decoding")
        XCTAssertEqual(EndpointShape.shape(of: "/u/a%40b.co%/x"), "/u/{redacted}/x", "a trailing % does not stop decoding")
        XCTAssertEqual(EndpointShape.shape(segment: "a%2525252540b.co"), "{redacted}", "five levels of encoding")
        XCTAssertEqual(EndpointShape.shape(segment: "a＠b.co"), "{redacted}", "fullwidth at sign")
        XCTAssertEqual(EndpointShape.shape(segment: "a%EF%BC%A0b.co"), "{redacted}", "encoded fullwidth at sign")
        XCTAssertEqual(EndpointShape.shape(segment: "a﹫b.co"), "{redacted}", "small at sign")
        let seventeenLevels = "a%" + String(repeating: "25", count: 16) + "40b"
        XCTAssertNil(EndpointShape.fullyDecoded(seventeenLevels), "still changing after 16 passes")
        XCTAssertEqual(EndpointShape.shape(segment: seventeenLevels), "{redacted}", "fails closed")
        XCTAssertNotNil(EndpointShape.fullyDecoded("a%" + String(repeating: "25", count: 14) + "40b"), "15 passes still decode")
    }

    func testASchemeWithoutAHostFailsClosed() {
        XCTAssertEqual(EndpointShape.shape(of: "file:///Users/rajat/secret.txt"), "{unparsable}")
    }

    func testAPathStartingWithSlashHasNoHost() {
        XCTAssertEqual(EndpointShape.shape(of: "/v1.2/items/7"), "/v1.2/items/{n}")
        XCTAssertEqual(EndpointShape.shape(of: "[::1/items/7"), "/[::1/items/{n}", "an unterminated bracket is not an IPv6 host, so it stays a path segment")
    }

    func testSchemelessInput() {
        XCTAssertEqual(EndpointShape.shape(of: "Example.com/a/7?q=secret#f"), "example.com/a/{n}")
        XCTAssertEqual(EndpointShape.shape(of: "items/7"), "/items/{n}", "a first segment without a dot is not a host")
        XCTAssertEqual(EndpointShape.shape(of: "user@example.com/a"), "{unparsable}")
        XCTAssertEqual(EndpointShape.shape(of: "example.com:8080/a"), "{unparsable}")
    }

    func testUnparsableFailsClosed() {
        XCTAssertEqual(EndpointShape.shape(of: "http://exa mple.com/ünï code"), "{unparsable}")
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

    func testRedactSanitizesAndCapsKeptValues() {
        let policy = RedactionPolicy(rules: ["screen": .keep], maxValueBytes: 5)
        XCTAssertEqual(policy.redact(["screen": "a\u{202E}b\ncdef"]).attributes, ["screen": "a b c…"])
    }

    func testSanitizeReplacesPrivateUseAndUnassignedScalars() {
        let policy = RedactionPolicy(rules: [:])
        XCTAssertEqual(policy.sanitize("a\u{E000}b"), "a b", "private use")
        XCTAssertEqual(policy.sanitize("a\u{0378}b"), "a b", "unassigned")
    }

    func testUncappedSanitizeReplacesButDoesNotCut() {
        let policy = RedactionPolicy(rules: [:], maxValueBytes: 3)
        XCTAssertEqual(policy.sanitizedUncapped("ab\ncdef"), "ab cdef")
        XCTAssertEqual(policy.sanitize("ab\ncdef"), "ab …")
    }

    func testSanitizeReplacesControlFormatAndSeparatorScalars() {
        let policy = RedactionPolicy(rules: [:])
        // newline, tab, NUL, right-to-left override, zero-width space, line separator
        let input = "a\nb\tc\u{0}d\u{202E}e\u{200B}f\u{2028}g\u{2029}h"
        XCTAssertEqual(policy.sanitize(input), "a b c d e f g h")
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
        XCTAssertEqual(RedactionPolicy.utf8Width("\u{801}"), 3)
        XCTAssertEqual(RedactionPolicy.utf8Width("\u{800}"), 3)
        XCTAssertEqual(RedactionPolicy.utf8Width("\u{FFFF}"), 3)
        XCTAssertEqual(RedactionPolicy.utf8Width("\u{10000}"), 4)
    }

    /// Pins the README's "ten keys" and each key's rule exactly; adding any key fails this test.
    func testStandardPolicyIsExactlyTheTenDocumentedKeys() {
        XCTAssertEqual(RedactionPolicy.standard.rules, [
            "method": .keep, "path": .urlShape, "status": .keep, "durationMs": .keep, "thread": .keep,
            "decoder.type": .keep, "decoder.codingPath": .keep, "memory.footprintMB": .keep,
            "assertion": .keep, "screen": .keep,
        ])
        XCTAssertEqual(RedactionPolicy.standard.rules.count, 10)
    }
}
