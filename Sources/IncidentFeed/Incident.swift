// Every file in this module is wrapped in `#if DEBUG`. A Release build of the package compiles
// to an empty module, so no IncidentFeed type, string or symbol is in it. `scripts/check-release-strip.sh`
// checks that (see the README, "The release gate"). A build made with the Debug configuration
// does contain the feed.
#if DEBUG
import Foundation

/// What went wrong. The raw values are the event names an agent subscribes to.
/// Adding a case to this or any other public enum is a breaking change (decoders and exhaustive
/// switches), so it needs a major version.
public enum IncidentKind: String, Sendable, Codable, CaseIterable {
    case hang = "hang.detected"
    case mainActorBlocked = "mainActor.blocked"
    case serverError = "network.5xx"
    case decodeFailed = "decode.failed"
    case memoryWarning = "memory.warning"
    case softAssertion = "assertion.soft"
}

/// One raw report from app code, before redaction and coalescing.
///
/// - `site` is a stable name for the code location ("FeedLoader.fetch"). Prefer a constant
///   string over `#function`, so a refactor does not split one regression into two fingerprints.
/// - `signature` is what makes two incidents at that site "the same one" ("GET api.example.com/users/{n} 503").
///   Build it from shapes, never from raw values: `IncidentReport.serverError(...)` does that for you.
/// - `attributes` are evidence. Only keys the `RedactionPolicy` allows survive.
public struct IncidentReport: Sendable, Equatable {
    public let kind: IncidentKind
    public let site: String
    public let signature: String
    public let attributes: [String: String]

    public init(kind: IncidentKind, site: String, signature: String, attributes: [String: String] = [:]) {
        self.kind = kind
        self.site = site
        self.signature = signature
        self.attributes = attributes
    }

    /// A 5xx response. The URL is reduced to its shape (host and path, ids replaced) before it
    /// enters the signature or the `path` attribute, so `/users/1` and `/users/2` are one incident
    /// and the raw URL (query, tokens) never enters the report. Headers and body are never read.
    /// Pass the URL you requested; after a redirect, `response.url` is chosen by the server.
    /// `status` is expected to be 500–599: the report is labelled `network.5xx` whatever it is.
    public static func serverError(site: String, method: String, url: String, status: Int) -> IncidentReport {
        let shape = EndpointShape.shape(of: url)
        let verb = method.uppercased()
        return IncidentReport(
            kind: .serverError,
            site: site,
            signature: "\(verb) \(shape) \(status)",
            attributes: ["method": verb, "path": shape, "status": String(status)]
        )
    }
}

/// A stable 64-bit identity for "the same incident": FNV-1a over the UTF-8 bytes of
/// kind, site and signature, separated by U+001F.
///
/// FNV-1a rather than `Hasher`: `Hasher` is seeded per process, so the same regression would get a
/// new fingerprint on every launch and the agent could never tell "still broken" from "new bug".
public struct IncidentFingerprint: Hashable, Sendable, Comparable, Codable {
    public let rawValue: UInt64

    public init(rawValue: UInt64) { self.rawValue = rawValue }

    public static func of(kind: IncidentKind, site: String, signature: String) -> IncidentFingerprint {
        var bytes: [UInt8] = []
        bytes.append(contentsOf: kind.rawValue.utf8)
        bytes.append(0x1F)
        bytes.append(contentsOf: site.utf8)
        bytes.append(0x1F)
        bytes.append(contentsOf: signature.utf8)
        return IncidentFingerprint(rawValue: fnv1a64(bytes))
    }

    /// FNV-1a, 64-bit. Multiplication wraps by definition of the algorithm (`&*`), so it cannot trap.
    public static func fnv1a64<Bytes: Sequence>(_ bytes: Bytes) -> UInt64 where Bytes.Element == UInt8 {
        var hash: UInt64 = 0xcbf2_9ce4_8422_2325
        for byte in bytes {
            hash ^= UInt64(byte)
            hash = hash &* 0x0000_0100_0000_01B3
        }
        return hash
    }

    /// Always 16 lowercase hex digits.
    public var hex: String {
        let digits = String(rawValue, radix: 16)
        return String(repeating: "0", count: max(0, 16 - digits.count)) + digits
    }

    public static func < (lhs: IncidentFingerprint, rhs: IncidentFingerprint) -> Bool { lhs.rawValue < rhs.rawValue }
}

/// Saturating counters: a counter that reaches `UInt64.max` stays there instead of trapping.
enum Saturating {
    static func add(_ lhs: UInt64, _ rhs: UInt64) -> UInt64 {
        let (sum, overflow) = lhs.addingReportingOverflow(rhs)
        return overflow ? .max : sum
    }
}
#endif
