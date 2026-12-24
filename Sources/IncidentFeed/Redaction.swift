#if DEBUG
import Foundation

/// Decides what evidence may leave the app inside an event. It fails closed: an attribute key that
/// has no rule is dropped (and counted), never passed through.
///
/// Why this matters for an agent: the MCP docs warn that an event "can contain text that other
/// people wrote to steer Claude". A 5xx body, a server error message or a user's display name is
/// exactly that kind of text, so the standard policy keeps none of them. What survives is shaped
/// (ids replaced, see `EndpointShape` for what is kept), stripped of control and bidi-override
/// characters, and length-capped. Values under allowed keys can still carry attacker text; the
/// README's limits list which.
public struct RedactionPolicy: Sendable, Equatable {
    public enum Rule: Sendable, Equatable {
        /// Keep the value (after sanitizing and capping).
        case keep
        /// Treat the value as a URL and keep only its shape: host and path, ids replaced.
        case urlShape
        /// Replace every ASCII digit with `#` (for values whose digits are ids or amounts).
        case maskDigits
    }

    /// The allowlist. Keys not listed here are dropped.
    public var rules: [String: Rule]
    /// The most UTF-8 bytes kept from one value, before the 3-byte `…` marker added when a value
    /// is cut. Clamped to at least 1.
    public let maxValueBytes: Int
    /// The most attributes kept per event (keys are taken in sorted order). Clamped to at least 0.
    public let maxAttributes: Int

    public init(rules: [String: Rule], maxValueBytes: Int = 160, maxAttributes: Int = 12) {
        self.rules = rules
        self.maxValueBytes = max(1, maxValueBytes)
        self.maxAttributes = max(0, maxAttributes)
    }

    /// Keys a debugging agent needs and nothing else. No headers, no bodies, no messages.
    public static let standard = RedactionPolicy(rules: [
        "method": .keep,
        "path": .urlShape,
        "status": .keep,
        "durationMs": .keep,
        "thread": .keep,
        "decoder.type": .keep,
        "decoder.codingPath": .keep,
        "memory.footprintMB": .keep,
        "assertion": .keep,
        "screen": .keep,
    ])

    /// Applies the allowlist. Returns the kept attributes and how many keys were dropped.
    public func redact(_ attributes: [String: String]) -> (attributes: [String: String], droppedKeys: Int) {
        var kept: [String: String] = [:]
        var dropped = 0
        for key in attributes.keys.sorted() {
            guard let value = attributes[key], let rule = rules[key], kept.count < maxAttributes else {
                dropped += 1
                continue
            }
            let shaped: String
            switch rule {
            case .keep: shaped = value
            case .urlShape: shaped = EndpointShape.shape(of: value)
            case .maskDigits: shaped = String(value.map { ("0"..."9").contains($0) ? "#" : $0 })
            }
            kept[key] = sanitize(shaped)
        }
        return (kept, dropped)
    }

    /// Replaces control, format (including bidi overrides such as U+202E, and the zero-width joiner,
    /// so emoji sequences come apart) and line/paragraph separator scalars with a space, then keeps
    /// at most `maxValueBytes` UTF-8 bytes without splitting a Unicode scalar (a combining mark can
    /// be cut off from its base). A value that was cut ends with `…`.
    public func sanitize(_ text: String) -> String {
        sanitize(text, maxBytes: maxValueBytes)
    }

    /// The same replacement without the length cap. The pipeline fingerprints this form, so two
    /// long signatures that differ only past the cap stay two incidents.
    public func sanitizedUncapped(_ text: String) -> String {
        sanitize(text, maxBytes: .max)
    }

    func sanitize(_ text: String, maxBytes: Int) -> String {
        var out = String.UnicodeScalarView()
        var bytes = 0
        var cut = false
        for scalar in text.unicodeScalars {
            let safe: Unicode.Scalar
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator, .surrogate, .privateUse, .unassigned:
                safe = " "
            default:
                safe = scalar
            }
            let width = Self.utf8Width(safe)
            if width > maxBytes - bytes {
                cut = true
                break
            }
            out.append(safe)
            bytes += width
        }
        return cut ? String(out) + "…" : String(out)
    }

    static func utf8Width(_ scalar: Unicode.Scalar) -> Int {
        switch scalar.value {
        case 0..<0x80: return 1
        case 0x80..<0x800: return 2
        case 0x800..<0x10000: return 3
        default: return 4
        }
    }
}

/// Reduces a URL to the part that identifies an endpoint: host and path, with ids replaced.
/// Scheme, port, user info, query and fragment are dropped, because tokens and personal data
/// live there. Only the segment rules below are replaced: a slug or username such as
/// `rajat.lakhina`, a short token and the host are kept.
///
/// Idempotent for hosts that contain a dot, are `localhost` or are a bracketed IPv6 literal:
/// shaping such a shape returns it unchanged. A single-label host (`http://intranet/x`) shapes to
/// `intranet/x`, which a second pass reads as a path (`/intranet/x`).
public enum EndpointShape {
    public static func shape(of raw: String) -> String {
        guard raw.contains("://") else { return shape(schemeless: raw) }
        guard let components = URLComponents(string: raw) else { return "{unparsable}" }
        let segments = components.percentEncodedPath
            .split(separator: "/", omittingEmptySubsequences: true)
            .map { shape(segment: String($0)) }
        let path = "/" + segments.joined(separator: "/")
        // A scheme with no host (`file:///Users/…`) fails closed: its path is local, not an endpoint.
        guard let host = components.host, !host.isEmpty else { return "{unparsable}" }
        return host.lowercased() + path
    }

    /// A host-less path (`/v1/items/42`), or `host/path` without a scheme (which is what `shape`
    /// itself returns). The first segment is the host when the value does not start with `/` and
    /// that segment contains a dot, is `localhost`, or is a bracketed IPv6 literal. Query and
    /// fragment are cut; user info or a port fails closed; `{unparsable}` is returned unchanged.
    static func shape(schemeless raw: String) -> String {
        guard raw != "{unparsable}" else { return raw }
        let trimmed = String(raw.prefix { $0 != "?" && $0 != "#" })
        var segments = trimmed.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        var host = ""
        if !trimmed.hasPrefix("/"), let first = segments.first {
            let bracketed = first.hasPrefix("[") && first.hasSuffix("]")
            if first.contains(".") || first.lowercased() == "localhost" || bracketed {
                guard !first.contains("@"), bracketed || !first.contains(":") else { return "{unparsable}" }
                host = first.lowercased()
                segments.removeFirst()
            }
        }
        return host + "/" + segments.map { shape(segment: $0) }.joined(separator: "/")
    }

    /// `{n}` all digits, `{uuid}` a UUID, `{hex}` 16+ hex digits, `{redacted}` anything with `@`
    /// (an email, including the fullwidth and small `＠` `﹫`), `{token}` 12+ characters containing a
    /// digit, `{long}` over 32 bytes. The rules are matched on the percent-decoded segment: every
    /// valid `%XX` is decoded (malformed ones are left as they are), repeatedly until the value
    /// stops changing, so `%40`, `%2540` and `a%40b%ZZ` all contain `@`. A segment still changing
    /// after 16 passes fails closed as `{redacted}`. Otherwise the segment is kept as it was.
    public static func shape(segment raw: String) -> String {
        guard let segment = fullyDecoded(raw) else { return "{redacted}" }
        let scalars = segment.unicodeScalars
        if !scalars.isEmpty, scalars.allSatisfy({ ("0"..."9").contains($0) }) { return "{n}" }
        if UUID(uuidString: segment) != nil { return "{uuid}" }
        if segment.contains("@") || segment.contains("＠") || segment.contains("﹫") { return "{redacted}" }
        if scalars.count >= 16, scalars.allSatisfy({ $0.properties.isASCIIHexDigit }) { return "{hex}" }
        if scalars.count >= 12, scalars.contains(where: { ("0"..."9").contains($0) }) { return "{token}" }
        if segment.utf8.count > 32 { return "{long}" }
        return raw
    }

    /// Decodes valid `%XX` escapes until the value stops changing (Foundation re-encodes `%` as
    /// `%25` when it repairs a URL with invalid characters). Returns nil if it is still changing
    /// after 16 passes, so the caller can fail closed.
    static func fullyDecoded(_ value: String) -> String? {
        var current = value
        for _ in 0..<16 {
            let decoded = decodeValidEscapes(current)
            if decoded == current { return current }
            current = decoded
        }
        return nil
    }

    /// One pass: each `%` followed by two hex digits becomes that byte; anything else is kept.
    /// Invalid UTF-8 that results is replaced with U+FFFD.
    static func decodeValidEscapes(_ value: String) -> String {
        let bytes = Array(value.utf8)
        var out: [UInt8] = []
        out.reserveCapacity(bytes.count)
        var index = 0
        while index < bytes.count {
            if bytes[index] == UInt8(ascii: "%"), index + 2 < bytes.count,
               let high = hexValue(bytes[index + 1]), let low = hexValue(bytes[index + 2]) {
                out.append(high << 4 | low)
                index += 3
            } else {
                out.append(bytes[index])
                index += 1
            }
        }
        return String(decoding: out, as: UTF8.self)
    }

    static func hexValue(_ byte: UInt8) -> UInt8? {
        switch byte {
        case UInt8(ascii: "0")...UInt8(ascii: "9"): return byte - UInt8(ascii: "0")
        case UInt8(ascii: "a")...UInt8(ascii: "f"): return byte - UInt8(ascii: "a") + 10
        case UInt8(ascii: "A")...UInt8(ascii: "F"): return byte - UInt8(ascii: "A") + 10
        default: return nil
        }
    }
}
#endif
