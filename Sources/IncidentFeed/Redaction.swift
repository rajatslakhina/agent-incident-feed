#if DEBUG
import Foundation

/// Decides what evidence may leave the app inside an event. It fails closed: an attribute key that
/// has no rule is dropped (and counted), never passed through.
///
/// Why this matters for an agent: the MCP docs warn that an event "can contain text that other
/// people wrote to steer Claude". A 5xx body, a server error message or a user's display name is
/// exactly that kind of text, so the standard policy keeps none of them. What survives is shaped
/// (ids replaced), stripped of control and bidi-override characters, and length-capped.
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
            case .urlShape: shaped = URLShape.shape(of: value)
            case .maskDigits: shaped = String(value.map { ("0"..."9").contains($0) ? "#" : $0 })
            }
            kept[key] = sanitize(shaped)
        }
        return (kept, dropped)
    }

    /// Replaces control, format (including bidi overrides such as U+202E) and line/paragraph
    /// separator scalars with a space, then keeps at most `maxValueBytes` UTF-8 bytes without
    /// splitting a scalar. A value that was cut ends with `…`.
    public func sanitize(_ text: String) -> String {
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
            if bytes + width > maxValueBytes {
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
/// live there.
public enum URLShape {
    public static func shape(of raw: String) -> String {
        guard let components = URLComponents(string: raw) else { return "{unparsable}" }
        let segments = components.percentEncodedPath
            .split(separator: "/", omittingEmptySubsequences: true)
            .map { shape(segment: String($0)) }
        let path = "/" + segments.joined(separator: "/")
        guard let host = components.host, !host.isEmpty else { return path }
        return host.lowercased() + path
    }

    /// `{n}` all digits, `{uuid}` a UUID, `{hex}` 16+ hex digits, `{redacted}` anything with `@`
    /// or `%40` (an email), `{long}` over 32 bytes (likely a token). Otherwise kept.
    public static func shape(segment: String) -> String {
        let scalars = segment.unicodeScalars
        if !scalars.isEmpty, scalars.allSatisfy({ ("0"..."9").contains($0) }) { return "{n}" }
        if UUID(uuidString: segment) != nil { return "{uuid}" }
        if segment.contains("@") || segment.contains("%40") { return "{redacted}" }
        if scalars.count >= 16, scalars.allSatisfy({ $0.properties.isASCIIHexDigit }) { return "{hex}" }
        if segment.utf8.count > 32 { return "{long}" }
        return segment
    }
}
#endif
