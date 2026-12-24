#if DEBUG
import Foundation

/// Decides what evidence may leave the app inside an event. It fails closed: an attribute key that
/// has no rule is dropped (and counted), never passed through.
///
/// Why this matters for an agent: the MCP docs warn that an event "can contain text that other
/// people wrote to steer Claude". A 5xx body, a server error message or a user's display name is
/// exactly that kind of text, so the standard policy keeps none of them. What survives is shaped
/// (ids replaced, see `EndpointShape` for what is kept), stripped of control and bidi-override
/// characters, and length-capped. That reduces the exposure; it does not remove it.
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

    /// Replaces control, format (including bidi overrides such as U+202E) and line/paragraph
    /// separator scalars with a space, then keeps at most `maxValueBytes` UTF-8 bytes without
    /// splitting a scalar. A value that was cut ends with `…`.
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
/// Idempotent: shaping a shape returns it unchanged, so a value can pass through twice.
public enum EndpointShape {
    public static func shape(of raw: String) -> String {
        guard raw.contains("://") else { return shape(schemeless: raw) }
        guard let components = URLComponents(string: raw) else { return "{unparsable}" }
        let segments = components.percentEncodedPath
            .split(separator: "/", omittingEmptySubsequences: true)
            .map { shape(segment: String($0)) }
        let path = "/" + segments.joined(separator: "/")
        guard let host = components.host, !host.isEmpty else { return path }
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
    /// or `%40` (an email), `{token}` 12+ characters containing a digit, `{long}` over
    /// 32 bytes. Otherwise kept (placeholders such as `{n}` are kept, which makes shaping idempotent).
    public static func shape(segment: String) -> String {
        let scalars = segment.unicodeScalars
        if !scalars.isEmpty, scalars.allSatisfy({ ("0"..."9").contains($0) }) { return "{n}" }
        if UUID(uuidString: segment) != nil { return "{uuid}" }
        if segment.contains("@") || segment.contains("%40") { return "{redacted}" }
        if scalars.count >= 16, scalars.allSatisfy({ $0.properties.isASCIIHexDigit }) { return "{hex}" }
        if scalars.count >= 12, scalars.contains(where: { ("0"..."9").contains($0) }) { return "{token}" }
        if segment.utf8.count > 32 { return "{long}" }
        return segment
    }
}
#endif
