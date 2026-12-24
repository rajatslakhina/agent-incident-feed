#!/usr/bin/env python3
"""Flip-and-delete mutation check for IncidentFeed.

Each mutant replaces one exact snippet in one source file, builds the package and its tests
(`swift build --build-tests`), runs `swift test`, and restores the file. A mutant is killed only
when it builds and at least one test fails (a trap counts: the test process fails). A mutant that
does not compile is reported as BUILD-FAIL, not as a kill, because it proves nothing about the
tests. The script first checks that every pattern occurs exactly once (exit 1 otherwise), and
exits 1 if any mutant survives, times out or fails to build, so it can gate a commit.

Not mutated, because no input can tell the mutant apart from the original (equivalent):
  - `now >= start ? now - start : 0` -> `now > start ...` in WindowCoalescer.elapsed (both give 0
    when now == start).
  - `case .terminated: subscribers[id] = nil` (the termination handler removes the same entry).

Run it in a clean clone of the commit, never in a working tree someone is building from:
    git clone --quiet . /tmp/mut && cd /tmp/mut && python3 scripts/mutation-test.py
"""
import pathlib
import subprocess
import sys
import time

S = "Sources/IncidentFeed/"
MUTANTS = [
    # (file, original, mutant, what it breaks)
    (S + "Incident.swift", "bytes.append(contentsOf: kind.rawValue.utf8)\n        bytes.append(0x1F)\n", "bytes.append(contentsOf: kind.rawValue.utf8)\n", "kind/site separator"),
    (S + "Incident.swift", "bytes.append(0x1F)\n        bytes.append(contentsOf: signature.utf8)", "bytes.append(contentsOf: signature.utf8)", "site/signature separator"),
    (S + "Incident.swift", "hash ^= UInt64(byte)", "hash ^= UInt64(byte) &+ 1", "FNV xor step"),
    (S + "Incident.swift", "hash = hash &* 0x0000_0100_0000_01B3", "hash = hash &* 0x0000_0100_0000_01B5", "FNV prime"),
    (S + "Incident.swift", "max(0, 16 - digits.count)", "max(0, 15 - digits.count)", "hex padding"),
    (S + "Incident.swift", "        return overflow ? .max : sum\n", "        return sum\n", "saturating add"),
    (S + "Redaction.swift", "let rule = rules[key], kept.count < maxAttributes", "let rule = rules[key], kept.count <= maxAttributes", "attribute cap boundary"),
    (S + "Redaction.swift", "case .urlShape: shaped = EndpointShape.shape(of: value)", "case .urlShape: shaped = value", "url shape rule"),
    (S + "Redaction.swift", "case .maskDigits: shaped = String(value.map { (\"0\"...\"9\").contains($0) ? \"#\" : $0 })", "case .maskDigits: shaped = String(value.map { (\"1\"...\"9\").contains($0) ? \"#\" : $0 })", "mask digit range"),
    (S + "Redaction.swift", "case .control, .format, .lineSeparator,", "case .control, .lineSeparator,", "format scalars (bidi) replaced"),
    (S + "Redaction.swift", "if width > maxBytes - bytes {", "if width >= maxBytes - bytes {", "value cap boundary"),
    (S + "Redaction.swift", "kept[key] = sanitize(shaped)", "kept[key] = shaped", "kept values sanitized"),
    (S + "Redaction.swift", ".privateUse, .unassigned:", ".unassigned:", "private-use scalars replaced"),
    (S + "Redaction.swift", ".privateUse, .unassigned:", ".privateUse:", "unassigned scalars replaced"),
    (S + "Redaction.swift", "if scalars.count >= 12, scalars.contains", "if scalars.count > 12, scalars.contains", "token length boundary"),
    (S + "Redaction.swift", "if scalars.count >= 12, scalars.contains(where: { (\"0\"...\"9\").contains($0) }) {", "if scalars.count >= 12 {", "token needs a digit"),
    (S + "Redaction.swift", "        guard raw.contains(\"://\") else { return shape(schemeless: raw) }\n", "", "schemeless input (idempotence)"),
    (S + "Redaction.swift", "if first.contains(\".\") || first.lowercased() == \"localhost\" || bracketed {", "if true {", "schemeless host detection"),
    (S + "Redaction.swift", "|| first.lowercased() == \"localhost\" ||", "|| false ||", "localhost is a host"),
    (S + "Redaction.swift", "let bracketed = first.hasPrefix(\"[\") && first.hasSuffix(\"]\")", "let bracketed = false", "bracketed IPv6 is a host"),
    (S + "Redaction.swift", "guard !first.contains(\"@\"), bracketed || !first.contains(\":\") else { return \"{unparsable}\" }", "guard !first.contains(\"@\") else { return \"{unparsable}\" }", "schemeless port fails closed"),
    (S + "Redaction.swift", "guard !first.contains(\"@\"), bracketed || !first.contains(\":\") else { return \"{unparsable}\" }", "guard bracketed || !first.contains(\":\") else { return \"{unparsable}\" }", "schemeless user info fails closed"),
    (S + "Redaction.swift", "        guard raw != \"{unparsable}\" else { return raw }\n", "", "unparsable is kept unchanged"),
    (S + "Redaction.swift", ".lineSeparator, .paragraphSeparator,", ".paragraphSeparator,", "line separator replaced"),
    (S + "Redaction.swift", ".lineSeparator, .paragraphSeparator,", ".lineSeparator,", "paragraph separator replaced"),
    (S + "EventLog.swift", "headSequence: lastSequence)", "headSequence: 0)", "replay head sequence"),
    (S + "IncidentPipeline.swift", "if Self.schedulesDrain(firstOfBatch: firstOfBatch, mode: configuration.drain) {", "if configuration.drain == .automatic {", "report() uses the one-drain rule"),
    (S + "IncidentPipeline.swift", "multipliedReportingOverflow(by: 1_000)", "multipliedReportingOverflow(by: 100)", "seconds to milliseconds"),
    (S + "IncidentPipeline.swift", "guard seconds >= 0, attoseconds >= 0 else { return 0 }", "guard seconds >= 0 else { return 0 }", "negative fraction is 0"),
    (S + "Redaction.swift", "            host = first.lowercased()", "            host = first", "schemeless host lowercased"),
    (S + "Redaction.swift", "raw.prefix { $0 != \"?\" && $0 != \"#\" }", "raw.prefix { $0 != \"#\" }", "schemeless query cut"),
    (S + "Incident.swift", "attributes: [\"method\": verb, \"path\": shape,", "attributes: [\"method\": verb, \"path\": url,", "helper stores the shape"),
    (S + "IncidentPipeline.swift", "site: policy.sanitizedUncapped(item.report.site),", "site: policy.sanitize(item.report.site),", "fingerprint uses the uncapped site"),
    (S + "IncidentPipeline.swift", "signature: policy.sanitizedUncapped(item.report.signature)", "signature: policy.sanitize(item.report.signature)", "fingerprint uses the uncapped signature"),
    (S + "EventLog.swift", "guard event.schemaVersion == currentSchemaVersion else {", "guard event.schemaVersion == currentSchemaVersion || true else {", "schema version refused"),
    (S + "EventLog.swift", "guard let epoch = events.first?.epoch else { return accepted == 0 }", "guard let epoch = events.first?.epoch else { return true }", "audit of an empty record"),
    (S + "EventLog.swift", "guard event.epoch == epoch, event.sequence == expected else { return false }", "guard event.sequence == expected else { return false }", "audit rejects mixed epochs"),
    (S + "EventLog.swift", "guard event.epoch == epoch, event.sequence == expected else { return false }", "guard event.epoch == epoch else { return false }", "audit rejects gaps and duplicates"),
    (S + "EventLog.swift", "expected = Saturating.add(expected, 1)", "expected = Saturating.add(expected, 2)", "audit expects contiguous sequences"),
    (S + "EventLog.swift", "if buffer.count < capacity {", "if buffer.count <= capacity {", "ring fill boundary"),
    (S + "EventLog.swift", "guard buffer.count == capacity else { return buffer }", "guard buffer.count != capacity else { return buffer }", "ring order when full"),
    (S + "EventLog.swift", "let missed: UInt64 = oldest > after ?", "let missed: UInt64 = oldest >= after ?", "missed guard boundary"),
    (S + "IncidentPipeline.swift", "guard seconds >= 0, attoseconds >= 0 else { return 0 }", "guard seconds > 0, attoseconds >= 0 else { return 0 }", "clock seconds boundary"),
    (S + "IncidentPipeline.swift", "        guard !drainScheduled else { return (true, false) }\n", "", "one drain per batch"),
    (S + "Redaction.swift", "return cut ? String(out) + \"…\" : String(out)", "return String(out)", "cut marker"),
    (S + "Redaction.swift", "case 0..<0x80: return 1", "case 0...0x80: return 1", "1-byte width boundary"),
    (S + "Redaction.swift", "case 0x800..<0x10000: return 3", "case 0x800...0x10000: return 3", "3-byte width boundary"),
    (S + "Redaction.swift", "self.maxValueBytes = max(1, maxValueBytes)", "self.maxValueBytes = max(0, maxValueBytes)", "value cap clamp"),
    (S + "Redaction.swift", "self.maxAttributes = max(0, maxAttributes)", "self.maxAttributes = maxAttributes", "attribute cap clamp"),
    (S + "Redaction.swift", "if !scalars.isEmpty, scalars.allSatisfy({ (\"0\"...\"9\").contains($0) })", "if scalars.allSatisfy({ (\"0\"...\"9\").contains($0) })", "empty segment is not a number"),
    (S + "Redaction.swift", "if !scalars.isEmpty, scalars.allSatisfy({ (\"0\"...\"9\").contains($0) })", "if !scalars.isEmpty, scalars.allSatisfy({ (\"1\"...\"9\").contains($0) })", "number segment digits"),
    (S + "Redaction.swift", "if UUID(uuidString: segment) != nil { return \"{uuid}\" }", "if UUID(uuidString: segment) == nil { return \"{uuid}\" }", "uuid segment"),
    (S + "Redaction.swift", "guard let segment = fullyDecoded(raw) else", "guard let segment = Optional(raw) else", "rules match the decoded segment"),
    (S + "Redaction.swift", "for _ in 0..<16 {", "for _ in 0..<15 {", "decode up to 16 passes"),
    (S + "Redaction.swift", "        return nil\n    }\n\n    /// One pass", "        return current\n    }\n\n    /// One pass", "still-changing input fails closed"),
    (S + "Redaction.swift", " || segment.contains(\"＠\")", "", "fullwidth at sign"),
    (S + "Redaction.swift", " || segment.contains(\"﹫\")", "", "small at sign"),
    (S + "Redaction.swift", "index + 2 < bytes.count,", "index + 2 <= bytes.count,", "escape needs two more bytes"),
    (S + "Redaction.swift", "return byte - UInt8(ascii: \"a\") + 10", "return byte - UInt8(ascii: \"a\") + 11", "lower-case hex"),
    (S + "Redaction.swift", "return byte - UInt8(ascii: \"A\") + 10", "return byte - UInt8(ascii: \"A\") + 11", "upper-case hex"),
    (S + "Redaction.swift", "guard let host = components.host, !host.isEmpty else", "guard let host = components.host else", "empty host fails closed"),
    (S + "Redaction.swift", "case 0x80..<0x800: return 2", "case 0x80...0x800: return 2", "2-byte width boundary"),
    (S + "EventLog.swift", "buffer.reserveCapacity(min(self.capacity, 1_024))", "buffer.reserveCapacity(self.capacity)", "bounded up-front reserve"),
    (S + "Coalescing.swift", "            entry.latest = occurrence\n", "", "summary carries the newest attributes"),
    (S + "IncidentPipeline.swift", "eventsEvictedFromLog == 0 && OccurrenceAudit", "OccurrenceAudit", "snapshot audit needs a complete record"),
    (S + "Redaction.swift", "        if segment.utf8.count > 32 { return \"{long}\" }\n        return raw", "        if segment.utf8.count > 32 { return \"{long}\" }\n        return segment", "kept segments stay encoded"),
    (S + "Redaction.swift", "if !trimmed.hasPrefix(\"/\"), let first = segments.first {", "if let first = segments.first {", "a leading slash means no host"),
    (S + "Redaction.swift", "first.hasPrefix(\"[\") && first.hasSuffix(\"]\")", "first.hasPrefix(\"[\")", "IPv6 host needs both brackets"),
    (S + "Redaction.swift", "if scalars.count >= 16, scalars", "if scalars.count > 16, scalars", "hex length boundary"),
    (S + "Redaction.swift", "if segment.utf8.count > 32 {", "if segment.utf8.count >= 32 {", "long segment boundary"),
    (S + "Redaction.swift", "return host.lowercased() + path", "return host + path", "host lowercased"),
    (S + "Coalescing.swift", "entry.repeats = Saturating.add(entry.repeats, 1)", "entry.repeats = Saturating.add(entry.repeats, 2)", "repeat count"),
    (S + "Coalescing.swift", "entry.lastSeenMs = max(entry.lastSeenMs, occurrence.atMs)", "entry.lastSeenMs = occurrence.atMs", "last seen never moves back"),
    (S + "Coalescing.swift", "if entry.firstRepeatMs == nil { entry.firstRepeatMs = occurrence.atMs }", "entry.firstRepeatMs = occurrence.atMs", "first repeat time kept"),
    (S + "Coalescing.swift", "if entries.count >= maxTracked, let victim", "if entries.count > maxTracked, let victim", "tracking cap boundary"),
    (S + "Coalescing.swift", "now: nowMs) >= windowMs }", "now: nowMs) > windowMs }", "window close boundary"),
    (S + "Coalescing.swift", "guard entry.repeats > 0 else { return nil }", "guard entry.repeats >= 0 else { return nil }", "no summary without repeats"),
    (S + "Coalescing.swift", "            .sorted { ($0.value.openedAtMs, $0.key) < ($1.value.openedAtMs, $1.key) }\n        var out", "            .sorted { ($0.value.openedAtMs, $0.key) > ($1.value.openedAtMs, $1.key) }\n        var out", "sweep order"),
    (S + "Coalescing.swift", "let all = entries.sorted { ($0.value.openedAtMs, $0.key) < ($1.value.openedAtMs, $1.key) }", "let all = entries.sorted { ($0.value.openedAtMs, $0.key) > ($1.value.openedAtMs, $1.key) }", "flush order"),
    (S + "Coalescing.swift", "entries.min { ($0.value.lastSeenMs, $0.key) < ($1.value.lastSeenMs, $1.key) }", "entries.max { ($0.value.lastSeenMs, $0.key) < ($1.value.lastSeenMs, $1.key) }", "evict least recently seen"),
    (S + "Coalescing.swift", "self.windowMs = max(1, windowMs)", "self.windowMs = max(0, windowMs)", "window clamp"),
    (S + "Coalescing.swift", "self.maxTracked = max(1, maxTracked)", "self.maxTracked = max(0, maxTracked)", "tracking cap clamp"),
    (S + "Coalescing.swift", "firstSeenMs: entry.firstRepeatMs ?? entry.openedAtMs", "firstSeenMs: entry.openedAtMs", "summary first-seen time"),
    (S + "EventLog.swift", "lastSequence = Saturating.add(lastSequence, 1)", "lastSequence = Saturating.add(lastSequence, 2)", "contiguous sequences"),
    (S + "EventLog.swift", "head = (head + 1) % capacity", "head = (head + 2) % capacity", "ring head advance"),
    (S + "EventLog.swift", "            if cursor.epoch == epoch {", "            if cursor.epoch != epoch {", "epoch check"),
    (S + "EventLog.swift", "let missed: UInt64 = oldest > after ? oldest - after - 1 : 0", "let missed: UInt64 = oldest > after ? oldest - after : 0", "missed count"),
    (S + "EventLog.swift", "let events = ordered.filter { $0.sequence > after }", "let events = ordered.filter { $0.sequence >= after }", "replay starts after the cursor"),
    (S + "EventLog.swift", "Array(ordered.suffix(max(0, limit)))", "Array(ordered.suffix(limit))", "newest limit clamp"),
    (S + "EventLog.swift", "self.capacity = max(1, capacity)", "self.capacity = max(0, capacity)", "ring capacity clamp"),
    (S + "EventLog.swift", "if overflow { return false }", "if overflow { return true }", "audit overflow"),
    (S + "EventLog.swift", "return total == accepted", "return total >= accepted", "audit equality"),
    (S + "IncidentPipeline.swift", "guard items.count < capacity else {", "guard items.count <= capacity else {", "intake capacity boundary"),
    (S + "IncidentPipeline.swift", "        drainScheduled = false\n", "", "next batch schedules a drain"),
    (S + "IncidentPipeline.swift", "firstOfBatch && mode == .automatic", "mode == .automatic", "drain only for the first report"),
    (S + "IncidentPipeline.swift", "firstOfBatch && mode == .automatic", "firstOfBatch", "manual drain mode"),
    (S + "IncidentPipeline.swift", "            droppedSinceDrain = Saturating.add(droppedSinceDrain, 1)\n", "", "intake drops reach the event"),
    (S + "IncidentPipeline.swift", "        droppedSinceDrain = 0\n", "", "intake drops reported once (intake)"),
    (S + "IncidentPipeline.swift", "            pendingIntakeDrops = 0\n", "", "intake drops reported once (feed)"),
    (S + "IncidentPipeline.swift", "pendingIntakeDrops = Saturating.add(pendingIntakeDrops, batch.droppedSinceLastDrain)", "pendingIntakeDrops = batch.droppedSinceLastDrain", "intake drops carried to a later event"),
    (S + "IncidentPipeline.swift", "let (attributes, droppedKeys) = policy.redact(item.report.attributes)", "let (attributes, droppedKeys) = (item.report.attributes, 0)", "redaction applied"),
    (S + "IncidentPipeline.swift", "let site = policy.sanitize(item.report.site)", "let site = item.report.site", "site sanitized"),
    (S + "IncidentPipeline.swift", "let signature = policy.sanitize(item.report.signature)", "let signature = item.report.signature", "signature sanitized"),
    (S + "IncidentPipeline.swift", "        publish(coalescer.sweep(nowMs: clock()))\n", "", "tick closes windows"),
    (S + "IncidentPipeline.swift", "        publish(coalescer.flushAll())\n", "", "flush closes windows"),
    (S + "IncidentPipeline.swift", "                    subscriberDrops = Saturating.add(subscriberDrops, 1)\n", "                    break\n", "subscriber drops counted"),
    (S + "IncidentPipeline.swift", ".bufferingNewest(max(1, bufferLimit))", ".bufferingNewest(max(0, bufferLimit))", "buffer clamp"),
    (S + "IncidentPipeline.swift", ".bufferingNewest(max(1, bufferLimit))", ".bufferingOldest(max(1, bufferLimit))", "slow subscriber keeps the newest"),
    (S + "IncidentPipeline.swift", "subscribers.removeValue(forKey: id)?.continuation.finish()", "_ = subscribers.removeValue(forKey: id)", "unsubscribe finishes the stream"),
    (S + "IncidentPipeline.swift", "Task { await feed.removeSubscriber(id) }", "_ = feed", "cancelled consumer removed"),
    (S + "IncidentPipeline.swift", "attoseconds / 1_000_000_000_000_000", "attoseconds / 1_000_000_000_000", "clock unit"),
    (S + "IncidentPipeline.swift", "self.intakeCapacity = max(1, intakeCapacity)", "self.intakeCapacity = intakeCapacity", "intake clamp"),
    (S + "IncidentPipeline.swift", "self.logCapacity = max(1, logCapacity)", "self.logCapacity = logCapacity", "log clamp"),
]


def check_patterns() -> bool:
    ok = True
    for index, (path, original, _, what) in enumerate(MUTANTS, 1):
        hits = pathlib.Path(path).read_text().count(original)
        if hits != 1:
            print(f"BAD {index} ({what}): pattern occurs {hits} times in {path}")
            ok = False
    return ok


def run_tests(timeout: int, show_failures: bool = False) -> str:
    """Returns "build-fail", "timeout", "failed" (a test failed) or "passed"."""
    try:
        build = subprocess.run(["swift", "build", "--build-tests"], capture_output=True, text=True, timeout=timeout)
        if build.returncode != 0:
            if show_failures:
                print(build.stdout[-3000:] + build.stderr[-3000:])
            return "build-fail"
        result = subprocess.run(["swift", "test", "--skip-build"], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "timeout"
    if result.returncode != 0 and show_failures:
        print("\n".join(line for line in (result.stdout + result.stderr).splitlines() if "error:" in line or "failed" in line))
    return "passed" if result.returncode == 0 else "failed"


def main() -> int:
    commit = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    dirty = subprocess.run(["git", "status", "--porcelain"], capture_output=True, text=True).stdout.strip()
    print(f"commit: {commit}{' (working tree has changes!)' if dirty else ''}", flush=True)
    if not check_patterns():
        return 1
    print(f"{len(MUTANTS)} patterns each occur exactly once", flush=True)
    if run_tests(600, show_failures=True) != "passed":
        print("the unmutated suite does not pass; stopping")
        return 1
    killed, survived, timed_out, build_failed = 0, [], [], []
    start = time.time()
    for index, (path, original, mutant, what) in enumerate(MUTANTS, 1):
        file = pathlib.Path(path)
        source = file.read_text()
        file.write_text(source.replace(original, mutant, 1))
        try:
            outcome = run_tests(300)
        finally:
            file.write_text(source)
        if outcome == "failed":
            killed += 1
            print(f"killed   {index:2} {what}", flush=True)
        elif outcome == "build-fail":
            build_failed.append(what)
            print(f"BUILD-FAIL {index:2} {what}", flush=True)
        elif outcome == "timeout":
            timed_out.append(what)
            print(f"TIMEOUT  {index:2} {what}", flush=True)
        else:
            survived.append(what)
            print(f"SURVIVED {index:2} {what}", flush=True)
    print(f"{killed} of {len(MUTANTS)} killed; {len(survived)} survived; {len(timed_out)} timed out; "
          f"{len(build_failed)} failed to build; {time.time() - start:.0f} s")
    return 0 if not survived and not timed_out and not build_failed else 1


if __name__ == "__main__":
    sys.exit(main())
