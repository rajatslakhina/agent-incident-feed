# IncidentFeed

**Your iOS app tells a coding agent when something breaks: one event per regression, not 400, with no secrets in it and no trace of it in the App Store build.**

IncidentFeed is a Debug-only incident pipeline for an iOS app. App code reports hangs, main-thread blocks, 5xx storms, decode failures, memory warnings and soft assertions from any thread. The feed redacts the evidence, gives each incident a stable fingerprint, coalesces repeats, numbers the events and keeps a short log, so an agent that disconnects can resume and learn exactly what it missed. Every source file is wrapped in `#if DEBUG`, and CI proves with `nm` and `strings` that a Release build contains none of it.

Demo app: [agent-incident-feed-demo-app](https://github.com/rajatslakhina/agent-incident-feed-demo-app), a SwiftUI console that runs these scenarios on the iOS Simulator and consumes this package as a version-pinned remote dependency.

![The demo app after a storm of 400 identical 503s: 402 reports became 4 events, and the audit confirms every report was counted exactly once](docs/storm.png)

*The companion demo on the iOS 27.3 Simulator (Debug build). 400 identical 503s from a background thread, one 300 ms main-thread block and one decode failure: 402 reports, 4 events.*

## Why this matters

Claude Code can now subscribe to events from MCP servers (a beta since 15 December 2026, Claude Code v2.1.345 or later, for "an HTTP or stdio server on protocol revision 2026-07-28"). An app that pushes its own incidents means the agent no longer has to poll the simulator to find out something broke. Three things in Claude Code's own documentation decide how such a feed has to be built:

- *"An event can contain text that other people wrote to steer Claude, known as prompt injection, among other risks. Claude can act on an event with your current permissions while you’re away."* A 5xx body, a server error message or a user's display name is exactly that kind of text, so the feed keeps an allowlist of evidence and drops everything else.
- *"Claude stops responding to events after 20 responses without a message from you."* A storm of 400 identical 503s must not spend that budget in one second, so repeats are coalesced into one count.
- The feed is a debugging surface into a running app. It must not exist in the binary you ship, and that should be checked by a machine rather than promised in a code review.

([Claude Code docs: Subscribe to events from an MCP server](https://code.claude.com/docs/en/mcp#mcp-events) · [Claude changelog, 15 Dec 2026](https://claude.com/changelog/mcp-event-subscriptions-in-claude-code))

## What happens to one report

```
any thread ──report()──▶ Intake ──▶ IncidentPipeline actor ────────────────────────────▶ subscribers
 (no await)              bounded      redact → sanitize → fingerprint → coalesce → log    AsyncStream per
                         queue,       (allowlist) (control,  (FNV-1a)    (window)  (ring,  agent, replay
                         one lock            bidi, length)                         seq #)  from a cursor
```

1. **Intake.** `report(_:)` is `nonisolated` and synchronous: a hang watchdog thread or a URLSession delegate queue calls it without `await`. A lock-protected queue of fixed capacity takes the report and its timestamp. When the queue is full the report is refused, counted per kind, and the next event carries `intakeDropsSincePreviousEvent`, so the agent knows its counts are lower bounds. The first report of a batch schedules one drain on the actor, not one task per report.
2. **Redaction** fails closed. `RedactionPolicy.standard` keeps ten keys (`method`, `path` as a URL shape, `status`, `durationMs`, `thread`, `decoder.type`, `decoder.codingPath`, `memory.footprintMB`, `assertion`, `screen`). Anything else, such as `Authorization`, a response body or a message, is dropped and counted. URLs keep only host and path, with ids replaced (`/users/1042/feed` becomes `/users/{n}/feed`); scheme, port, user info, query and fragment are dropped. Every kept value, and the site and signature, has control, format (including bidi overrides such as U+202E) and line-separator characters replaced, and is capped in UTF-8 bytes without splitting a character.
3. **Fingerprint.** FNV-1a 64 over kind, site and signature. It is the same on every launch, so the agent can tell "still broken" from "new bug". (`Hasher` is seeded per process; the tests pin published FNV-1a vectors, which a seeded hash cannot match.)
4. **Coalescing.** `WindowCoalescer` sends the first report of a fingerprint at once (`opened`), counts repeats for `windowMs`, then sends one `window_closed` event with the count. 400 identical 503s inside one window cost two events. It tracks at most `maxTracked` fingerprints; making room evicts the least recently seen one and sends its pending count (`evicted`) instead of losing it.
5. **Log and delivery.** Each event gets the next sequence number (1, 2, 3 … with no gaps) and goes into a fixed-size ring. `subscribe(after:)` returns a `Replay` of retained events after the agent's cursor, `missed` (how many after the cursor were already evicted), and `epochChanged` (the cursor came from an earlier app launch). Replay and live registration happen in one actor step with no suspension point, so nothing falls between them or appears in both.

The promise behind the counts: once `flush()` has closed every window, the `occurrences` in the published events add up to exactly the number of reports the feed processed. `OccurrenceAudit.isBalanced(events:accepted:)` checks it, and the tests run the audit against two deliberately broken coalescers (one forgets repeats, one counts them twice) and require it to fail.

## Use it

```swift
// Package.swift
.package(url: "https://github.com/rajatslakhina/agent-incident-feed.git", from: "1.0.0")
```

```swift
#if DEBUG
import IncidentFeed

let incidents = IncidentPipeline()   // 512-report intake, 256-event log, standard redaction, 2 s windows

// From any thread, without await:
incidents.report(.serverError(site: "FeedLoader.fetch", method: "GET", url: response.url?.absoluteString ?? "", status: 503))

// In the transport that forwards events to the agent (your MCP server):
let subscription = await incidents.subscribe(after: savedCursor)
for event in subscription.replay.events { try forward(event.jsonData()) }
for await event in subscription.events { try forward(event.jsonData()); savedCursor = event.cursor }
#endif
```

Because the module is empty in Release, every `import IncidentFeed` and every use must sit inside `#if DEBUG` in your app too; otherwise the Release build fails to compile. That compile error is intended: it is the earliest point at which a leak can be caught.

Call `tick()` on a timer (the demo uses 250 ms) so a window closes even when no new report arrives. A host that wants to drive the feed from its own loop sets `FeedConfiguration(drain: .manual)` and calls `processPending()` itself.

## The release gate

`scripts/check-release-strip.sh` builds the package in Debug and Release and scans every object file of the target. Release must contain 0 symbols with `IncidentFeed` in the name and 0 copies of the event name `network.5xx`; Debug must contain at least one of each, which proves the scan is looking at the right files. `scripts/check-release-strip-selftest.sh` adds one source file without the `#if DEBUG` wrapper to a copy of the package and requires the gate to fail with its own "reached a Release build" verdict (a build error would not count). CI runs both on every push.

The demo repository runs the same kind of check on the finished app: it builds `Demo.app` in Debug and Release and scans every file in each bundle.

Why compile it out rather than switch it off at run time: a runtime flag still ships the code, the event names and the redaction rules in the binary, and a flag can be flipped. SwiftPM can make a target dependency conditional on platform (and, from Swift 6.1, on package traits), but not on build configuration, so `#if DEBUG` around the whole module is the mechanism that works for both SwiftPM and Xcode consumers.

## Design decisions and what was rejected

| Decision | Rejected alternative | Why |
|---|---|---|
| Leading-edge window: first report sent at once, count sent when the window closes | Trailing debounce (send once things go quiet) | A debounce delays the first signal for as long as the storm lasts, which is exactly when the agent should start looking. |
| | Token bucket / rate limit | A rate limiter drops reports without telling anyone. The window keeps every report counted. |
| Refuse new reports when the intake is full, count them, and say so in the next event | Block the reporter until there is room | The reporter may be a hang watchdog or a network callback; blocking it would make the debugging tool cause the hang it is meant to report. |
| | Drop the oldest queued report | The start of a storm is the most useful part, and coalescing makes later identical reports redundant anyway. |
| `NSLock` intake in front of an actor | Actor only | A watchdog thread cannot `await` synchronously. `Mutex` would need iOS 18; the package supports iOS 17. |
| FNV-1a 64 fingerprint | `Hasher` | Seeded per process, so every launch would look like a new bug. |
| | SHA-256 (CryptoKit) | Identity here is not adversarial; a 64-bit non-cryptographic hash is enough for a debugging session and keeps the hot path cheap. Collisions are possible in principle (see limits). |
| Ring log with sequence numbers and a random epoch per launch | Unbounded log | Memory would grow with the length of the debugging session. |
| | Persist events to disk | A relaunch is a new process with new state; the epoch says so honestly instead of pretending continuity. |
| Allowlist of evidence keys | Denylist of known-secret keys | A denylist misses the header nobody thought of. |

## Honest limits

- **No MCP server or transport ships.** IncidentFeed produces `AgentEvent`s and their JSON; forwarding them to Claude Code is your MCP server's job, built with an MCP SDK for Swift. The documentation page above says which servers can offer events but does not describe the event message format, so this package does not guess it. Delivery from an app on the Simulator to Claude Code on the same Mac has not been demonstrated here.
- **No detectors ship.** There is no hang watchdog, MetricKit subscriber or URLSession hook. The app reports what it observes; the demo measures its own 300 ms main-thread block.
- **Redaction reduces prompt-injection risk; it does not remove it.** A value under an allowed key (a decoding path, an assertion message, a signature you build) can still carry text an attacker controls if you put server-controlled strings there. Sanitizing removes control and bidi characters and caps length; it does not judge meaning.
- **Counts can be lower bounds.** When the intake is full, reports are refused (and counted); `intakeDropsSincePreviousEvent` says so. The audit only balances after `flush()`, and only for an agent that holds every event since launch.
- **A slow subscriber loses its oldest undelivered events** once its buffer (`bufferLimit`, default 64) is full. The jump in `sequence` shows the gap, and the agent can refill it with `subscribe(after:)` only while those events are still in the log.
- **A relaunch loses the old epoch's tail.** `epochChanged` tells the agent; nothing from the previous process can be recovered.
- **Time must be monotonic.** If the clock you inject goes backwards, elapsed time counts as zero and the window stays open longer (no trap). Each report costs O(`maxTracked`) work, which is why that bound is small (default 128).
- **Fingerprints are 64-bit.** Two different incidents could collide and be counted as one; unlikely at debugging scale, not impossible.
- **The gate covers the configurations it builds.** It checks the package's Release configuration and the demo's Release app. A custom configuration that defines `DEBUG` (a "Staging" build, say) would include the feed, and needs its own check.
- **Tests run in Debug.** `swift test` (the default, Debug) runs them; `swift test -c release` cannot compile them, because the module is empty.

## Before you wire this into a team's app

A lead should decide these before anyone writes the MCP binding: which machines may subscribe (developer Macs only, never CI runners with deploy keys); whether any allowed key could carry user content in your app (extend the allowlist key by key, never wholesale); what the agent may do in response (read-only inspection first; anything that changes state needs a person's approval); and which build configurations exist, so each one that is not Release gets its own gate.

## Verification

- `swift build -Xswiftc -warnings-as-errors` and `swift build -c release -Xswiftc -warnings-as-errors` from a clean `.build`, then `swift test`.
- `scripts/check-release-strip.sh` and `scripts/check-release-strip-selftest.sh`.
- `scripts/mutation-test.py`: flips boundary comparisons, clamps and counting steps (the full list is in the script), one at a time, and requires a test to fail. Run it in a clean clone of the commit. It reports a mutant that does not compile as BUILD-FAIL, not as a kill, and lists the mutants it does not try because no input can tell them apart.
- CI ([Actions](https://github.com/rajatslakhina/agent-incident-feed/actions)) runs on every push: Debug and Release builds with warnings as errors, the tests and both gate scripts on the newest Xcode on `macos-26`; an iOS Simulator build; and the same build, tests and gate on Xcode 16.4 (`macos-15`, selected explicitly and checked), the oldest toolchain this README claims.

The test count, the mutation result, the commit each was run on and the Simulator run for each release are in that release's [notes](https://github.com/rajatslakhina/agent-incident-feed/releases).

Requirements: Swift 6 tools (Xcode 16.4 or later), iOS 17 or macOS 14. MIT licensed.
