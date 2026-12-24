# IncidentFeed

**Gives your iOS app's Debug build an incident feed that a coding agent can subscribe to through an MCP server you provide: two events per storm window instead of hundreds, evidence cut down to an allowlist of sanitized, length-capped fields, and the whole feed compiled out of Release builds.**

IncidentFeed is a Debug-only incident pipeline for an iOS app. App code reports hangs, main-thread blocks, 5xx storms, decode failures, memory warnings and soft assertions from any thread. The pipeline redacts the evidence, gives each incident a stable fingerprint, coalesces repeats, numbers the events and keeps a short log, so an agent that disconnects can resume and learn exactly what it missed within the same app launch (after a relaunch it learns only that a relaunch happened). Every source file is wrapped in `#if DEBUG`; `scripts/check-release-strip.sh` checks with `nm` and `strings` that a Release build contains none of it, and CI is set up to run it on every push to main and every pull request.

Demo app: [agent-incident-feed-demo-app](https://github.com/rajatslakhina/agent-incident-feed-demo-app), a SwiftUI console that runs these scenarios on the iOS Simulator and consumes this package as a version-pinned remote dependency.

![The demo app after a storm of 400 503s for different user ids (one incident): 402 reports became 4 events, listed with the storm as one opened event and one window_closed event counting 399 repeats](docs/storm.png)

*The companion demo on the iOS 27.3 Simulator (Debug build). 400 503s for different user ids (one incident) from a background thread, one 300 ms main-thread block and one decode failure: 402 reports, 4 events. The "agent" in the demo is an in-app subscriber.*

## Why this matters

Claude Code can now subscribe to events from MCP servers that offer them, so an app that pushes its own incidents means the agent no longer has to poll the simulator to find out something broke. Two lines of Claude Code's documentation, plus one requirement of my own, shaped the design:

- *"Subscribe only to events from servers you trust. An event can contain text that other people wrote to steer Claude, known as prompt injection, among other risks. Claude can act on an event with your current permissions while you’re away."* A 5xx body, a server error message or a user's display name is exactly that kind of text, so the pipeline keeps an allowlist of evidence and drops everything else.
- *"Claude stops responding to events after 20 responses without a message from you."* A storm of 400 503s for different user ids (one incident) must not spend that budget in one second, so repeats of the same incident are coalesced into one count. (Different incidents are not merged; see the limits.)
- My own requirement: the feed is a debugging surface into a running app. It must not exist in the binary you ship, and that should be checked by a machine rather than promised in a code review.

What the beta requires today ([Claude Code docs: Subscribe to events from an MCP server](https://code.claude.com/docs/en/mcp#mcp-events) · [Claude changelog, 15 Dec 2026](https://claude.com/changelog/mcp-event-subscriptions-in-claude-code)):

- a public beta that may change, opt-in on Pro, Max and Ultra plans, with a claude.ai sign-in;
- Claude Code v2.1.345 or later, started in a local terminal with `CLAUDE_CODE_EXPERIMENTAL_MCP_EVENTS=1`, in an interactive session with Code Mode off;
- no LLM gateway, with feature-flag fetching on, and a model that supports auto mode (some permission modes cannot subscribe);
- "an HTTP or stdio server on protocol revision 2026-07-28" that you add to Claude Code yourself (claude.ai connectors aren't supported yet).

**Why not let the agent read `os_log`?** It can, and for free-form debugging it should. But a log stream gives the agent every line the app and the system print, including the response bodies and user data that logging code tends to include, with no notion of "the same failure again" and no way to say what was missed. An agent tailing logs has to poll, de-duplicate and guess. This pipeline hands it a few typed, redacted, numbered events (about 400 bytes of JSON each; at most a few KB when every cap is reached: 12 values, a site and a signature of up to 160 bytes each), and a count of what it lost within the same launch.

## What happens to one report

```
any thread ──report()──▶ Intake ──▶ IncidentPipeline actor ────────────────────────────▶ subscribers
 (no await)              bounded      redact → sanitize → fingerprint → coalesce → log    AsyncStream per
                         queue,       (allowlist) (control,  (FNV-1a)    (window)  (ring,  agent, replay
                         one lock            bidi, length)                         seq #)  from a cursor
```

1. **Intake.** `report(_:)` is `nonisolated` and synchronous: a hang watchdog thread or a URLSession delegate queue calls it without `await`. A lock-protected queue of fixed capacity takes the report and its timestamp. When the queue is full the report is refused, counted per kind, and the next event carries `intakeDropsSincePreviousEvent`, so the agent knows its counts are lower bounds. Only the first report of a batch schedules a drain on the actor (tested), not one task per report.
2. **Redaction** fails closed. `RedactionPolicy.standard` keeps exactly ten keys (`method`, `path` as an endpoint shape, `status`, `durationMs`, `thread`, `decoder.type`, `decoder.codingPath`, `memory.footprintMB`, `assertion`, `screen`). Anything else, such as `Authorization`, a response body or a message, is dropped and counted. `EndpointShape` keeps a URL's host and path and drops scheme, port, user info, query and fragment. In the path it replaces all-digit segments (`{n}`), UUIDs, 16+ hex digits, email-like segments, 12+ characters containing a digit (`{token}`) and segments over 32 bytes; other segments (slugs, usernames, short tokens) and the host are kept. Every kept value, and the site and signature shown in the event, has control, format (including bidi overrides such as U+202E) and line-separator characters replaced, and is capped in UTF-8 bytes (default 160) without splitting a Unicode scalar (a combining mark or an emoji sequence can still be cut or broken apart). Path rules are matched on the percent-decoded segment (every valid `%XX`, repeatedly; malformed escapes are left in place), so `a%40b.co`, `a%2540b.co` and `a%40b.co%ZZ` are emails too, as are the fullwidth and small at signs; a segment still changing after 16 decoding passes is redacted, and a URL with a scheme but no host (`file:///…`) is `{unparsable}`.
3. **Fingerprint.** FNV-1a 64 over kind, site and signature (sanitized, before the length cap). It is the same on every launch, so the agent can tell "still broken" from "new bug". `Hasher` is seeded per process; the tests pin published FNV-1a vectors, which a seeded hash cannot match.
4. **Coalescing.** `WindowCoalescer` sends the first report of a fingerprint at once (`opened`), counts repeats for `windowMs`, then sends one `window_closed` event with the count. 400 503s for different user ids (one incident) inside one window cost two events. It tracks at most `maxTracked` fingerprints; making room evicts the least recently seen one and sends its pending count (`evicted`) instead of losing it.
5. **Log and delivery.** Each event gets the next sequence number (1, 2, 3 … with no gaps) and goes into a fixed-size ring. `subscribe(after:)` returns a `FeedReplay` of retained events after the agent's cursor, `missed` (how many after the cursor were already evicted), and `epochChanged` (the cursor came from an earlier app launch). Replay and live registration happen in one actor step with no suspension point, so nothing falls between them or appears in both, unless the subscriber's own buffer later overflows (the jump in `sequence` shows it).

One event, as an MCP server would forward it (`AgentEvent.jsonData()`, keys sorted, `schemaVersion` 1). This one is the storm's `window_closed` event, copied from a Simulator run of the demo with the epoch shortened:

```json
{"attributes":{"method":"GET","path":"api.example.com/v2/users/{n}/feed","status":"503"},"epoch":"3FA11162-…","fingerprint":"008e4267662ac35c","firstSeenMs":181,"intakeDropsSincePreviousEvent":0,"kind":"network.5xx","lastSeenMs":187,"occurrences":399,"reason":"window_closed","schemaVersion":1,"sequence":4,"signature":"GET api.example.com/v2/users/{n}/feed 503","site":"FeedLoader.fetch"}
```

Nothing in the library is Claude-specific: any MCP client that supports events, or any other transport, can consume `AgentEvent` JSON.

The promise behind the counts: once `flush()` has closed every window, the `occurrences` in the published events add up to exactly the number of reports the pipeline processed. `OccurrenceAudit.isBalanced(events:accepted:)` checks it, and only accepts a complete record: one epoch, sequences 1, 2, 3 … with no gap and no duplicate. The tests run the audit against two deliberately broken coalescers (one forgets repeats, one counts them twice) and against duplicated, gapped and mixed-launch records, and require it to fail.

## Use it

```swift
// Package.swift
.package(url: "https://github.com/rajatslakhina/agent-incident-feed.git", from: "1.0.0")
```

```swift
#if DEBUG
import IncidentFeed

let incidents = IncidentPipeline()   // 512-report intake, 256-event log, standard redaction, 2 s windows

// From any thread, without await. Pass the URL you requested: after a redirect,
// `response.url` is chosen by the server.
incidents.report(.serverError(site: "FeedLoader.fetch", method: "GET", url: requestURL.absoluteString, status: 503))

// In the transport that forwards events to the agent (your MCP server):
func run(from saved: EventCursor?) async throws {
    var cursor = saved
    while true {
        let subscription = await incidents.subscribe(after: cursor)
        let replay = subscription.replay
        if replay.missed > 0 || replay.epochChanged {
            try tellAgent(missed: replay.missed, newLaunch: replay.epochChanged)
        }
        // The first live event must be this one, even when the replay is empty.
        var expected = (replay.events.last?.sequence ?? replay.headSequence) &+ 1
        for event in replay.events {
            try forward(event.jsonData())
            cursor = event.cursor                    // replayed events move the cursor too
            persist(event.cursor)                    // a transport restart in this launch resumes here
        }
        var gap = false
        for await event in subscription.events {
            guard event.sequence == expected else { gap = true; break }   // the buffer overflowed
            try forward(event.jsonData())
            cursor = event.cursor
            persist(event.cursor)
            expected &+= 1
        }
        await incidents.unsubscribe(subscription.id)
        if !gap { return }                           // the stream ended; otherwise refill from the log
    }
}
#endif
```

`forward`, `tellAgent` and `persist` are yours. Within one app launch, restarting `run(from:)` with the last persisted cursor delivers every event still in the log at least once (an event forwarded but not yet persisted is sent again). A crash or relaunch of the app ends the epoch: the in-memory log is gone, and the next subscribe only reports `epochChanged`. The tests run this loop (with `forward`, `tellAgent` and `persist` recording what they receive), including the `tellAgent` branch for evicted events and for a cursor from another launch, against a burst of 100 events into a 4-slot buffer and require every sequence to arrive, in order, exactly once. The module still exists in Release but is empty, so a bare `import IncidentFeed` compiles there while every use of its types does not. Wrap the import and every use in `#if DEBUG`; the compile error on an unwrapped use is intended, because it is the earliest point at which a leak can be caught.

Call `tick()` on a timer (the demo uses 250 ms) so a window closes even when no new report arrives. A host that wants to drive the pipeline from its own loop sets `FeedConfiguration(drain: .manual)` and calls `processPending()` itself.

## The release gate

`scripts/check-release-strip.sh` builds the package in Debug and Release and scans every object file of the target. Release must contain 0 symbols with `IncidentFeed` in the name and 0 copies of the event name `network.5xx`; Debug must contain at least one of each, which proves the scan is looking at the right files. `scripts/check-release-strip-selftest.sh` adds one source file without the `#if DEBUG` wrapper to a copy of the package and requires the gate to fail with its own "reached a Release build" verdict (a build error would not count); it does this twice, and the second file holds only a symbol and no event-name string, so the `nm` check is shown to work on its own. CI is configured to run both on every push to main and every pull request.

The demo repository runs the same kind of check on the finished app: it builds `Demo.app` in the Debug and Release configurations for the iOS Simulator and scans every file in each bundle. It does not archive a device build.

Why compile it out rather than switch it off at run time: a runtime flag still ships the code, the event names and the redaction rules in the binary, and a flag can be flipped. SwiftPM can make a target dependency conditional on platform (and, from Swift 6.1, on package traits), but not on build configuration, so `#if DEBUG` around the whole module is the mechanism that works for both SwiftPM and Xcode consumers.

## Design decisions and what was rejected

| Decision | Rejected alternative | Why |
|---|---|---|
| Leading-edge window: first report sent at once, count sent when the window closes | Trailing debounce (send once things go quiet) | A debounce delays the first signal for as long as the storm lasts, which is exactly when the agent should start looking. |
| | Shared token bucket / rate limit | A shared bucket lets a storm of one incident delay or suppress the first report of a different incident. A per-fingerprint leading-edge window sends every new incident at once and still counts every repeat. (A bucket can be plugged in through `IncidentCoalescing` if you want both.) |
| Refuse new reports when the intake is full, count them, and say so in the next event | Block the reporter until there is room | The reporter may be a hang watchdog or a network callback; blocking it would make the debugging tool cause the hang it is meant to report. |
| | Drop the oldest queued report | The start of a storm is the most useful part, and coalescing makes later identical reports redundant anyway. |
| `NSLock` intake in front of an actor | Actor only | A watchdog thread cannot `await` synchronously. |
| | `Mutex` or `OSAllocatedUnfairLock` | `Mutex` needs iOS 18 and the package supports iOS 17. `OSAllocatedUnfairLock` (iOS 16) would work as well; the critical section is a few instructions and uncontended locking is cheap either way, so the choice does not matter here. |
| FNV-1a 64 fingerprint | `Hasher` | Seeded per process, so every launch would look like a new bug. |
| | SHA-256 (CryptoKit) | Identity here is not adversarial; a 64-bit non-cryptographic hash is enough for a debugging session and keeps the hot path cheap. Collisions are possible in principle (see limits). |
| Ring log with sequence numbers and a random epoch per launch | Unbounded log | Memory would grow with the length of the debugging session. |
| | Persist events to disk | Evidence would sit on disk after the session, outside the redaction-only path, and a relaunched app would hand the agent stale state as if it were current. The epoch tells the agent honestly that a relaunch happened. |
| Allowlist of evidence keys | Denylist of known-secret keys | A denylist misses the header nobody thought of. |
| An in-process, Debug-only feed | An issue tracker's MCP server (a crash and error SDK that already fingerprints and groups) | Those see an incident after it has been batched, uploaded and grouped on a third party's servers (typically seconds to minutes later), which sends app data off the machine, and the SDK usually ships in Release unless you exclude it. |
| Reject any `schemaVersion` other than the current one when decoding | Decode whatever arrives | A consumer would read a newer shape as if it were this one. |

## Honest limits

- **No MCP server or transport ships.** IncidentFeed produces `AgentEvent`s and their JSON; forwarding them to Claude Code is your MCP server's job, built with an MCP SDK for Swift. The documentation page above says which servers can offer events but does not describe the event message format, so this package does not guess it. Delivery from an app on the Simulator to Claude Code on the same Mac has not been demonstrated here, and the library has not yet been run in a production app.
- **No detectors ship.** There is no hang watchdog, MetricKit subscriber or URLSession hook. The app reports what it observes; the demo measures its own 300 ms main-thread block.
- **Redaction reduces prompt-injection risk; it does not remove it.** `EndpointShape` keeps the host and any path segment its rules do not match: a slug, a username such as `rajat.lakhina`, a token shorter than 12 characters, a letters-only token of up to 32 bytes, or words placed in the path. Every standard key except `path` is kept verbatim (`method`, `status`, `durationMs`, `thread`, `decoder.type`, `decoder.codingPath`, `memory.footprintMB`, `assertion`, `screen`), and so are `site` and the signature: each can carry up to 160 bytes of any text. Sanitizing removes control and bidi characters and caps length; it does not judge meaning. Kept path segments stay percent-encoded. `EndpointShape` is idempotent only for hosts that contain a dot, are `localhost` or are a bracketed IPv6 literal.
- **What the agent receives leaves the machine.** Events a transport forwards become part of the agent's context, so they are sent to the model provider and kept in the session's transcript under your plan's retention.
- **A sustained storm still costs events.** A failure that lasts longer than one window costs two events per window (default 2 s, so about 60 a minute per incident; a test pins this), which can use up the 20-response budget in under a minute. Raise `windowMs`, or plug in a back-off coalescer through `IncidentCoalescing`.
- **Coalescing only merges identical fingerprints.** There is no global rate limit: 50 different incidents send 50 `opened` events. When more distinct fingerprints than `maxTracked` (default 128) churn inside one window, a report can cost two events (`evicted` and `opened`; a test pins this). A signature built from raw ids defeats coalescing entirely; build it from shapes, as `IncidentReport.serverError` does.
- **The intake bounds the number of reports, not their size.** Raw attribute values (including ones the allowlist will drop) sit in memory until the next drain.
- **Counts can be lower bounds.** When the intake is full, reports are refused (and counted); `intakeDropsSincePreviousEvent` says so. The audit only balances after `flush()`, and only for a complete record since launch.
- **A slow subscriber loses its oldest undelivered events** once its buffer (`bufferLimit`, default 64) is full. The jump in `sequence` shows the gap, and the transport can refill it with `subscribe(after:)` (as in the example above) only while those events are still in the log.
- **A relaunch loses the old epoch's tail.** `epochChanged` tells the agent; nothing from the previous process can be recovered.
- **Time must be monotonic.** If the clock you inject goes backwards, elapsed time counts as zero and the window stays open longer (no trap). The clock is called while the intake lock is held, so it must be fast and must never call `report(_:)`. Each report costs O(`maxTracked` · log `maxTracked`) work in the worst case, which is why that bound is small.
- **Fingerprints are 64-bit.** Two different incidents could collide and be counted as one; unlikely at debugging scale, not impossible.
- **Adding a case to any public enum is a breaking change** (`IncidentKind` and `EmissionReason` also break decoding of `AgentEvent`; `RedactionPolicy.Rule` and `FeedDrainMode` break exhaustive switches), so it needs a major version.
- **The gate covers the configurations it builds.** It checks the package's Release configuration and the demo's Release app built for the Simulator. A build made with the Debug configuration and handed to testers contains the feed. Custom configurations (a "Staging" build, say) have not been tested; run the gate on each one you ship.
- **Tests run in Debug.** `swift test` (the default, Debug) runs them; `swift test -c release` cannot compile them, because the module is empty.

## Before you wire this into a team's app

A lead should decide these before anyone writes the MCP binding: which machines may subscribe (developer Macs only, never CI runners with deploy keys); whether any allowed key could carry user content in your app (extend the allowlist key by key, never wholesale); where the forwarded events go and how long they are kept, since they become model input and transcript content; what the agent may do in response (read-only inspection first; anything that changes state needs a person's approval); and which build configurations exist, so each one that is not Release gets its own gate.

## Verification

- `swift build -Xswiftc -warnings-as-errors` and `swift build -c release -Xswiftc -warnings-as-errors` from a clean `.build`, then `swift test`.
- `scripts/check-release-strip.sh` and `scripts/check-release-strip-selftest.sh`.
- `scripts/mutation-test.py`: flips boundary comparisons, clamps and counting steps (the full list is in the script), one at a time, and requires a test to fail. Run it in a clean clone of the commit. It prints the commit it ran on, reports a mutant that does not compile as BUILD-FAIL rather than as a kill, and lists the mutants it does not try because no input can tell them apart.
- CI ([Actions](https://github.com/rajatslakhina/agent-incident-feed/actions)) is configured to run on every push to main and every pull request: Debug and Release builds with warnings as errors, the tests and both gate scripts with the `macos-26` image's default Xcode (the job prints its version); an iOS Simulator build; and the same builds, tests and both gate scripts with Xcode 16.4 (`macos-15`, selected explicitly and checked), the oldest toolchain this README claims.

The test count, the mutation result, the commit each was run on, the CI result and the Simulator run for each release are in that release's [notes](https://github.com/rajatslakhina/agent-incident-feed/releases).

Requirements: Swift 6 tools (Xcode 16.4 or later), iOS 17 or macOS 14. MIT licensed.
