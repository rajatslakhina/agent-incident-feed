#!/bin/bash
# Proves the release gate can fail. For each probe it copies the package, adds one source file that
# is NOT wrapped in `#if DEBUG` (the realistic regression: someone adds a file and forgets the
# wrapper), and requires check-release-strip.sh to fail on the copy with its own "reached a Release
# build" verdict. A build error or an empty scan would also exit non-zero, so the exit code alone is
# not accepted. A gate that passes no matter what would be worse than no gate.
#
# Probe 1 holds a symbol and the event-name string. Probe 2 holds only a symbol (no event-name
# string), so it shows the `nm` symbol check works on its own, not only the `strings` check.
#
# Runs under macOS's bash 3.2. Usage, from the package root:  bash scripts/check-release-strip-selftest.sh
set -euo pipefail

if [ ! -f Package.swift ]; then
  echo "run from the package root (no Package.swift here)" >&2
  exit 2
fi

root="$(pwd)"

probe() {
  # $1 = probe name, $2 = Swift source of the unwrapped file
  local copy
  copy="$(mktemp -d)"
  cp -R "$root/Package.swift" "$root/Sources" "$root/Tests" "$root/scripts" "$copy/"
  printf '%s\n' "$2" > "$copy/Sources/IncidentFeed/Unwrapped.swift"
  if (cd "$copy" && bash scripts/check-release-strip.sh) > "$copy/gate.log" 2>&1; then
    cat "$copy/gate.log"
    echo "FAIL ($1): the gate passed although Unwrapped.swift is not wrapped in #if DEBUG" >&2
    rm -rf "$copy"
    exit 1
  fi
  cat "$copy/gate.log"
  if ! grep -q "FAIL: IncidentFeed code reached a Release build" "$copy/gate.log"; then
    echo "FAIL ($1): the gate exited non-zero, but not because it found IncidentFeed code in Release" >&2
    rm -rf "$copy"
    exit 1
  fi
  rm -rf "$copy"
  echo "ok ($1): the gate failed with its own verdict"
}

probe "symbol and event name" '// Deliberately outside `#if DEBUG`: this file must make the release gate fail.
public enum UnwrappedProbe {
    public static let eventName = "network.5xx"
}'

probe "symbol only" '// Deliberately outside `#if DEBUG`, and with no event-name string: only `nm` can catch it.
public enum UnwrappedProbe {
    public static func value() -> Int { 1 }
}'

echo "PASS: the gate fails when a source file escapes #if DEBUG (both probes)"
