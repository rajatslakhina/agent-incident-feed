#!/bin/bash
# Proves the release gate can fail. It copies the package, adds one source file that is NOT
# wrapped in `#if DEBUG` (the realistic regression: someone adds a file and forgets the wrapper),
# and requires check-release-strip.sh to fail on the copy with its own "reached a Release build"
# verdict. A build error or an empty scan would also exit non-zero, so the exit code alone is
# not accepted. A gate that passes no matter what would be worse than no gate.
#
# Runs under macOS's bash 3.2. Usage, from the package root:  bash scripts/check-release-strip-selftest.sh
set -euo pipefail

if [ ! -f Package.swift ]; then
  echo "run from the package root (no Package.swift here)" >&2
  exit 2
fi

root="$(pwd)"
copy="$(mktemp -d)"
trap 'rm -rf "$copy"' EXIT
cp -R Package.swift Sources Tests scripts "$copy/"

cat > "$copy/Sources/IncidentFeed/Unwrapped.swift" <<'SWIFT'
// Deliberately outside `#if DEBUG`: this file must make the release gate fail.
public enum UnwrappedProbe {
    public static let eventName = "network.5xx"
}
SWIFT

cd "$copy"
if bash scripts/check-release-strip.sh > "$copy/gate.log" 2>&1; then
  cat "$copy/gate.log"
  echo "FAIL: the gate passed although Unwrapped.swift is not wrapped in #if DEBUG" >&2
  exit 1
fi
cat "$copy/gate.log"
if ! grep -q "FAIL: IncidentFeed code reached a Release build" "$copy/gate.log"; then
  echo "FAIL: the gate exited non-zero, but not because it found IncidentFeed code in Release" >&2
  exit 1
fi
cd "$root"
echo "PASS: the gate fails when a source file escapes #if DEBUG"
