#!/bin/bash
# The release gate: proves no IncidentFeed code or event-name string reaches a Release build.
#
# It builds the package twice, Debug and Release, into a scratch directory, then scans every
# object file of the IncidentFeed target with `nm` (symbols) and `strings` (literals).
#
#   Release must contain 0 IncidentFeed symbols and 0 copies of the event name "network.5xx".
#   Debug must contain at least 1 of each. That second check is what keeps the gate honest:
#   if the build layout changes and the scan looks in the wrong place, Debug finds nothing too,
#   and the script fails instead of passing on an empty search.
#
# Runs under macOS's bash 3.2. Usage, from the package root:  bash scripts/check-release-strip.sh
set -euo pipefail

if [ ! -f Package.swift ]; then
  echo "run from the package root (no Package.swift here)" >&2
  exit 2
fi

scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

count_in() {
  # $1 = build path, $2 = configuration. Prints "<objects> <symbols> <strings>".
  local objects symbols literals
  objects=$(find "$1" -path "*IncidentFeed*" -name "*.o" | wc -l | tr -d ' ')
  symbols=$(find "$1" -path "*IncidentFeed*" -name "*.o" -exec nm {} \; 2>/dev/null | grep -c "IncidentFeed" || true)
  literals=$(find "$1" -path "*IncidentFeed*" -name "*.o" -exec strings {} \; 2>/dev/null | grep -c "network\.5xx" || true)
  echo "$objects $symbols $literals"
}

for configuration in debug release; do
  if ! swift build -c "$configuration" --build-path "$scratch/$configuration" > "$scratch/$configuration.log" 2>&1; then
    echo "swift build -c $configuration failed:" >&2
    tail -40 "$scratch/$configuration.log" >&2
    exit 1
  fi
done

read -r debug_objects debug_symbols debug_literals <<< "$(count_in "$scratch/debug" debug)"
read -r release_objects release_symbols release_literals <<< "$(count_in "$scratch/release" release)"

echo "debug:   $debug_objects object files, $debug_symbols IncidentFeed symbols, $debug_literals event-name strings"
echo "release: $release_objects object files, $release_symbols IncidentFeed symbols, $release_literals event-name strings"

if [ "$debug_objects" -eq 0 ] || [ "$debug_symbols" -eq 0 ] || [ "$debug_literals" -eq 0 ]; then
  echo "FAIL: the scan found nothing in Debug, so it is not looking at the right files" >&2
  exit 1
fi
if [ "$release_objects" -eq 0 ]; then
  echo "FAIL: no Release object files found to scan" >&2
  exit 1
fi
if [ "$release_symbols" -ne 0 ] || [ "$release_literals" -ne 0 ]; then
  echo "FAIL: IncidentFeed code reached a Release build" >&2
  exit 1
fi
echo "PASS: IncidentFeed compiles out of Release"
