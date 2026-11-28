#!/usr/bin/env bash
# bench/freeze-spec.sh: commit bench/SPEC.md and tag it spec-frozen, before any target measurement
# (bench/SPEC.md header, final.json checkpoint 12/7). Run once, from the Mac, by the main session.
#   bash bench/freeze-spec.sh
# Refuses when: SPEC.md has blanks, the tag exists, or bench/results/ already holds a tester.csv.
# Only bench/SPEC.md is staged (path given), so other work in progress is not swept into the commit.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SPEC="$REPO/bench/SPEC.md"
grep -q '____' "$SPEC" && { echo "SPEC.md has blanks" >&2; exit 1; }
git -C "$REPO" rev-parse -q --verify refs/tags/spec-frozen > /dev/null && { echo "tag spec-frozen exists" >&2; exit 1; }
if find "$REPO/bench/results" -name tester.csv 2> /dev/null | grep -q .; then
    echo "bench/results/ already has measurements; a freeze now would not be before them" >&2; exit 1
fi
sum=$(shasum -a 256 "$SPEC" | cut -d' ' -f1)
git -C "$REPO" add bench/SPEC.md
git -C "$REPO" commit -m "bench: freeze measurement spec (SPEC.md sha256 $sum)" -- bench/SPEC.md
git -C "$REPO" tag -a spec-frozen -m "bench/SPEC.md frozen before any target measurement, sha256 $sum"
echo "spec-frozen $(git -C "$REPO" log -1 --format=%cI spec-frozen) sha256 $sum"
python3 -I "$REPO/bench/check.py" --frozen
