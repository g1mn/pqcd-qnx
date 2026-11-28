#!/usr/bin/env bash
# Fetch the IETF Hackathon PQC certificate artifacts (R5) for the ML-DSA checks.
#
# Source: https://github.com/IETF-Hackathon/pqc-certificates, pinned to one commit.
# Partial clone (--filter=blob:none) with a sparse checkout, so only the files
# below are downloaded (about 12 MB instead of the ~580 MB repository):
#   providers/*/artifacts_certs_r5.zip   per-implementation R5 certificate zips
#   license.txt, readme.md, docs/oid_mapping.md
# The ML-DSA certificates live inside those zips as <name>-<oid>_ta.der;
# split.py picks them out. Nothing fetched here is committed (ext/ is ignored).
#
# Usage:
#   bash conformance/ietf/fetch.sh          clone or update to the pinned commit
#   bash conformance/ietf/fetch.sh --check  no network: verify the existing checkout
# Env: PQC_CERTS_DIR overrides the checkout path (default <repo>/ext/pqc-certificates).
#
# Prints "commit <sha>" and "zips <n> <sha256 of the zip list>". Two runs must
# print the same lines.
set -euo pipefail

REPO_URL="https://github.com/IETF-Hackathon/pqc-certificates.git"
# master at 2026-11-02T04:13:12Z, "Update Seventh Sense R5 artifacts ... (#332)"
PIN="626d35ba421ece4eabd18316057480b619a130a4"
PATTERNS=(
  "/providers/*/artifacts_certs_r5.zip"
  "/license.txt"
  "/readme.md"
  "/docs/oid_mapping.md"
)

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEST="${PQC_CERTS_DIR:-$ROOT/ext/pqc-certificates}"
LIST="$DEST.zips.sha256"

mode="fetch"
case "${1:-}" in
  "") ;;
  --check) mode="check" ;;
  *) echo "usage: $0 [--check]" >&2; exit 64 ;;
esac

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}

if [ "$mode" = "fetch" ]; then
  if [ ! -d "$DEST/.git" ]; then
    mkdir -p "$(dirname "$DEST")"
    git clone --quiet --filter=blob:none --sparse --no-checkout "$REPO_URL" "$DEST"
  fi
  git -C "$DEST" sparse-checkout set --no-cone "${PATTERNS[@]}" 2>/dev/null
  if ! git -C "$DEST" cat-file -e "$PIN^{commit}" 2>/dev/null; then
    git -C "$DEST" fetch --quiet --filter=blob:none origin "$PIN"
  fi
  git -C "$DEST" -c advice.detachedHead=false checkout --quiet --detach "$PIN"
else
  [ -d "$DEST/.git" ] || { echo "missing checkout: $DEST (run without --check)" >&2; exit 2; }
fi

head="$(git -C "$DEST" rev-parse HEAD)"
if [ "$head" != "$PIN" ]; then
  echo "HEAD $head is not the pinned commit $PIN" >&2
  exit 2
fi
if [ -n "$(git -C "$DEST" status --porcelain)" ]; then
  echo "checkout has local changes: $DEST" >&2
  exit 2
fi

# Sorted list of zip hashes, relative paths, so the fingerprint does not depend on DEST.
tmp="$(mktemp)"
( cd "$DEST" && find providers -name artifacts_certs_r5.zip -type f | LC_ALL=C sort | while read -r f; do sha256 "$f"; done ) > "$tmp"
n="$(wc -l < "$tmp" | tr -d ' ')"
fp="$(sha256 "$tmp" | cut -d' ' -f1)"
if [ "$mode" = "check" ] && [ -f "$LIST" ] && ! cmp -s "$tmp" "$LIST"; then
  echo "zip hashes differ from $LIST" >&2
  rm -f "$tmp"
  exit 2
fi
mv "$tmp" "$LIST"

echo "commit $head"
echo "zips $n $fp"
