#!/usr/bin/env bash
# Get liboqs 0.16.0 into ext/ and check its SHA-256 before anything uses it.
#   port/fetch-liboqs.sh                  find or download the tarball, verify, unpack to ext/liboqs-0.16.0/
#   port/fetch-liboqs.sh --check          verify only, unpack nothing
#   port/fetch-liboqs.sh --from-github    skip local copies and download the GitHub tag archive
# Local copies tried in order: ext/liboqs-0.16.0.tar.gz, $LIBOQS_TARBALL, $HOME/work/pqc-2026/kit/liboqs-0.16.0.tar.gz.
# On a hash mismatch it writes the received hash and source to ext/fetch-liboqs.mismatch.txt and exits 2.
# The upstream source is never committed (ext/ and *.tar.gz are in .gitignore). liboqs is MIT licensed.
set -euo pipefail

VER=0.16.0
SHA=162d5b510518ee5f285f82fa1f16402a885176e818bf1b1a4c3c91c9a2f01eae
URL="https://github.com/open-quantum-safe/liboqs/archive/refs/tags/$VER.tar.gz"
ROOT=$(cd "$(dirname "$0")/.." && pwd)
EXT="${LIBOQS_EXT_DIR:-$ROOT/ext}"
TAR="$EXT/liboqs-$VER.tar.gz"
TMP="$EXT/.download-$$.tar.gz"

check=0; github=0
for a in "$@"; do
  case "$a" in
    --check) check=1 ;;
    --from-github) github=1 ;;
    -h|--help) sed -n 2,8p "$0"; exit 0 ;;
    *) echo "unknown option: $a" >&2; exit 64 ;;
  esac
done

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

mkdir -p "$EXT"
trap 'rm -f "$TMP"' EXIT

src=""; file=""
if [ "$github" = 0 ]; then
  for c in "$TAR" "${LIBOQS_TARBALL:-}" "$HOME/work/pqc-2026/kit/liboqs-$VER.tar.gz"; do
    if [ -n "$c" ] && [ -f "$c" ]; then src="$c"; file="$c"; break; fi
  done
fi
if [ -z "$file" ]; then
  curl -fsSL --retry 3 -o "$TMP" "$URL"
  src="$URL"; file="$TMP"
fi

got=$(sha256 "$file")
if [ "$got" != "$SHA" ]; then
  printf 'date=%s\nsource=%s\ngot=%s\nexpected=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$src" "$got" "$SHA" > "$EXT/fetch-liboqs.mismatch.txt"
  [ "$file" = "$TMP" ] && mv "$TMP" "$EXT/liboqs-$VER.mismatch.tar.gz"
  echo "MISMATCH sha256=$got expected=$SHA source=$src (recorded in $EXT/fetch-liboqs.mismatch.txt)" >&2
  exit 2
fi
echo "MATCH sha256=$got source=$src"

[ "$check" = 1 ] && exit 0

if [ "$file" != "$TAR" ]; then
  if [ "$file" = "$TMP" ]; then mv "$TMP" "$TAR"; else cp "$file" "$TAR"; fi
fi
if [ ! -d "$EXT/liboqs-$VER" ]; then
  tar -xzf "$TAR" -C "$EXT"
fi
test -f "$EXT/liboqs-$VER/CMakeLists.txt"
echo "unpacked $EXT/liboqs-$VER"
