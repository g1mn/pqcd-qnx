#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 ]]; then
    echo "Usage: $0 <bin_dir_with_ota_agent> [openssl_path]" >&2
    exit 64
fi

BIN_DIR="$1"
OPENSSL="${2:-${OPENSSL:-/opt/homebrew/opt/openssl@3.5/bin/openssl}}"
if ! command -v "$OPENSSL" >/dev/null 2>&1; then
    OPENSSL="openssl"
fi
export OPENSSL

OTA_AGENT="$BIN_DIR/ota-agent"
if [[ ! -x "$OTA_AGENT" ]]; then
    echo "ota-agent executable not found at $OTA_AGENT" >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SIGN_TOOL="$SCRIPT_DIR/../sign-bundle.sh"

tmpdir="$(mktemp -d)"
trap 'rm -r -- "$tmpdir"' EXIT

keydir="$tmpdir/keys"
bash "$SIGN_TOOL" keygen --keydir "$keydir"

payload="$tmpdir/payload.bin"
"$OPENSSL" rand -out "$payload" 262144

bundle_orig="$tmpdir/bundle_orig"
bash "$SIGN_TOOL" sign "$payload" "$bundle_orig" --keydir "$keydir"

bundle_tamp_payload="$tmpdir/bundle_tamp_payload"
bash "$SIGN_TOOL" tamper "$bundle_orig" "$bundle_tamp_payload" --what payload >/dev/null

bundle_tamp_manifest="$tmpdir/bundle_tamp_manifest"
bash "$SIGN_TOOL" tamper "$bundle_orig" "$bundle_tamp_manifest" --what manifest >/dev/null

bundle_tamp_sig="$tmpdir/bundle_tamp_sig"
bash "$SIGN_TOOL" tamper "$bundle_orig" "$bundle_tamp_sig" --what sig >/dev/null

install_dir="$tmpdir/install"
mkdir -p "$install_dir"

# Test 1: Original bundle should be INSTALLED and match source file
out1="$("$OTA_AGENT" -b direct: -k "$keydir/ota-signer.pk" -i "$install_dir" "$bundle_orig")"
echo "Test 1: $out1"
if [[ ! "$out1" =~ "OTA RESULT INSTALLED" ]]; then
    echo "FAIL: expected INSTALLED" >&2
    exit 1
fi
if ! cmp -s "$payload" "$install_dir/payload.bin"; then
    echo "FAIL: installed payload does not match original" >&2
    exit 1
fi

# Test 2: Tampered payload -> REJECTED digest
set +e
out2="$("$OTA_AGENT" -b direct: -k "$keydir/ota-signer.pk" -i "$install_dir" "$bundle_tamp_payload")"
rc2=$?
set -e
echo "Test 2: $out2"
if [[ $rc2 -ne 2 || ! "$out2" =~ "reason=digest" ]]; then
    echo "FAIL: expected rc=2 and reason=digest, got rc=$rc2: $out2" >&2
    exit 1
fi

# Test 3: Tampered manifest -> REJECTED signature
set +e
out3="$("$OTA_AGENT" -b direct: -k "$keydir/ota-signer.pk" -i "$install_dir" "$bundle_tamp_manifest")"
rc3=$?
set -e
echo "Test 3: $out3"
if [[ $rc3 -ne 2 || ! "$out3" =~ "reason=signature" && ! "$out3" =~ "reason=manifest" ]]; then
    echo "FAIL: expected rc=2 and reason=signature/manifest, got rc=$rc3: $out3" >&2
    exit 1
fi

# Test 4: Tampered signature -> REJECTED signature
set +e
out4="$("$OTA_AGENT" -b direct: -k "$keydir/ota-signer.pk" -i "$install_dir" "$bundle_tamp_sig")"
rc4=$?
set -e
echo "Test 4: $out4"
if [[ $rc4 -ne 2 || ! "$out4" =~ "reason=signature" ]]; then
    echo "FAIL: expected rc=2 and reason=signature, got rc=$rc4: $out4" >&2
    exit 1
fi

# Test 5: Dry-run -n -> VERIFIED and no file installed
install_dry="$tmpdir/install_dry"
mkdir -p "$install_dry"
out5="$("$OTA_AGENT" -b direct: -k "$keydir/ota-signer.pk" -i "$install_dry" -n "$bundle_orig")"
echo "Test 5: $out5"
if [[ ! "$out5" =~ "OTA RESULT VERIFIED" ]]; then
    echo "FAIL: expected VERIFIED" >&2
    exit 1
fi
if [[ -f "$install_dry/payload.bin" ]]; then
    echo "FAIL: dry run installed file into destination" >&2
    exit 1
fi

# Test 6: validly signed but non-canonical manifest ("size +N") -> REJECTED manifest (signature checked first, then strict parse)
bundle_badman="$tmpdir/bundle_badman"
cp -r "$bundle_orig" "$bundle_badman"
psize="$(wc -c < "$payload" | tr -d ' ')"
psha="$("$OPENSSL" dgst -sha256 -r "$payload" | awk '{print $1}')"
printf 'pqc-ota-bundle 1\nname payload.bin\nsize +%s\nsha256 %s\nsig-alg ML-DSA-65\n' "$psize" "$psha" > "$bundle_badman/manifest.txt"
"$OPENSSL" pkeyutl -sign -rawin -inkey "$keydir/ota-signer.key.pem" -in "$bundle_badman/manifest.txt" -out "$bundle_badman/manifest.sig"
set +e
out6="$("$OTA_AGENT" -b direct: -k "$keydir/ota-signer.pk" -i "$install_dry" "$bundle_badman")"
rc6=$?
set -e
echo "Test 6: $out6"
if [[ $rc6 -ne 2 || ! "$out6" =~ "reason=manifest" ]]; then
    echo "FAIL: expected rc=2 and reason=manifest, got rc=$rc6: $out6" >&2
    exit 1
fi

# Test 7: payload replaced by a symlink to the same bytes -> REJECTED io
bundle_link="$tmpdir/bundle_link"
cp -r "$bundle_orig" "$bundle_link"
rm -- "$bundle_link/payload.bin"
ln -s "$payload" "$bundle_link/payload.bin"
set +e
out7="$("$OTA_AGENT" -b direct: -k "$keydir/ota-signer.pk" -i "$install_dry" "$bundle_link")"
rc7=$?
set -e
echo "Test 7: $out7"
if [[ $rc7 -ne 2 || ! "$out7" =~ "reason=io" ]]; then
    echo "FAIL: expected rc=2 and reason=io, got rc=$rc7: $out7" >&2
    exit 1
fi
if [[ -n "$(ls -A "$install_dry")" ]]; then
    echo "FAIL: rejected bundles left files in the install directory" >&2
    exit 1
fi

echo "e2e PASS"
rm -r -- "$tmpdir"
trap - EXIT
exit 0
