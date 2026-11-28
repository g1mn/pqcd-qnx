#!/usr/bin/env bash
set -euo pipefail

OPENSSL="${OPENSSL:-/opt/homebrew/opt/openssl@3.5/bin/openssl}"
if ! command -v "$OPENSSL" >/dev/null 2>&1; then
    if command -v openssl >/dev/null 2>&1; then
        OPENSSL="openssl"
    else
        echo "Error: OpenSSL binary not found." >&2
        exit 69
    fi
fi

if ! "$OPENSSL" list -signature-algorithms 2>/dev/null | grep -q "ML-DSA-65"; then
    echo "Error: OpenSSL does not support ML-DSA-65 signature algorithm." >&2
    exit 69
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

usage() {
    cat <<EOF
Usage: $0 <command> [arguments...]

Commands:
  keygen [--keydir D]
  sign <payload> <bundle_dir> [--keydir D]
  tamper <bundle_dir> <out_dir> --what payload|manifest|sig
  verify <bundle_dir> [--keydir D | --pk <ota-signer.spki.der>]
  demo
  --selftest
EOF
    exit 64
}

cmd_keygen() {
    local keydir="$REPO_ROOT/ext/ota-keys"
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --keydir)
                [[ $# -ge 2 ]] || usage
                keydir="$2"
                shift 2
                ;;
            *)
                usage
                ;;
        esac
    done

    local keyfile="$keydir/ota-signer.key.pem"
    local spkifile="$keydir/ota-signer.spki.der"
    local pkfile="$keydir/ota-signer.pk"

    if [[ -e "$keyfile" || -e "$spkifile" || -e "$pkfile" ]]; then
        echo "Key files already exist in $keydir, refusing to overwrite." >&2
        exit 73
    fi

    mkdir -p "$keydir"
    (
        umask 077
        "$OPENSSL" genpkey -algorithm ML-DSA-65 -out "$keyfile"
    )
    "$OPENSSL" pkey -in "$keyfile" -pubout -outform DER -out "$spkifile"

    local spki_size
    spki_size="$(wc -c < "$spkifile" | tr -d ' ')"
    if [[ "$spki_size" -ne 1974 ]]; then
        echo "Unexpected SPKI size: $spki_size (expected 1974)" >&2
        exit 1
    fi

    # Verify 22-byte SPKI header
    local expected_hdr="308207b2300b0609608648016503040312038207a100"
    local actual_hdr
    actual_hdr="$(python3 -I -c '
import sys
with open(sys.argv[1], "rb") as f:
    print(f.read(22).hex())
' "$spkifile")"
    if [[ "$actual_hdr" != "$expected_hdr" ]]; then
        echo "SPKI header mismatch: got $actual_hdr, expected $expected_hdr" >&2
        exit 1
    fi

    # Extract 1952 raw bytes
    python3 -I -c '
import sys
with open(sys.argv[1], "rb") as fin:
    fin.seek(22)
    pk = fin.read(1952)
with open(sys.argv[2], "wb") as fout:
    fout.write(pk)
' "$spkifile" "$pkfile"
    local pk_size
    pk_size="$(wc -c < "$pkfile" | tr -d ' ')"
    if [[ "$pk_size" -ne 1952 ]]; then
        echo "Extracted public key size is $pk_size, expected 1952" >&2
        exit 1
    fi
}

cmd_sign() {
    [[ $# -ge 2 ]] || usage
    local payload="$1"
    local bundle_dir="$2"
    shift 2

    local keydir="$REPO_ROOT/ext/ota-keys"
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --keydir)
                [[ $# -ge 2 ]] || usage
                keydir="$2"
                shift 2
                ;;
            *)
                usage
                ;;
        esac
    done

    [[ -f "$payload" ]] || { echo "Payload not found: $payload" >&2; exit 64; }

    if [[ -d "$bundle_dir" ]]; then
        if [[ "$(ls -A "$bundle_dir")" ]]; then
            echo "Bundle directory $bundle_dir is not empty" >&2
            exit 64
        fi
    else
        mkdir -p "$bundle_dir"
    fi

    local keyfile="$keydir/ota-signer.key.pem"
    local spkifile="$keydir/ota-signer.spki.der"
    [[ -f "$keyfile" ]] || { echo "Key file not found: $keyfile" >&2; exit 64; }

    local name
    name="$(basename "$payload")"
    cp -p "$payload" "$bundle_dir/$name"

    local size
    size="$(wc -c < "$bundle_dir/$name" | tr -d ' ')"

    local sha256
    sha256="$("$OPENSSL" dgst -sha256 -r "$bundle_dir/$name" | awk '{print $1}')"

    local manifest="$bundle_dir/manifest.txt"
    printf "pqc-ota-bundle 1\nname %s\nsize %s\nsha256 %s\nsig-alg ML-DSA-65\n" "$name" "$size" "$sha256" > "$manifest"

    local sigfile="$bundle_dir/manifest.sig"
    "$OPENSSL" pkeyutl -sign -rawin -inkey "$keyfile" -in "$manifest" -out "$sigfile"

    local sig_size
    sig_size="$(wc -c < "$sigfile" | tr -d ' ')"
    if [[ "$sig_size" -ne 3309 ]]; then
        echo "Invalid signature size: $sig_size (expected 3309)" >&2
        exit 1
    fi

    local vres
    vres="$(cmd_verify "$bundle_dir" --pk "$spkifile")" || { echo "signed $bundle_dir but verify says: $vres" >&2; exit 1; }
    echo "signed $(basename "$bundle_dir") ($name, $size bytes, signature 3309 bytes), verify: $vres"
}

cmd_tamper() {
    [[ $# -ge 4 ]] || usage
    local bundle_dir="$1"
    local out_dir="$2"
    shift 2

    local what=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --what)
                [[ $# -ge 2 ]] || usage
                what="$2"
                shift 2
                ;;
            *)
                usage
                ;;
        esac
    done

    [[ "$what" =~ ^(payload|manifest|sig)$ ]] || usage
    [[ -d "$bundle_dir" ]] || { echo "Bundle dir not found: $bundle_dir" >&2; exit 64; }

    mkdir -p "$out_dir"
    cp -r "$bundle_dir"/* "$out_dir"/

    local target_file=""
    if [[ "$what" == "manifest" ]]; then
        target_file="$out_dir/manifest.txt"
    elif [[ "$what" == "sig" ]]; then
        target_file="$out_dir/manifest.sig"
    elif [[ "$what" == "payload" ]]; then
        local manifest="$bundle_dir/manifest.txt"
        local name
        name="$(grep "^name " "$manifest" | cut -d' ' -f2)"
        target_file="$out_dir/$name"
    fi

    [[ -f "$target_file" ]] || { echo "Target file not found: $target_file" >&2; exit 64; }

    python3 -I -c "
import sys
path = sys.argv[1]
with open(path, 'rb') as f:
    data = bytearray(f.read())
offset = len(data) // 2
old_b = data[offset]
new_b = old_b ^ 0x01
data[offset] = new_b
with open(path, 'wb') as f:
    f.write(data)
print(f'Tampered {path}: offset={offset} before=0x{old_b:02x} after=0x{new_b:02x}')
" "$target_file"
}

cmd_verify() {
    [[ $# -ge 1 ]] || usage
    local bundle_dir="$1"
    shift

    local keydir="$REPO_ROOT/ext/ota-keys"
    local spkifile=""

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --keydir)
                [[ $# -ge 2 ]] || usage
                keydir="$2"
                shift 2
                ;;
            --pk)
                [[ $# -ge 2 ]] || usage
                spkifile="$2"
                shift 2
                ;;
            *)
                usage
                ;;
        esac
    done

    if [[ -z "$spkifile" ]]; then
        spkifile="$keydir/ota-signer.spki.der"
    fi

    local manifest="$bundle_dir/manifest.txt"
    local sigfile="$bundle_dir/manifest.sig"

    if [[ ! -f "$manifest" || ! -f "$sigfile" || ! -f "$spkifile" ]]; then
        echo "FAIL manifest"
        return 1
    fi

    # 1. Manifest format check: exactly 5 lines, correct keys, LF line endings
    local line_count
    line_count="$(wc -l < "$manifest" | tr -d ' ')"
    if [[ "$line_count" -ne 5 ]]; then
        echo "FAIL manifest"
        return 1
    fi

    # Check strict 5 lines
    local l1 l2 l3 l4 l5
    {
        read -r l1 || true
        read -r l2 || true
        read -r l3 || true
        read -r l4 || true
        read -r l5 || true
    } < "$manifest"

    if [[ "$l1" != "pqc-ota-bundle 1" ]]; then
        echo "FAIL manifest"
        return 1
    fi

    if [[ ! "$l2" =~ ^name\ ([A-Za-z0-9._-]+)$ ]]; then
        echo "FAIL manifest"
        return 1
    fi
    local name="${BASH_REMATCH[1]}"

    if [[ "$name" =~ ^\. ]]; then
        echo "FAIL name"
        return 1
    fi

    if [[ ! "$l3" =~ ^size\ ([0-9]+)$ ]]; then
        echo "FAIL manifest"
        return 1
    fi
    local size="${BASH_REMATCH[1]}"

    if [[ ! "$l4" =~ ^sha256\ ([0-9a-f]{64})$ ]]; then
        echo "FAIL manifest"
        return 1
    fi
    local sha256="${BASH_REMATCH[1]}"

    if [[ "$l5" != "sig-alg ML-DSA-65" ]]; then
        echo "FAIL manifest"
        return 1
    fi

    # The file must be exactly the five canonical lines (LF endings, nothing before or after)
    if ! printf 'pqc-ota-bundle 1\nname %s\nsize %s\nsha256 %s\nsig-alg ML-DSA-65\n' "$name" "$size" "$sha256" | cmp -s - "$manifest"; then
        echo "FAIL manifest"
        return 1
    fi

    # Check sigfile size
    local sig_size
    sig_size="$(wc -c < "$sigfile" | tr -d ' ')"
    if [[ "$sig_size" -ne 3309 ]]; then
        echo "FAIL signature"
        return 1
    fi

    # 2. Signature verification
    if ! "$OPENSSL" pkeyutl -verify -rawin -pubin -keyform DER -inkey "$spkifile" -in "$manifest" -sigfile "$sigfile" >/dev/null 2>&1; then
        echo "FAIL signature"
        return 1
    fi

    # 3. Payload size check
    local payload="$bundle_dir/$name"
    if [[ ! -f "$payload" ]]; then
        echo "FAIL size"
        return 1
    fi

    local actual_size
    actual_size="$(wc -c < "$payload" | tr -d ' ')"
    if [[ "$actual_size" -ne "$size" ]]; then
        echo "FAIL size"
        return 1
    fi

    # 4. Digest check
    local actual_sha256
    actual_sha256="$("$OPENSSL" dgst -sha256 -r "$payload" | awk '{print $1}')"
    if [[ "$actual_sha256" != "$sha256" ]]; then
        echo "FAIL digest"
        return 1
    fi

    echo "OK"
    return 0
}

cmd_demo() {
    local keydir="$REPO_ROOT/ext/ota-keys"
    if [[ ! -d "$keydir" ]]; then
        cmd_keygen --keydir "$keydir"
    fi

    local payload="$REPO_ROOT/ext/liboqs-0.16.0.tar.gz"
    if [[ ! -f "$payload" ]]; then
        echo "Demo payload $payload does not exist." >&2
        exit 1
    fi

    local bundle_orig="$REPO_ROOT/ext/ota-bundle/liboqs-0.16.0"
    local bundle_tamp="$REPO_ROOT/ext/ota-bundle/liboqs-0.16.0-tampered-payload"

    # Reuse what an earlier demo made; sign refuses a non-empty bundle directory
    if [[ -f "$bundle_orig/manifest.sig" ]]; then
        echo "Bundle exists, not re-signed: $bundle_orig"
    else
        cmd_sign "$payload" "$bundle_orig" --keydir "$keydir"
    fi
    if [[ -d "$bundle_tamp" ]]; then
        echo "Tampered bundle exists, not re-made: $bundle_tamp"
    else
        cmd_tamper "$bundle_orig" "$bundle_tamp" --what payload
    fi

    echo "Verify original:"
    cmd_verify "$bundle_orig" --keydir "$keydir"
    echo "Verify tampered payload:"
    cmd_verify "$bundle_tamp" --keydir "$keydir" || true
}

cmd_selftest() {
    # global on purpose: the EXIT trap runs after this function's locals are gone
    SELFTEST_TMP="$(mktemp -d)"
    trap 'rm -r -- "$SELFTEST_TMP"' EXIT
    local tmpdir="$SELFTEST_TMP"

    local keydir="$tmpdir/keys"
    cmd_keygen --keydir "$keydir"

    local payload="$REPO_ROOT/ext/liboqs-0.16.0.tar.gz"
    if [[ ! -f "$payload" ]]; then
        payload="$tmpdir/dummy_payload.bin"
        "$OPENSSL" rand -out "$payload" 1048576
    fi

    local bundle_dir="$tmpdir/bundle"
    cmd_sign "$payload" "$bundle_dir" --keydir "$keydir" >/dev/null

    # Verify original
    local res_orig
    res_orig="$(cmd_verify "$bundle_dir" --keydir "$keydir")"
    echo "original: $res_orig"
    [[ "$res_orig" == "OK" ]] || { echo "selftest FAIL: original bundle did not verify"; exit 1; }

    # Tamper payload
    local bundle_tamp_payload="$tmpdir/b_tamp_payload"
    cmd_tamper "$bundle_dir" "$bundle_tamp_payload" --what payload >/dev/null
    local res_tp
    res_tp="$(cmd_verify "$bundle_tamp_payload" --keydir "$keydir" || true)"
    echo "tampered payload: $res_tp"
    [[ "$res_tp" == "FAIL digest" ]] || { echo "selftest FAIL: tampered payload result $res_tp"; exit 1; }

    # Tamper manifest
    local bundle_tamp_manifest="$tmpdir/b_tamp_manifest"
    cmd_tamper "$bundle_dir" "$bundle_tamp_manifest" --what manifest >/dev/null
    local res_tm
    res_tm="$(cmd_verify "$bundle_tamp_manifest" --keydir "$keydir" || true)"
    echo "tampered manifest: $res_tm"
    [[ "$res_tm" == "FAIL signature" || "$res_tm" == "FAIL manifest" ]] || { echo "selftest FAIL: tampered manifest result $res_tm"; exit 1; }

    # Tamper sig
    local bundle_tamp_sig="$tmpdir/b_tamp_sig"
    cmd_tamper "$bundle_dir" "$bundle_tamp_sig" --what sig >/dev/null
    local res_ts
    res_ts="$(cmd_verify "$bundle_tamp_sig" --keydir "$keydir" || true)"
    echo "tampered sig: $res_ts"
    [[ "$res_ts" == "FAIL signature" ]] || { echo "selftest FAIL: tampered signature result $res_ts"; exit 1; }

    # Bytes after the fifth line (no newline, so the line count stays 5) are refused
    local bundle_extra="$tmpdir/b_extra_bytes"
    cp -r "$bundle_dir" "$bundle_extra"
    printf 'x' >> "$bundle_extra/manifest.txt"
    local res_ex
    res_ex="$(cmd_verify "$bundle_extra" --keydir "$keydir" || true)"
    echo "trailing manifest bytes: $res_ex"
    [[ "$res_ex" == "FAIL manifest" ]] || { echo "selftest FAIL: trailing manifest bytes result $res_ex"; exit 1; }

    echo "selftest PASS"
    rm -r -- "$tmpdir"
    trap - EXIT
    exit 0
}

# Entry point
[[ $# -ge 1 ]] || usage

case "$1" in
    keygen)
        shift
        cmd_keygen "$@"
        ;;
    sign)
        shift
        cmd_sign "$@"
        ;;
    tamper)
        shift
        cmd_tamper "$@"
        ;;
    verify)
        shift
        cmd_verify "$@"
        ;;
    demo)
        cmd_demo
        ;;
    --selftest)
        cmd_selftest
        ;;
    *)
        usage
        ;;
esac
