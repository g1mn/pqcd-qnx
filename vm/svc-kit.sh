#!/usr/bin/env bash
# QX12: build the kit/ folder that vm/svc.sh reads, on the Mac. No QNX license, no network.
#   bash vm/svc-kit.sh <kit dir, must not exist>
# Contents (generated data and public files only):
#   liboqs-0.16.0.tar.gz                 the upstream release (SHA-256 checked)
#   acvp/cases/dsa65_sigver_pure.tsv     ACVP-Server ML-DSA-65 sigVer, external interface (QX02 extract)
#   acvp/cases-mutated/...               the same with flipped expectations (self-test copy)
#   ietf/ietf-cases.tsv, ietf/cases/<impl>/<level>/{tbs.bin,sig.bin,pk.raw,tamper-sig.bin,tamper-tbs.bin}
#   ota/ota-signer.pk, ota/ota-bundle/, ota/ota-bundle-tampered/
# The OTA bundles are signed here with OpenSSL 3.5 (Ubuntu 22.04 and 24.04 ship 3.0, which has no ML-DSA).
# The signer key is made in a temp folder for this kit and removed; only its public key goes into the kit.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KIT="${1:-}"
[ -n "$KIT" ] || { echo "usage: $0 <kit dir>" >&2; exit 64; }
[ ! -e "$KIT" ] || { echo "$KIT exists" >&2; exit 64; }
WANT=162d5b510518ee5f285f82fa1f16402a885176e818bf1b1a4c3c91c9a2f01eae
TAR="$REPO/ext/liboqs-0.16.0.tar.gz"
[ -f "$TAR" ] || TAR="$REPO/remote/linux-base/work/src/ext/liboqs-0.16.0.tar.gz"
[ "$(shasum -a 256 "$TAR" | cut -d' ' -f1)" = "$WANT" ] || { echo "liboqs tarball SHA-256 mismatch: $TAR" >&2; exit 65; }
CASES="$REPO/conformance/acvp/build-out"
[ -f "$CASES/cases/dsa65_sigver_pure.tsv" ] || CASES="$REPO/remote/linux-base/work/acvp"
IETF="$REPO/ext/ietf-cases"
[ -f "$REPO/ext/ietf-cases.tsv" ] && [ -d "$IETF" ] || { echo "run conformance/ietf/fetch.sh and split.py first (QX07)" >&2; exit 66; }

mkdir -p "$KIT/acvp/cases" "$KIT/acvp/cases-mutated" "$KIT/ietf/cases" "$KIT/ota"
cp "$TAR" "$KIT/liboqs-0.16.0.tar.gz"
cp "$CASES/cases/dsa65_sigver_pure.tsv" "$KIT/acvp/cases/"
cp "$CASES/cases-mutated/dsa65_sigver_pure.tsv" "$KIT/acvp/cases-mutated/"
cp "$REPO/ext/ietf-cases.tsv" "$KIT/ietf/ietf-cases.tsv"
n=0
for d in "$IETF"/*/*/; do
    rel="${d#"$IETF"/}"; rel="${rel%/}"
    mkdir -p "$KIT/ietf/cases/$rel"
    for f in tbs.bin sig.bin pk.raw tamper-sig.bin tamper-tbs.bin; do cp "$d$f" "$KIT/ietf/cases/$rel/$f"; done
    n=$((n + 1))
done

TMPK="$(mktemp -d)"
trap 'rm -r -- "$TMPK"' EXIT
bash "$REPO/ota/sign-bundle.sh" keygen --keydir "$TMPK" > /dev/null
bash "$REPO/ota/sign-bundle.sh" sign "$TAR" "$KIT/ota/ota-bundle" --keydir "$TMPK"
bash "$REPO/ota/sign-bundle.sh" tamper "$KIT/ota/ota-bundle" "$KIT/ota/ota-bundle-tampered" --what payload > /dev/null
cp "$TMPK/ota-signer.pk" "$KIT/ota/ota-signer.pk"
echo "verify good: $(bash "$REPO/ota/sign-bundle.sh" verify "$KIT/ota/ota-bundle" --pk "$TMPK/ota-signer.spki.der")"
echo "verify tampered: $(bash "$REPO/ota/sign-bundle.sh" verify "$KIT/ota/ota-bundle-tampered" --pk "$TMPK/ota-signer.spki.der" || true)"
echo "kit $KIT: sigver $(grep -vc '^#' "$KIT/acvp/cases/dsa65_sigver_pure.tsv") cases, ietf $n certificates, $(du -sh "$KIT" | cut -f1)"
