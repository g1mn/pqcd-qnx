#!/usr/bin/env bash
# QX10 test double run: vm/loop.sh in its qnx mode on a Linux rehearsal host, with every QNX piece replaced.
# Checks the qnx code paths of loop.sh (SDP env sourcing, qcc cross build through the CMake toolchain file,
# acvp_oqs and pqcd 'make qnx' with qcc, the archiver lookup, mkqnximage --run/--getip/--stop, the ssh master,
# pushing files with 'cat >', running tests, KAT and ACVP over ssh) before paid VM time. NOT QNX evidence.
# Started by vm/cycle.sh with QNX_CYCLE_DOUBLE=1 --target ssh:<alias> (QNX_LOOP_HOME is set by it):
#   bash src/vm/selftest/qnx-double/run.sh <round-id>
# Doubles (this folder), installed under $QNX_LOOP_HOME/double/:
#   qnxsdp-env.sh  sets QNX_HOST/QNX_TARGET and reads an unset variable (loop.sh must source it without set -u)
#   qcc            drops QNX-only options (-V<target>, -Wc,-isysroot, --sysroot, -lsocket), answers -V and
#                  -print-prog-name=ar, adds -D__QNXNTO__ so CMake identifies it as QCC, runs the host cc
#   mkqnximage     --run starts a fake qemu-system-x86_64 (sleep), --getip prints 127.0.0.1, --stop kills it
#   ssh            target ssh: -N/-O succeed, a command runs in /bin/sh on this host with /data/pqc mapped
#                  into the double folder and a uname that says QNX test-double
# The host binaries are Linux x86_64 ELF files, so every number in this round is a Linux number.
set -euo pipefail
ID="${1:?usage: $0 <round-id>}"
# x86_64 hosts only. The toolchain file says x86_64, so liboqs adds x86 sources (fips202x4.h includes
# immintrin.h) and the host cc of an arm64 host stops there: seen on the dev Mac on 11-11 (build exit 2,
# "This header is only meant to be used on x86 and x64 architecture").
[ "$(uname -m)" = x86_64 ] || { echo "qnx-double needs an x86_64 host, this is $(uname -m)" >&2; exit 2; }
LH="${QNX_LOOP_HOME:?QNX_LOOP_HOME is set by vm/cycle.sh}"
HERE="$(cd "$(dirname "$0")" && pwd)"
D="$LH/double"
REAL_HOME="$HOME"

# Fresh double tree each round (only inside $LH/double).
if [ -d "$D" ]; then
    real=$(cd "$D" && pwd -P)
    case "$real" in "$(cd "$LH" && pwd -P)"/double) rm -r -- "$real" ;; *) echo "refusing to remove $real" >&2; exit 2 ;; esac
fi
mkdir -p "$D/sdp/host/usr/bin" "$D/sdp/target/usr/include" "$D/img/output" "$D/bin" "$D/target-bin" \
    "$D/target-root/data" "$D/target-root/tmp" "$D/home/.ssh" "$D/home/qnx-env" "$D/home/qnx-img/x86_64/output" \
    "$D/sdp/images/qemu/qemu/output"
# loop.sh picks the image folder from the last passing target-smoke.sh result (QNX_IMG_DIR is not set here):
# QNX_DOUBLE_SMOKE_PATH=qsti (default) -> $SDP/images/qemu/qemu, minimal -> ~/qnx-img/x86_64.
echo "[double] RESULT target-smoke status=0 path=${QNX_DOUBLE_SMOKE_PATH:-qsti} accel=tcg-or-unknown" \
    > "$D/home/qnx-env/target-smoke.txt"
cp "$HERE/qnxsdp-env.sh" "$D/sdp/qnxsdp-env.sh"
cp "$HERE/qcc" "$D/sdp/host/usr/bin/qcc"
cp "$HERE/mkqnximage" "$HERE/ssh" "$HERE/qemu-system-x86_64" "$D/bin/"
cp "$HERE/uname" "$D/target-bin/uname"
chmod 755 "$D/sdp/host/usr/bin/qcc" "$D/bin/"* "$D/target-bin/uname"
# loop.sh only checks that the target key file exists; the double ssh never reads it.
echo "placeholder for the vm/loop.sh test double, not a key" > "$D/home/.ssh/qnx_target_ed25519"
chmod 600 "$D/home/.ssh/qnx_target_ed25519"

export QNX_DOUBLE_DIR="$D"
export QCC_SHIM_LOG="$LH/out/$ID/qcc-calls.txt"
export QNX_SDP_DIR="$D/sdp" GETIP_TIMEOUT=60
unset QNX_IMG_DIR
# QNX_DOUBLE_NO_DATA=1: the double target has no writable /data, so loop.sh must fall back to /tmp/pqc.
export QNX_DOUBLE_NO_DATA="${QNX_DOUBLE_NO_DATA:-0}"
export QNX_LOOP_MODE=qnx
export QNX_LOOP_EVIDENCE_KIND="test double on a Linux host (fake qcc, fake mkqnximage, fake target ssh), not QNX evidence"
# cmake and ninja from the QX03 venv; the doubles come first.
export PATH="$D/bin:$REAL_HOME/jobs/qnx-tools/.venv/bin:$PATH"
export HOME="$D/home"
mkdir -p "$LH/out/$ID"
: > "$QCC_SHIM_LOG"
exec bash "$LH/src/vm/loop.sh" "$ID"
