#!/usr/bin/env bash
# Offline test of vm/target-smoke.sh with test doubles: fake SDP env, fake qcc (host cc), fake mkqnximage
# (smoke-double/), fake QEMU (a sleep), fake target ssh (runs on this host, uname says QNX test-double).
# Needs a Linux host (pgrep -a, timeout, /proc/meminfo). No network, no SDP, no license, no VM. NOT QNX evidence.
# From the workstation, on an x86_64 Linux host through a job wrapper that copies vm/ and brings the log back:
#   <job wrapper> qnx-smoke-selftest <copy of vm/ parent> \
#     'bash vm/selftest/smoke-selftest.sh'
# Cases (mode, double settings -> expected exit and path):
#   minimal-ok      --auto                                  -> 0 minimal
#   pub-rejected    --auto, .pub identity refused           -> 0 minimal (second identity form)
#   build-fails     --auto, minimal build fails             -> 0 qsti (unpack, rebuild with key, boot)
#   no-ip           --auto, minimal boots without an IP     -> 0 qsti, minimal outputs kept as *-minimal
#   ip-late         --minimal, getip finds nothing twice    -> 0 minimal (asked again, 11-16 VM run)
#   all-fail        --auto, minimal build fails, no QSTI    -> 1 none, canonical files say "not produced"
#   qsti-no-room    --auto, minimal build fails, disk short -> 1 none, QSTI not unpacked (11-16 disk full)
#   not-qnx         --minimal, hello built without __QNX__  -> 1 none
#   help-missing    --auto, --getip missing from --help     -> 3
# Exit 0 when every case matches.
set -uo pipefail
VM="$(cd "$(dirname "$0")/.." && pwd)"
ST="$VM/selftest"
T="$(mktemp -d "${TMPDIR:-/tmp}/qnx-smoke-selftest.XXXXXX")"
fails=0

mkdir -p "$T/bin" "$T/double/bin" "$T/double/target-bin" "$T/double/target-root" "$T/sdp/host/usr/bin"
cp "$ST/qnx-double/qnxsdp-env.sh" "$T/sdp/qnxsdp-env.sh"
cp "$ST/qnx-double/qcc" "$T/sdp/host/usr/bin/qcc"
cp "$ST/qnx-double/qemu-system-x86_64" "$T/double/bin/"
cp "$ST/qnx-double/uname" "$T/double/target-bin/uname"
cp "$ST/qnx-double/ssh" "$ST/smoke-double/mkqnximage" "$T/bin/"
printf '#!/bin/sh\necho "arp test double"\n' > "$T/bin/arp"   # target-smoke.sh checks for arp (getip needs it)
printf '#!/bin/sh\nexec cc -D__QNX__=800 "$@"\n' > "$T/bin/cc-qnx"
chmod +x "$T/bin/"* "$T/double/bin/"* "$T/double/target-bin/uname" "$T/sdp/host/usr/bin/qcc"

# run_case <name> <mode> <expected exit> <expected path> [VAR=value ...]
run_case() {
    local name="$1" mode="$2" want_rc="$3" want_path="$4" home rc got; shift 4
    home="$T/home-$name"
    mkdir -p "$home"
    if [ "${QSTI:-1}" = 1 ]; then
        mkdir -p "$T/sdp-$name/images/qemu"
        cp "$ST/smoke-double/unpack_qemu_image.sh" "$T/sdp-$name/images/qemu/"
    fi
    env -i PATH="$T/bin:/usr/bin:/bin" HOME="$home" TERM=dumb \
        QNX_SDP_DIR="$T/sdp" QNX_QSTI_DIR="$T/sdp-$name/images/qemu" QNX_DOUBLE_DIR="$T/double" \
        QCC_SHIM_LOG="$T/qcc-$name.log" QCC_SHIM_CC="${CC_FOR_CASE:-$T/bin/cc-qnx}" GETIP_TIMEOUT=15 QSTI_MIN_FREE_GB=0 "$@" \
        bash "$VM/target-smoke.sh" "$mode" > "$T/$name.out" 2>&1
    rc=$?
    got=$(grep -h 'RESULT target-smoke' "$home/qnx-env/target-smoke.txt" 2>/dev/null | tail -1 | grep -o 'path=[a-z]*' | cut -d= -f2)
    if [ "$rc" = "$want_rc" ] && { [ "$want_path" = "-" ] || [ "$got" = "$want_path" ]; }; then
        echo "PASS $name (exit $rc, path ${got:-none})"
    else
        echo "FAIL $name: exit $rc (want $want_rc), path ${got:-none} (want $want_path)"
        sed 's/^/    /' "$T/$name.out" | tail -15
        fails=$((fails + 1))
    fi
}

run_case minimal-ok --auto 0 minimal
H="$T/home-minimal-ok/qnx-env"
grep -q 'built with qcc, __QNX__=800' "$H/hello.txt" && grep -q 'QNX test-double' "$H/target-uname.txt" \
    && grep -q 'ssh-ident=.*\.pub --build' "$H/mkqnximage-cmd.txt" && grep -q '^dev_kvm' "$H/dev-kvm.txt" \
    && echo "PASS minimal-ok evidence files" || { echo "FAIL minimal-ok evidence files"; fails=$((fails + 1)); }
run_case pub-rejected --auto 0 minimal SMOKE_REJECT_PUB=1
grep -q 'build ok .* --ssh-ident=qnx_target_ed25519$' "$T/home-pub-rejected/qnx-env/target-smoke.txt" \
    && echo "PASS pub-rejected used the private key path" || { echo "FAIL pub-rejected identity"; fails=$((fails + 1)); }
run_case build-fails --auto 0 qsti SMOKE_FAIL_BUILD=minimal
[ -d "$T/sdp-build-fails/images/qemu/qemu" ] && grep -q '^\[qsti\]' "$T/home-build-fails/qnx-env/ssh.txt" \
    && echo "PASS build-fails unpacked and proved the QSTI image" || { echo "FAIL build-fails QSTI evidence"; fails=$((fails + 1)); }
run_case no-ip --auto 0 qsti SMOKE_NO_IP=minimal
[ -f "$T/home-no-ip/qnx-env/qemu-cmdline-minimal.txt" ] \
    && echo "PASS no-ip kept the minimal attempt aside" || { echo "FAIL no-ip set_aside"; fails=$((fails + 1)); }
run_case ip-late --minimal 0 minimal SMOKE_IP_AFTER=2
grep -q 'target ip 127.0.0.1 after .* 3 getip call' "$T/home-ip-late/qnx-env/target-smoke.txt" \
    && echo "PASS ip-late asked getip again" || { echo "FAIL ip-late retry"; fails=$((fails + 1)); }
QSTI=0 run_case all-fail --auto 1 none SMOKE_FAIL_BUILD=minimal
grep -q 'not produced' "$T/home-all-fail/qnx-env/target-uname.txt" \
    && echo "PASS all-fail marks missing evidence" || { echo "FAIL all-fail markers"; fails=$((fails + 1)); }
run_case qsti-no-room --auto 1 none SMOKE_FAIL_BUILD=minimal QSTI_MIN_FREE_GB=999999
[ ! -d "$T/sdp-qsti-no-room/images/qemu/qemu" ] && grep -q 'FAIL \[qsti\] .* GB free' "$T/home-qsti-no-room/qnx-env/target-smoke.txt" \
    && echo "PASS qsti-no-room did not unpack" || { echo "FAIL qsti-no-room"; fails=$((fails + 1)); }
CC_FOR_CASE=cc run_case not-qnx --minimal 1 none
run_case help-missing --auto 3 - SMOKE_HELP_DROP=--getip

# No fake QEMU may outlive the cases.
sleep 1
if pgrep -f "$T/double/bin/qemu-system-x86_64" > /dev/null; then
    echo "FAIL fake qemu still running"; fails=$((fails + 1))
    pkill -f "$T/double/bin/qemu-system-x86_64" || true
else
    echo "PASS no fake qemu left"
fi
rm -f /tmp/qnx-smoke-hello
case "$T" in */qnx-smoke-selftest.*) rm -r -- "$T" ;; esac
echo "RESULT smoke-selftest fails=$fails"
[ "$fails" -eq 0 ]
