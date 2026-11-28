#!/usr/bin/env bash
# Runs ON the QNX build VM. One build-files run for the qnx-ports PR draft (I43):
#   1 liboqs 0.16.0 cloned next to build-files (README step), compared with the r1 tarball tree when present
#   2 QNX_PROJECT_ROOT override checked with make -n (environment and command line)
#   3 make -C build-files/ports/liboqs install JLEVEL=4 (both variants, default install root $QNX_TARGET)
#   4 x86_64 test programs from nto-x86_64-o/build-port pushed to the mkqnximage target and run there
#     (test_kem x3, test_sig x3, kat_check.py 12 checks). No speed runs, no timings written.
#   5 files the install wrote under $QNX_TARGET removed again (install_manifest.txt), only when absent before
# Layout: ~/bf-run/ws/build-files (pushed from the Mac), ~/bf-run/ws/liboqs (cloned), ~/bf-run/out (evidence).
set -uo pipefail
R="$HOME/bf-run"; WS="$R/ws"; OUT="$R/out"; BF="$WS/build-files"; PORT="$BF/ports/liboqs"
SDP="${QNX_SDP_DIR:-$HOME/qnx800}"
IMG="$HOME/qnx-img/x86_64"
KEY="$HOME/.ssh/qnx_target_ed25519"; KH="$HOME/.ssh/known_hosts.qnx-target"
KATPY="$R/kat_check.py"
TAR="$HOME/qnx-loop/kit/liboqs-0.16.0.tar.gz"
TAR_SHA=162d5b510518ee5f285f82fa1f16402a885176e818bf1b1a4c3c91c9a2f01eae
GETIP_TIMEOUT=600
mkdir -p "$OUT"
: > "$OUT/steps.tsv"
log() { echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] $*" >> "$OUT/run.txt"; }
step() { printf '%s\t%s\t%s\n' "$1" "$2" "${3:-}" >> "$OUT/steps.tsv"; log "STEP $1 $2 ${3:-}"; }
target_up=0; ssh_master=""
finish() {
    local rc=$?
    if [ -n "$ssh_master" ]; then ssh -o "ControlPath=$HOME/.ssh/bf-run-%C" -O exit "root@$ssh_master" > /dev/null 2>&1 || true; fi
    if [ "$target_up" = 1 ]; then (cd "$IMG" && mkqnximage --stop >> "$OUT/target-run.log" 2>&1) || true; fi
    date -u '+%Y-%m-%dT%H:%M:%SZ' > "$OUT/DONE"
    exit "$rc"
}
trap finish EXIT

# ---- 0 environment (no uname -a: the kernel string names the cloud) ----
set +u
# shellcheck disable=SC1091
. "$SDP/qnxsdp-env.sh" > "$OUT/qnxsdp-env.txt" 2>&1; rc=$?
set -u
command -v qcc > /dev/null || { step env FAIL "qcc not in PATH (rc=$rc)"; exit 1; }
{
    echo "date_utc $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    echo "host_os $(lsb_release -ds 2>/dev/null) $(uname -m)"
    echo "nproc $(nproc)"
    echo "qcc_V"; qcc -V 2>&1 | head -10
    echo "QNX_HOST $QNX_HOST"; echo "QNX_TARGET $QNX_TARGET"
    echo "cmake $(cmake --version | head -1)"
    echo "make $(make --version | head -1)"
    echo "git $(git --version)"
    if [ -e /dev/kvm ]; then echo "dev_kvm present"; else echo "dev_kvm absent"; fi
} > "$OUT/env.txt"
(cd "$BF" && find . -type f | LC_ALL=C sort | xargs sha256sum) > "$OUT/build-files.sha256"
step env PASS "qcc $(qcc -V 2>&1 | grep -c gcc_nto) targets"

# ---- 1 liboqs source: git clone --branch 0.16.0 next to build-files ----
cd "$WS" || exit 1
rm -rf "$WS/liboqs"
if git clone -q --depth 1 --branch 0.16.0 https://github.com/open-quantum-safe/liboqs.git liboqs > "$OUT/clone.txt" 2>&1; then
    { echo "clone ok"; echo "head $(git -C liboqs rev-parse HEAD)"; echo "describe $(git -C liboqs describe --tags 2>&1)"; } >> "$OUT/clone.txt"
    src=clone
elif [ -f "$TAR" ] && [ "$(sha256sum "$TAR" | cut -d' ' -f1)" = "$TAR_SHA" ]; then
    mkdir -p "$WS/liboqs" && tar -xzf "$TAR" -C "$WS/liboqs" --strip-components=1
    echo "clone failed, used r1 tarball sha256=$TAR_SHA" >> "$OUT/clone.txt"
    src=tarball
else
    step source FAIL "clone failed and no r1 tarball"; exit 1
fi
if [ "$src" = clone ] && [ -f "$TAR" ]; then
    T="$R/tarcmp"; rm -rf "$T"; mkdir -p "$T"
    if [ "$(sha256sum "$TAR" | cut -d' ' -f1)" = "$TAR_SHA" ]; then
        tar -xzf "$TAR" -C "$T" --strip-components=1
        if diff -rq -x .git "$WS/liboqs" "$T" > "$OUT/clone-vs-tarball.txt" 2>&1; then
            echo "RESULT same tree as the r1 tarball (sha256 $TAR_SHA), .git excluded" >> "$OUT/clone-vs-tarball.txt"
        else
            echo "RESULT differs from the r1 tarball" >> "$OUT/clone-vs-tarball.txt"
        fi
    fi
    rm -rf "$T"
fi
step source PASS "$src $(git -C liboqs rev-parse --short HEAD 2>/dev/null)"

# ---- 2 QNX_PROJECT_ROOT override (dry run, x86_64 variant) ----
{
    echo "## default"
    make -n -C "$PORT/nto-x86_64-o" install 2>&1 | grep -E 'cmake .*-DCMAKE_TOOLCHAIN_FILE' | head -1 | awk '{print $NF}'
    echo "## environment QNX_PROJECT_ROOT=/opt/elsewhere/liboqs"
    QNX_PROJECT_ROOT=/opt/elsewhere/liboqs make -n -C "$PORT/nto-x86_64-o" install 2>&1 | grep -E 'cmake .*-DCMAKE_TOOLCHAIN_FILE' | head -1 | awk '{print $NF}'
    echo "## command line QNX_PROJECT_ROOT=/opt/cmdline/liboqs"
    make -n -C "$PORT/nto-x86_64-o" install QNX_PROJECT_ROOT=/opt/cmdline/liboqs 2>&1 | grep -E 'cmake .*-DCMAKE_TOOLCHAIN_FILE' | head -1 | awk '{print $NF}'
} > "$OUT/project-root.txt"
rm -rf "$PORT/nto-x86_64-o/build-port"
if grep -qx '/opt/elsewhere/liboqs' "$OUT/project-root.txt" && grep -qx '/opt/cmdline/liboqs' "$OUT/project-root.txt"; then
    step project_root PASS "env and command line both reach cmake"
else
    step project_root FAIL "see project-root.txt"
fi

# ---- 3 the build-files run ----
pre=()
for p in "$QNX_TARGET/usr/local/include/oqs" "$QNX_TARGET/x86_64/usr/local/lib/liboqs.a" \
         "$QNX_TARGET/aarch64le/usr/local/lib/liboqs.a" "$QNX_TARGET/x86_64/usr/local/lib/cmake/liboqs" \
         "$QNX_TARGET/aarch64le/usr/local/lib/cmake/liboqs"; do
    if [ -e "$p" ]; then pre+=("$p"); echo "present_before $p"; else echo "absent_before $p"; fi
done > "$OUT/install-root-before.txt"
cd "$WS" || exit 1
make -C build-files/ports/liboqs install JLEVEL=4 > "$OUT/make-install.log" 2>&1
mrc=$?
echo "make_install_exit $mrc" > "$OUT/build-status.txt"
echo "command make -C build-files/ports/liboqs install JLEVEL=4 (cwd ~/bf-run/ws, liboqs at ~/bf-run/ws/liboqs)" >> "$OUT/build-status.txt"
echo "warnings $(grep -c 'warning:' "$OUT/make-install.log")" >> "$OUT/build-status.txt"
for v in nto-x86_64-o nto-aarch64-le; do
    B="$PORT/$v/build-port"
    {
        echo "## $v"
        for f in lib/liboqs.a tests/test_kem tests/test_sig tests/kat_kem tests/kat_sig include/oqs/oqsconfig.h; do
            if [ -f "$B/$f" ]; then echo "BIN $f $(sha256sum "$B/$f" | cut -d' ' -f1)"; else echo "MISSING $f"; fi
        done
        [ -f "$B/tests/test_kem" ] && file -b "$B/tests/test_kem" | sed 's/, BuildID\[[^]]*\]=[0-9a-f]*//; s/^/file test_kem: /'
        [ -f "$B/install_manifest.txt" ] && echo "installed $(wc -l < "$B/install_manifest.txt") files"
    } >> "$OUT/build-status.txt"
    if [ -f "$B/CMakeCache.txt" ]; then
        grep -E '^(OQS_[A-Z0-9_a-z]+|CMAKE_BUILD_TYPE|CMAKE_C_COMPILER(_TARGET)?|CMAKE_CXX_COMPILER(_TARGET)?|CMAKE_C_FLAGS|CMAKE_EXE_LINKER_FLAGS|CMAKE_SYSTEM_PROCESSOR|CMAKE_INSTALL_PREFIX|CMAKE_INSTALL_LIBDIR|CMAKE_INSTALL_INCLUDEDIR|CMAKE_GENERATOR|BUILD_SHARED_LIBS|CC_SUPPORTS_WA_NOEXECSTACK|CMAKE_HAVE_GETENTROPY|CMAKE_HAVE_MEMSET_S):' \
            "$B/CMakeCache.txt" | sed "s#$HOME#~#g" > "$OUT/cmakecache-$v.txt"
        sed "s#$HOME#~#g" "$B/CMakeFiles/CMakeSystem.cmake" 2>/dev/null | grep -E 'CMAKE_SYSTEM_NAME|CMAKE_SYSTEM_PROCESSOR' >> "$OUT/cmakecache-$v.txt"
    fi
    [ -f "$B/include/oqs/oqsconfig.h" ] && cp "$B/include/oqs/oqsconfig.h" "$OUT/oqsconfig-$v.h"
    [ -f "$B/install_manifest.txt" ] && sed "s#$HOME#~#g" "$B/install_manifest.txt" > "$OUT/install-manifest-$v.txt"
done
grep -E '^-- (The C compiler identification|The CXX compiler identification|Check for working C compiler|Performing Test CC_SUPPORTS_WA_NOEXECSTACK|Looking for getentropy|Looking for memset_s)' "$OUT/make-install.log" \
    > "$OUT/configure-lines.txt" 2>/dev/null
xok=0; aok=0
grep -q '^MISSING ' <(sed -n '/## nto-x86_64-o/,/## nto-aarch64-le/p' "$OUT/build-status.txt") || xok=1
grep -q '^MISSING ' <(sed -n '/## nto-aarch64-le/,$p' "$OUT/build-status.txt") || aok=1
[ -f "$PORT/nto-x86_64-o/build-port/install_manifest.txt" ] || xok=0
[ -f "$PORT/nto-aarch64-le/build-port/install_manifest.txt" ] || aok=0
if [ "$mrc" -eq 0 ] && [ "$xok" = 1 ] && [ "$aok" = 1 ]; then step build PASS "exit 0, both variants built and installed"
else step build FAIL "exit $mrc x86_64=$xok aarch64le=$aok"; fi

# ---- 4 x86_64 test programs on the QNX target ----
XB="$PORT/nto-x86_64-o/build-port"
if [ "$xok" = 1 ] && [ -f "$KEY" ] && [ -d "$IMG/output" ]; then
    TDIR=/data/bf
    cd "$IMG" || exit 1
    mkqnximage --stop > /dev/null 2>&1 || true
    rm -f output/qemu.pid
    nohup mkqnximage --run=-h > "$OUT/target-run.log" 2>&1 < /dev/null &
    runpid=$!; target_up=1
    qpid=""; t0=$SECONDS
    while [ $((SECONDS - t0)) -lt 60 ]; do
        [ -s output/qemu.pid ] && qpid=$(cat output/qemu.pid) && kill -0 "$qpid" 2>/dev/null && break
        qpid=""; kill -0 "$runpid" 2>/dev/null || break; sleep 1
    done
    if [ -n "$qpid" ] && tr '\0' ' ' < "/proc/$qpid/cmdline" | grep -Eq 'enable-kvm|accel=kvm|accel kvm'; then accel=kvm; else accel=tcg-or-unknown; fi
    echo "accel $accel" >> "$OUT/env.txt"
    ip=""; t0=$SECONDS
    while :; do
        left=$((GETIP_TIMEOUT - (SECONDS - t0))); [ "$left" -gt 0 ] || break
        ip=$(timeout "$left" mkqnximage --getip 2>> "$OUT/target-getip.log" | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' | tail -1)
        [ -n "$ip" ] && break
        [ -z "$qpid" ] || kill -0 "$qpid" 2>/dev/null || break
        sleep 5
    done
    if [ -z "$ip" ]; then step target FAIL "no target IP"; exit 1; fi
    ssh-keygen -R "$ip" -f "$KH" > /dev/null 2>&1 || true
    SSHO=(-i "$KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new
          -o "UserKnownHostsFile=$KH" -o ConnectTimeout=20 -o "ControlPath=$HOME/.ssh/bf-run-%C" -o LogLevel=ERROR)
    for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
        ssh "${SSHO[@]}" -o ControlMaster=yes -o ControlPersist=yes -f -N "root@$ip" >> "$OUT/target-run.log" 2>&1 \
            && { ssh_master="$ip"; break; }
        sleep 10
    done
    SSH=(ssh "${SSHO[@]}" -o ControlMaster=no "root@$ip")
    trun() { timeout "${2:-300}" "${SSH[@]}" "$1"; }
    if trun 'uname -a' > "$OUT/target-uname.txt" 2>&1 && grep -q QNX "$OUT/target-uname.txt"; then
        step target PASS "$accel $(head -1 "$OUT/target-uname.txt" | cut -c1-60)"
    else step target FAIL "uname"; exit 1; fi
    trun "mkdir -p /data/bf && test -w /data/bf" > /dev/null 2>&1 || TDIR=/tmp/bf
    echo "target_dir $TDIR" >> "$OUT/env.txt"
    trun "rm -r $TDIR > /dev/null 2>&1; mkdir -p $TDIR/bin"
    push_ok=1; : > "$OUT/push.txt"
    for b in test_kem test_sig kat_kem kat_sig; do
        want=$(wc -c < "$XB/tests/$b" | tr -d ' ')
        trun "cat > $TDIR/bin/$b" < "$XB/tests/$b" || push_ok=0
        got=$(trun "ls -l $TDIR/bin/$b" 2>/dev/null | awk 'NR==1 {print $5}')
        if [ "$want" = "$got" ]; then echo "PUT OK $b $want" >> "$OUT/push.txt"; else echo "PUT SIZE $b want=$want got=$got" >> "$OUT/push.txt"; push_ok=0; fi
    done
    trun "chmod 755 $TDIR/bin/*" || push_ok=0
    if [ "$push_ok" = 1 ]; then step push PASS "4 test programs from nto-x86_64-o/build-port"; else step push FAIL "see push.txt"; exit 1; fi
    : > "$OUT/test_kem.log"; : > "$OUT/test_sig.log"; : > "$OUT/tests.txt"
    for a in ML-KEM-512 ML-KEM-768 ML-KEM-1024; do
        echo "### test_kem $a" >> "$OUT/test_kem.log"
        trun "cd $TDIR && ./bin/test_kem $a" 1800 >> "$OUT/test_kem.log" 2>&1; r=$?
        if [ "$r" -eq 0 ]; then echo "TEST test_kem $a PASS rc=0" >> "$OUT/tests.txt"; else echo "TEST test_kem $a FAIL rc=$r" >> "$OUT/tests.txt"; fi
    done
    for a in ML-DSA-44 ML-DSA-65 ML-DSA-87; do
        echo "### test_sig $a" >> "$OUT/test_sig.log"
        trun "cd $TDIR && ./bin/test_sig $a" 1800 >> "$OUT/test_sig.log" 2>&1; r=$?
        if [ "$r" -eq 0 ]; then echo "TEST test_sig $a PASS rc=0" >> "$OUT/tests.txt"; else echo "TEST test_sig $a FAIL rc=$r" >> "$OUT/tests.txt"; fi
    done
    np=$(grep -c ' PASS ' "$OUT/tests.txt")
    if [ "$np" -eq 6 ]; then step tests PASS "6/6"; else step tests FAIL "$np/6"; fi
    python3 -I "$KATPY" --runner "${SSH[*]}" "$TDIR/bin" "$WS/liboqs/tests/KATs" > "$OUT/kat.txt" 2>&1; r=$?
    if [ "$r" -eq 0 ]; then step kat PASS "$(grep '^RESULT' "$OUT/kat.txt")"; else step kat FAIL "$(grep '^RESULT' "$OUT/kat.txt" || tail -1 "$OUT/kat.txt")"; fi
else
    step target SKIP "x86_64 build missing or no target image/key"
fi

# ---- 5 remove what the install wrote under $QNX_TARGET (only paths absent before) ----
if [ "${#pre[@]}" -eq 0 ]; then
    n=0
    for v in nto-x86_64-o nto-aarch64-le; do
        M="$PORT/$v/build-port/install_manifest.txt"
        [ -f "$M" ] || continue
        while IFS= read -r f; do
            case "$f" in "$QNX_TARGET"/*) [ -e "$f" ] && rm -f -- "$f" && n=$((n + 1)) ;; esac
        done < "$M"
    done
    for d in "$QNX_TARGET/usr/local/include/oqs" "$QNX_TARGET/x86_64/usr/local/lib/cmake/liboqs" \
             "$QNX_TARGET/aarch64le/usr/local/lib/cmake/liboqs" "$QNX_TARGET/x86_64/usr/local/lib/pkgconfig" \
             "$QNX_TARGET/aarch64le/usr/local/lib/pkgconfig"; do
        [ -d "$d" ] && find "$d" -depth -type d -empty -delete
    done
    step cleanup PASS "removed $n installed files from QNX_TARGET"
else
    step cleanup SKIP "some liboqs paths existed before the run, left as is"
fi
exit 0
