#!/usr/bin/env bash
# One round of the QX10 loop. Runs ON the build VM (or a rehearsal host), started by vm/cycle.sh with
# setsid nohup, so it never reads stdin and never asks for a password. No credentials are used or written.
#   bash ~/qnx-loop/src/vm/loop.sh <round-id>
# Layout under $QNX_LOOP_HOME (default ~/qnx-loop), filled by vm/cycle.sh:
#   src/   repo subset: port/ conformance/acvp/ pqcd/ vm/ remote/linux-base/kat_check.py
#   kit/   liboqs-0.16.0.tar.gz, acvp/cases/, acvp/cases-mutated/, acvp/VECTORS.txt
#   out/<round-id>/  text evidence for this round; DONE is written last (cycle.sh polls for it)
#   work/  build trees, removed at the end of the round
# QNX_LOOP_MODE=qnx (default): qcc cross build (build-liboqs.sh --host qnx-x86_64), boot the mkqnximage x86_64
#   image that vm/target-smoke.sh proved (~/qnx-img/x86_64, or the QSTI image when it ended with path=qsti)
#   headless, push the binaries and ACVP cases over ssh to /data/pqc (mkqnximage: "A data partition mounted at
#   /data that is always read-write"; /tmp/pqc when /data is not writable), run them there,
#   compile pqcd for QNX (make -C pqcd qnx, run on the target is QX12).
# QNX_LOOP_MODE=rehearsal: build --host linux and run the same steps through 'bash -c' on this host instead of
#   ssh to a target. It checks the loop and the cycle, not QNX. Its numbers are never evidence.
# Exit: 0 round passed, 1 a stage failed (see out/<id>/SUMMARY.json), 2 usage, 10 free disk under 5G.
set -uo pipefail

ID="${1:-}"
[ -n "$ID" ] || { echo "usage: $0 <round-id>" >&2; exit 2; }
MODE="${QNX_LOOP_MODE:-qnx}"
case "$MODE" in qnx|rehearsal) ;; *) echo "QNX_LOOP_MODE must be qnx or rehearsal" >&2; exit 2 ;; esac
HOME_DIR="${QNX_LOOP_HOME:-$HOME/qnx-loop}"
SRC="$HOME_DIR/src"; KIT="$HOME_DIR/kit"; OUT="$HOME_DIR/out/$ID"; W="$HOME_DIR/work"
JOBS="${JOBS:-$(nproc 2>/dev/null || echo 2)}"
SDP="${QNX_SDP_DIR:-$HOME/qnx800}"
# Image folder: QNX_IMG_DIR, else the path vm/target-smoke.sh proved last ("RESULT target-smoke status=0
# path=minimal|qsti" in ~/qnx-env/target-smoke.txt). path=qsti boots the QSTI QEMU image from
# $QNX_QSTI_DIR/qemu (default $SDP/images/qemu/qemu); anything else uses the minimal image folder.
IMG_FROM=QNX_IMG_DIR
if [ -n "${QNX_IMG_DIR:-}" ]; then IMG="$QNX_IMG_DIR"
else
    smoke_path=$(grep -h 'RESULT target-smoke status=0 ' "$HOME/qnx-env/target-smoke.txt" 2>/dev/null | tail -1 \
        | sed -n 's/.* path=\([a-z]*\).*/\1/p')
    if [ "$smoke_path" = qsti ]; then IMG="${QNX_QSTI_DIR:-$SDP/images/qemu}/qemu"; IMG_FROM="target-smoke path=qsti"
    else IMG="$HOME/qnx-img/x86_64"; IMG_FROM="target-smoke path=${smoke_path:-none} (default minimal folder)"; fi
fi
KEY="$HOME/.ssh/qnx_target_ed25519"; KH="$HOME/.ssh/known_hosts.qnx-target"
GETIP_TIMEOUT="${GETIP_TIMEOUT:-600}"
MIN_FREE_KB=$((5 * 1024 * 1024))
KEMS="ML-KEM-512 ML-KEM-768 ML-KEM-1024"
SIGS="ML-DSA-44 ML-DSA-65 ML-DSA-87"
BINS="test_kem test_sig kat_kem kat_sig speed_kem speed_sig"

mkdir -p "$OUT" "$W"
: > "$OUT/stages.tsv"
log() { echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] $*" | tee -a "$OUT/loop.txt"; }
stage() { printf '%s\t%s\t%s\n' "$1" "$2" "${3:-}" >> "$OUT/stages.tsv"; log "STAGE $1 $2 ${3:-}"; }
free_kb() { df -Pk "$HOME" | awk 'NR==2 {print $4}'; }

# Remove a tree only when it resolves inside $W.
remove_tree() {
    local real
    [ -e "$1" ] || return 0
    real=$(cd "$1" && pwd -P) || return 0
    case "$real" in "$(cd "$W" && pwd -P)"/*) rm -r -- "$real" ;; *) log "not removing $real (outside $W)" ;; esac
}

target_up=0; ssh_master=""
finish() {
    local rc=$?
    if [ -n "$ssh_master" ]; then
        ssh -o "ControlPath=$HOME/.ssh/qnx-loop-%C" -O exit "root@$ssh_master" > /dev/null 2>&1 || true
    fi
    if [ "$target_up" = 1 ] && [ "$MODE" = qnx ]; then
        (cd "$IMG" && mkqnximage --stop >> "$OUT/target-run.log" 2>&1) || true
    fi
    remove_tree "$W/build"; remove_tree "$W/pqcd"; remove_tree "$W/target"
    df -h "$HOME" | tail -1 > "$OUT/df-after.txt"
    python3 -I "$SRC/vm/loop-summary.py" "$OUT" "$MODE" > "$OUT/summary.txt" 2>&1
    log "$(tail -1 "$OUT/summary.txt")"
    date -u '+%Y-%m-%dT%H:%M:%SZ' > "$OUT/DONE"
    exit "$rc"
}
trap finish EXIT

# ---- 0. environment -------------------------------------------------------------------------------
{
    echo "round $ID"
    echo "mode $MODE"
    echo "date_utc $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    echo "host_uname $(uname -a)"
    echo "nproc $(nproc 2>/dev/null)"
    echo "jobs $JOBS"
    echo "df_before $(df -h "$HOME" | tail -1)"
    if [ -e /dev/kvm ]; then echo "dev_kvm present"; else echo "dev_kvm absent"; fi
    [ "$MODE" = qnx ] && echo "img_dir $IMG ($IMG_FROM)"
} > "$OUT/env.txt"
if [ "$(free_kb)" -lt "$MIN_FREE_KB" ]; then stage env FAIL "free disk under 5G"; exit 10; fi
if [ "$MODE" = qnx ]; then
    [ -f "$SDP/qnxsdp-env.sh" ] || { stage env FAIL "no $SDP/qnxsdp-env.sh"; exit 1; }
    # The SDP script may read unset variables, so source it without set -u.
    set +u
    # shellcheck disable=SC1091
    . "$SDP/qnxsdp-env.sh" > "$OUT/qnxsdp-env.txt" 2>&1; rc=$?
    set -u
    if [ "$rc" -ne 0 ] || ! command -v qcc > /dev/null; then stage env FAIL "qnxsdp-env.sh rc=$rc, qcc $(command -v qcc || echo 'not in PATH')"; exit 1; fi
    { echo "qcc_V"; qcc -V 2>&1 | head -20; echo "QNX_HOST $QNX_HOST"; echo "QNX_TARGET $QNX_TARGET"; } >> "$OUT/env.txt"
    HOST_ARG=qnx-x86_64
else
    # Rehearsal hosts have cmake/ninja in the QX03 venv (outside this folder).
    TOOLS="${QNX_TOOLS_VENV:-$HOME/jobs/qnx-tools/.venv}"
    [ -x "$TOOLS/bin/cmake" ] && export PATH="$TOOLS/bin:$PATH" CMAKE="$TOOLS/bin/cmake"
    echo "cc $(cc --version | head -1)" >> "$OUT/env.txt"
    HOST_ARG=linux
fi
{ echo "cmake $(cmake --version 2>/dev/null | head -1)"; echo "ninja $(ninja --version 2>/dev/null || echo none)"; } >> "$OUT/env.txt"
stage env PASS "$HOST_ARG"

# ---- 1. upstream tarball (SHA-256 checked by fetch-liboqs.sh) --------------------------------------
if LIBOQS_TARBALL="$KIT/liboqs-0.16.0.tar.gz" bash "$SRC/port/fetch-liboqs.sh" > "$OUT/fetch.txt" 2>&1; then
    stage fetch PASS "$(grep -o 'sha256=[0-9a-f]*' "$OUT/fetch.txt" | head -1)"
else
    stage fetch FAIL "$(tail -1 "$OUT/fetch.txt")"; exit 1
fi
LIBOQS="$SRC/ext/liboqs-0.16.0"

# ---- 2. liboqs (and acvp_oqs) build ----------------------------------------------------------------
BUILD="$W/build"
remove_tree "$BUILD"
bash "$SRC/port/build-liboqs.sh" --host "$HOST_ARG" --print-config > "$OUT/cmake-args.txt" 2>&1
t0=$(date +%s)
bash "$SRC/port/build-liboqs.sh" --host "$HOST_ARG" --jobs "$JOBS" --build-dir "$BUILD" > "$OUT/build.log" 2>&1
rc=$?
grep -E '^(BIN|MISSING) ' "$OUT/build.log" | sed "s|$BUILD/||" > "$OUT/bins.txt"
echo "warnings $(grep -c 'warning:' "$OUT/build.log")" > "$OUT/build-status.txt"
[ -f "$BUILD/include/oqs/oqsconfig.h" ] && cp "$BUILD/include/oqs/oqsconfig.h" "$OUT/oqsconfig.h"
[ -f "$BUILD/CMakeCache.txt" ] && grep -E '^(OQS_[A-Z_]+|CMAKE_BUILD_TYPE|CMAKE_C_COMPILER[A-Z_]*|CMAKE_C_FLAGS[A-Z_]*|CMAKE_SYSTEM_[A-Z_]+|CMAKE_GENERATOR|BUILD_SHARED_LIBS):' \
    "$BUILD/CMakeCache.txt" > "$OUT/cmakecache.txt"
missing=$(grep -c '^MISSING ' "$OUT/bins.txt")
echo "build exit=$rc $(( $(date +%s) - t0 ))s missing=$missing" >> "$OUT/build-status.txt"
if [ "$rc" -ne 0 ]; then stage build FAIL "exit $rc"; build_ok=0
elif [ "$missing" -ne 0 ]; then stage build FAIL "$(grep '^MISSING ' "$OUT/bins.txt" | tr '\n' ' ')"; build_ok=0
else stage build PASS "$(( $(date +%s) - t0 ))s"; build_ok=1; fi
if [ "$MODE" = qnx ] && [ -f "$BUILD/tests/test_kem" ]; then file "$BUILD/tests/test_kem" "$BUILD/acvp/acvp_oqs" >> "$OUT/build-status.txt" 2>&1; fi

# ---- 3. pqcd compile (QNX: make qnx with the qcc-built liboqs; rehearsal: host build) --------------
PQB="$W/pqcd"
if [ ! -f "$BUILD/lib/liboqs.a" ]; then
    stage pqcd SKIP "no liboqs.a"
elif [ "$MODE" = qnx ]; then
    # Archiver: QNX 8.0 qcc reference (read 2026-11-11) documents -print-prog-name=ar ("Print the full absolute
    # name of the specified tool used by qcc"). Fall back to the first *x86_64*-ar under QNX_HOST, else plain ar.
    qar=$(qcc -Vgcc_ntox86_64 -print-prog-name=ar 2>/dev/null | head -1)
    [ -n "$qar" ] && [ -x "$qar" ] || qar=$(ls "$QNX_HOST"/usr/bin/*x86_64*-ar 2>/dev/null | head -1)
    echo "QNX_AR ${qar:-ar}" > "$OUT/pqcd-qnx.log"
    make -k -C "$SRC/pqcd" qnx QNX_ARCH=x86_64 QNX_LIBOQS_PREFIX="$BUILD" QNX_BUILD="$PQB" QNX_AR="${qar:-ar}" >> "$OUT/pqcd-qnx.log" 2>&1
    rc=$?
    ls -l "$PQB" >> "$OUT/pqcd-qnx.log" 2>&1
    if [ "$rc" -eq 0 ] && [ -x "$PQB/pqcd-resmgr" ]; then stage pqcd PASS "pqcd-resmgr built"
    else stage pqcd FAIL "make exit $rc, pqcd-resmgr $([ -x "$PQB/pqcd-resmgr" ] && echo present || echo absent)"; fi
else
    make -k -C "$SRC/pqcd" all LIBOQS_PREFIX="$BUILD" BUILD="$PQB" > "$OUT/pqcd-qnx.log" 2>&1
    rc=$?
    make -C "$SRC/pqcd" qnx >> "$OUT/pqcd-qnx.log" 2>&1   # prints the 'qcc not found' skip line in rehearsal
    if [ "$rc" -eq 0 ] && [ -x "$PQB/pqcd-sockd" ]; then stage pqcd PASS "host build (rehearsal, not QNX)"
    else stage pqcd FAIL "make exit $rc"; fi
fi

[ "$build_ok" = 1 ] || exit 1

# ---- 4. target up -----------------------------------------------------------------------------------
if [ "$MODE" = qnx ]; then
    TDIR=/data/pqc
    [ -f "$KEY" ] || { stage target FAIL "no $KEY (run vm/target-smoke.sh first)"; exit 1; }
    [ -d "$IMG/output" ] || { stage target FAIL "no image in $IMG (run vm/target-smoke.sh first)"; exit 1; }
    cd "$IMG" || exit 1
    mkqnximage --stop > /dev/null 2>&1 || true
    rm -f output/qemu.pid
    nohup mkqnximage --run=-h > "$OUT/target-run.log" 2>&1 < /dev/null &
    runpid=$!
    target_up=1
    # Same boot wait as vm/target-smoke.sh (11-16): QEMU pid from output/qemu.pid, accel from that process, then
    # mkqnximage --getip again until GETIP_TIMEOUT (it needs arp and exits 0 when it found no address).
    qpid=""; t0=$SECONDS
    while [ $((SECONDS - t0)) -lt 60 ]; do
        [ -s output/qemu.pid ] && qpid=$(cat output/qemu.pid) && kill -0 "$qpid" 2>/dev/null && break
        qpid=""; kill -0 "$runpid" 2>/dev/null || break; sleep 1
    done
    if [ -n "$qpid" ]; then tr '\0' ' ' < "/proc/$qpid/cmdline" > "$OUT/qemu-cmdline.txt"; echo >> "$OUT/qemu-cmdline.txt"
    else pgrep -a qemu-system > "$OUT/qemu-cmdline.txt" 2>&1 || echo "no qemu process" > "$OUT/qemu-cmdline.txt"; fi
    if grep -Eq 'enable-kvm|accel=kvm|accel kvm' "$OUT/qemu-cmdline.txt"; then accel=kvm; else accel=tcg-or-unknown; fi
    echo "accel $accel" >> "$OUT/env.txt"
    ip=""; t0=$SECONDS
    while :; do
        left=$((GETIP_TIMEOUT - (SECONDS - t0))); [ "$left" -gt 0 ] || break
        ip=$(timeout "$left" mkqnximage --getip 2>> "$OUT/target-getip.log" | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' | tail -1)
        [ -n "$ip" ] && break
        [ -z "$qpid" ] || kill -0 "$qpid" 2>/dev/null || break
        sleep 5
    done
    [ -n "$ip" ] || { stage target FAIL "no target IP within ${GETIP_TIMEOUT}s ($(sort -u "$OUT/target-getip.log" 2>/dev/null | head -2 | tr '\n' ' '))"; exit 1; }
    ssh-keygen -R "$ip" -f "$KH" > /dev/null 2>&1 || true
    SSHO=(-i "$KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new
          -o "UserKnownHostsFile=$KH" -o ConnectTimeout=20 -o "ControlPath=$HOME/.ssh/qnx-loop-%C" -o LogLevel=ERROR)
    # One master connection for the round, started detached with its output in a file. A master started by an
    # ordinary call (ControlMaster=auto) would keep that call's stderr open, and kat_check.py reads stderr
    # through a pipe, so it could wait for the master to exit. Later calls use the master when it is there
    # and connect directly when it is not (ControlMaster=no).
    for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
        ssh "${SSHO[@]}" -o ControlMaster=yes -o ControlPersist=yes -f -N "root@$ip" >> "$OUT/target-run.log" 2>&1 \
            && { ssh_master="$ip"; break; }
        sleep 10
    done
    echo "ssh_master ${ssh_master:+up}${ssh_master:-none (direct connections)}" >> "$OUT/env.txt"
    SSH=(ssh "${SSHO[@]}" -o ControlMaster=no "root@$ip")
    trunt() { timeout "$1" "${SSH[@]}" "$2"; }   # trunt <seconds> <command run on the target>
    KAT_RUNNER="${SSH[*]}"
    cd "$HOME_DIR" || exit 1
else
    TDIR="$W/target"
    accel=none
    echo "accel none (rehearsal)" >> "$OUT/env.txt"
    trunt() { timeout "$1" bash -c "$2"; }
    KAT_RUNNER=env
fi
trun() { trunt 300 "$1"; }
if trun 'uname -a' > "$OUT/target-uname.txt" 2>&1; then stage target PASS "$accel $(head -1 "$OUT/target-uname.txt" | cut -c1-80)"
else stage target FAIL "uname over the runner failed"; exit 1; fi
if [ "$MODE" = qnx ] && ! grep -q QNX "$OUT/target-uname.txt"; then stage target FAIL "uname does not say QNX"; exit 1; fi
# /data is the read-write data partition of mkqnximage images; whether the QSTI image has one is unverified,
# so fall back to /tmp/pqc like vm/target-smoke.sh does for hello.
if [ "$MODE" = qnx ]; then
    trun 'mkdir -p /data/pqc && test -w /data/pqc' > /dev/null 2>&1 || TDIR=/tmp/pqc
    echo "target_dir $TDIR" >> "$OUT/env.txt"
fi

# ---- 5. push binaries and cases (one 'cat >' per file; scp/sftp on the target is unverified) --------
push_ok=1
trun "rm -r $TDIR > /dev/null 2>&1; mkdir -p $TDIR/bin $TDIR/cases $TDIR/cases-mutated" || push_ok=0
: > "$OUT/push.txt"
put() {  # put <local file> <target path>
    local want got
    want=$(wc -c < "$1" | tr -d ' ')
    trun "cat > $2" < "$1" || { echo "PUT FAIL $2" >> "$OUT/push.txt"; push_ok=0; return; }
    got=$(trun "wc -c < $2" 2>/dev/null | tr -d ' \r')
    # Whether the mkqnximage default image ships wc is unverified; fall back to the size column of ls -l.
    case "$got" in ''|*[!0-9]*) got=$(trun "ls -l $2" 2>/dev/null | awk 'NR==1 {print $5}') ;; esac
    if [ "$want" = "$got" ]; then echo "PUT OK $2 $want" >> "$OUT/push.txt"
    else echo "PUT SIZE $2 want=$want got=$got" >> "$OUT/push.txt"; push_ok=0; fi
}
for b in $BINS; do put "$BUILD/tests/$b" "$TDIR/bin/$b"; done
put "$BUILD/acvp/acvp_oqs" "$TDIR/bin/acvp_oqs"
for f in "$KIT"/acvp/cases/*.tsv; do put "$f" "$TDIR/cases/$(basename "$f")"; done
for f in "$KIT"/acvp/cases-mutated/*.tsv; do put "$f" "$TDIR/cases-mutated/$(basename "$f")"; done
trun "chmod 755 $TDIR/bin/*" || push_ok=0
trun "df -k $TDIR" >> "$OUT/push.txt" 2>&1 || true
if [ "$push_ok" = 1 ]; then stage push PASS "$(grep -c '^PUT OK' "$OUT/push.txt") files"
else stage push FAIL "$(grep -m1 -v '^PUT OK' "$OUT/push.txt")"; exit 1; fi

# ---- 6. upstream unit tests on the target -------------------------------------------------------------
run_test() {  # run_test <binary> <alg>
    local t r
    t=$(date +%s)
    echo "### $1 $2" >> "$OUT/$1.log"
    trunt 1800 "cd $TDIR && ./bin/$1 $2" >> "$OUT/$1.log" 2>&1
    r=$?
    if [ "$r" -eq 0 ]; then echo "TEST $1 $2 PASS rc=0 $(( $(date +%s) - t ))s"
    else echo "TEST $1 $2 FAIL rc=$r $(( $(date +%s) - t ))s"; fi
}
: > "$OUT/test_kem.log"; : > "$OUT/test_sig.log"
{ for a in $KEMS; do run_test test_kem "$a"; done; for a in $SIGS; do run_test test_sig "$a"; done; } > "$OUT/tests.txt"
np=$(grep -c ' PASS ' "$OUT/tests.txt")
if [ "$np" -eq 6 ]; then stage tests PASS "6/6"; else stage tests FAIL "$np/6 $(grep -m1 ' FAIL ' "$OUT/tests.txt")"; fi

# ---- 7. KAT: hash of kat_kem/kat_sig stdout (run on the target) against tests/KATs/*/kats.json -------
python3 -I "$SRC/remote/linux-base/kat_check.py" --runner "$KAT_RUNNER" "$TDIR/bin" "$LIBOQS/tests/KATs" > "$OUT/kat.txt" 2>&1
rc=$?
if [ "$rc" -eq 0 ]; then stage kat PASS "$(grep '^RESULT' "$OUT/kat.txt")"
else stage kat FAIL "$(grep '^RESULT' "$OUT/kat.txt" || tail -1 "$OUT/kat.txt")"; fi

# ---- 8. speed (default 3 s per operation, raw output kept) --------------------------------------------
sp=PASS
for s in speed_kem speed_sig; do
    trunt 1800 "cd $TDIR && ./bin/$s" > "$OUT/$s.txt" 2>&1
    rc=$?
    echo "# exit=$rc" >> "$OUT/$s.txt"
    [ "$rc" -eq 0 ] || sp=FAIL
done
stage speed "$sp" "$(grep -h '^# exit' "$OUT/speed_kem.txt" "$OUT/speed_sig.txt" | tr '\n' ' ')"

# ---- 9. ACVP-Server cases through the library path, then the mutated self-test copy ------------------
# Same header and '# exit=' trailer as conformance/acvp/run.sh so its --summarize-only can judge them.
VEC=$(cat "$KIT/acvp/VECTORS.txt" 2>/dev/null || echo unknown)
J="$W/acvp-judge"; remove_tree "$J"; mkdir -p "$J"
ln -s "$KIT/acvp/cases" "$J/cases"; ln -s "$KIT/acvp/cases-mutated" "$J/cases-mutated"
run_case_set() {  # run_case_set <target cases dir> <output file>
    local t r
    t=$(date +%s)
    {
        echo "# KAT liboqs ACVP ($(date '+%Y-%m-%d %H:%M:%S %Z')) mode=$MODE accel=$accel"
        echo "# vectors: NIST ACVP-Server $VEC / cases: $1"
        echo "\$ $TDIR/bin/acvp_oqs $1"
    } > "$2"
    trunt 1800 "$TDIR/bin/acvp_oqs $1" >> "$2" 2>&1
    r=$?
    echo "# exit=$r, $(( $(date +%s) - t ))s" >> "$2"
}
run_case_set "$TDIR/cases" "$J/acvp.txt"
run_case_set "$TDIR/cases-mutated" "$J/acvp-selftest.txt"
bash "$SRC/conformance/acvp/run.sh" --out "$J" --summarize-only > "$OUT/acvp-summary.txt" 2>&1
rc=$?
cp "$J/acvp.txt" "$J/acvp-selftest.txt" "$OUT/"
remove_tree "$J"
if [ "$rc" -eq 0 ]; then stage acvp PASS "$(grep -c '^RESULT ' "$OUT/acvp.txt") RESULT lines"
else stage acvp FAIL "$(grep -m1 'EVALUATION FAILURE' "$OUT/acvp-summary.txt" || tail -1 "$OUT/acvp-summary.txt")"; fi

if grep -q $'\tFAIL\t' "$OUT/stages.tsv"; then exit 1; fi
exit 0
