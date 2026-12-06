#!/usr/bin/env bash
# QX12 service round. Runs ON the build VM (or a rehearsal host), started by vm/svc-run.sh (VM) or
# a job wrapper on a Linux host (rehearsal). Never reads stdin, uses no credentials, writes no secrets out.
#   bash <home>/src/vm/svc.sh <round-id>
# Layout under $QNX_LOOP_HOME (default ~/qnx-svc):
#   src/  repo subset: port/ pqcd/ diag/ ota/ bench/ tester/ conformance/acvp/ vm/
#   kit/  liboqs-0.16.0.tar.gz, acvp/cases/dsa65_sigver_pure.tsv, acvp/cases-mutated/dsa65_sigver_pure.tsv,
#         ietf/ietf-cases.tsv and ietf/cases/<impl>/<level>/{tbs.bin,sig.bin,pk.raw,tamper-sig.bin,tamper-tbs.bin},
#         ota/{ota-signer.pk,ota-bundle/,ota-bundle-tampered/} signed on the Mac (OpenSSL 3.5; the signer key stays there)
#   out/<round-id>/  text results; DONE last
#   work/ builds, keys and target staging, removed at the end
# QNX_LOOP_MODE=qnx (default): qcc builds, the mkqnximage x86_64 image headless, everything below runs on the
#   QNX target through ssh with /dev/pqc (pqcd resource manager).
# QNX_LOOP_MODE=rehearsal: host builds, 'bash -c' instead of ssh, pqcd-sockd in place of /dev/pqc, ps in place
#   of pidin. It checks the script and the tools only; its numbers are never evidence.
# Steps: env, fetch, build, target, push, keys, answers (ACVP sigVer and IETF through the service), stress,
#   priority (pidin and prio_trace, then the fixed priority channel), keyscan, uds29, ota, stats, bench.
# QNX_SVC_BENCH=0 skips the bench step (bench/run-all.sh, the SPEC measurement, about 15 minutes).
# QNX_SVC_HARDEN=1 (11-16, default 0, qnx mode only; turn on after stage 1 passed and before the 12/7 spec freeze):
#   builds pqcd with -DPQCD_LOCKDOWN and, after the keyscan step, restarts it with -L (root abilities denied and
#   locked by procmgr_ability) and scans it once as root and once as QNX_SVC_SCAN_UID (default 1000), the view of
#   a diagd that does not run as root. Output evidence/keyscan-harden.txt and one svc.txt line; it never changes
#   stages.tsv, so stage2.py and the measured rounds are the same with it on or off.
# QNX_SVC_CONTRAST=1 (12-06, default 0, qnx mode only): bench/SPEC-B.md, the RTOS contrast. Four configurations
#   (direct, sockd fixed 10, devpqc with priority inheritance, devpqc -F fixed 10) x 3 repetitions, a priority 60
#   pqc-stress client on the target under cpuload at FIFO 40 with no idle time. Output evidence/rtos-contrast.txt and
#   one svc.txt line; it never changes stages.tsv.
# QNX_SVC_PRIO_PROBE=1 (11-19, default 0, qnx mode only, root cause round for the priority check): builds pqcd with
#   -DPQCD_PRIO_PROBE, which adds prio_probe lines to /dev/pqc/stats (priority read with the ctl attribute lock
#   held, after the unlock and after the crypto call, and a waiter book for that lock). Its numbers are a probe,
#   never the measured service build. It never changes stages.tsv.
# Exit: 0 every step passed, 1 a step failed (see out/<id>/stages.tsv), 2 usage, 10 free disk under 5G.
set -uo pipefail

ID="${1:-}"
[ -n "$ID" ] || { echo "usage: $0 <round-id>" >&2; exit 2; }
MODE="${QNX_LOOP_MODE:-qnx}"
case "$MODE" in qnx|rehearsal) ;; *) echo "QNX_LOOP_MODE must be qnx or rehearsal" >&2; exit 2 ;; esac
HOME_DIR="${QNX_LOOP_HOME:-$HOME/qnx-svc}"
SRC="$HOME_DIR/src"; KIT="$HOME_DIR/kit"; OUT="$HOME_DIR/out/$ID"; W="$HOME_DIR/work"
JOBS="${JOBS:-$(nproc 2>/dev/null || echo 2)}"
SDP="${QNX_SDP_DIR:-$HOME/qnx800}"
IMG="${QNX_IMG_DIR:-$HOME/qnx-img/x86_64}"
KEY="$HOME/.ssh/qnx_target_ed25519"; KH="$HOME/.ssh/known_hosts.qnx-target"
TOOLS="${QNX_TOOLS_VENV:-$HOME/jobs/qnx-tools/.venv}"
GETIP_TIMEOUT="${GETIP_TIMEOUT:-600}"
BENCH="${QNX_SVC_BENCH:-1}"
HARDEN="${QNX_SVC_HARDEN:-0}"
PROBE="${QNX_SVC_PRIO_PROBE:-0}"
CONTRAST="${QNX_SVC_CONTRAST:-0}"
SCAN_UID="${QNX_SVC_SCAN_UID:-1000}"
MIN_FREE_KB=$((5 * 1024 * 1024))
UDS_PORT=18030

mkdir -p "$OUT" "$W"
: > "$OUT/stages.tsv"
log() { echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] $*" | tee -a "$OUT/svc.txt"; }
stage() { printf '%s\t%s\t%s\n' "$1" "$2" "${3:-}" >> "$OUT/stages.tsv"; log "STAGE $1 $2 ${3:-}"; }
free_kb() { df -Pk "$HOME" | awk 'NR==2 {print $4}'; }
remove_tree() {  # only inside $W
    local real
    [ -e "$1" ] || return 0
    real=$(cd "$1" && pwd -P) || return 0
    case "$real" in "$(cd "$W" && pwd -P)"/*) rm -r -- "$real" ;; *) log "not removing $real (outside $W)" ;; esac
}

target_up=0; ssh_master=""; SVC_PID=""
finish() {
    local rc=$?
    [ -n "$SVC_PID" ] && { trun "kill $SVC_PID" > /dev/null 2>&1 || true; }
    if [ -n "$ssh_master" ]; then
        ssh -o "ControlPath=$HOME/.ssh/qnx-svc-%C" -O exit "root@$ssh_master" > /dev/null 2>&1 || true
    fi
    if [ "$target_up" = 1 ] && [ "$MODE" = qnx ]; then
        (cd "$IMG" && mkqnximage --stop >> "$OUT/target-run.log" 2>&1) || true
    fi
    remove_tree "$W/build"; remove_tree "$W/b"; remove_tree "$W/keys"; remove_tree "$W/target"; remove_tree "$W/tmp"
    df -h "$HOME" | tail -1 > "$OUT/df-after.txt"
    date -u '+%Y-%m-%dT%H:%M:%SZ' > "$OUT/DONE"
    exit "$rc"
}
trap finish EXIT

# ---- 0. environment ----------------------------------------------------------------------------------
{
    echo "round $ID"; echo "mode $MODE"; echo "date_utc $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    echo "host_uname $(uname -a)"; echo "nproc $(nproc 2>/dev/null)"
    echo "cpu $(grep -m1 -i -E '^(model name|hardware)' /proc/cpuinfo 2>/dev/null | cut -d: -f2- | sed 's/^ *//')"
    echo "df_before $(df -h "$HOME" | tail -1)"
    if [ -e /dev/kvm ]; then echo "dev_kvm present"; else echo "dev_kvm absent"; fi
    echo "qemu $(qemu-system-x86_64 --version 2>/dev/null | head -1 || echo none)"
} > "$OUT/env.txt"
if [ "$(free_kb)" -lt "$MIN_FREE_KB" ]; then stage env FAIL "free disk under 5G"; exit 10; fi
# A rehearsal queued behind the shared server lock may start late: honour that server's quiet window
# (2026-11-11, 14 and 17 from 18:30 KST) at start time too.
if [ "$MODE" = rehearsal ] && [ "$(hostname)" = devbase ]; then
    case "$(TZ=Asia/Seoul date +%F)" in 2026-11-11|2026-11-14|2026-11-17)
        [ "$(TZ=Asia/Seoul date +%H%M)" -ge 1830 ] && { stage env FAIL "quiet window on the shared server"; exit 75; } ;; esac
fi
[ -x "$TOOLS/bin/cmake" ] && export PATH="$TOOLS/bin:$PATH" CMAKE="$TOOLS/bin/cmake"
PY="$TOOLS/bin/python3"
if ! "$PY" -I -c 'from cryptography.hazmat.primitives.asymmetric import mldsa' 2> /dev/null; then
    stage env FAIL "no pyca cryptography with ML-DSA in $TOOLS (pip install cryptography==50.0.2 there)"; exit 1
fi
echo "pyca $("$PY" -I -c 'import cryptography; print(cryptography.__version__)')" >> "$OUT/env.txt"
export PYTHON="$PY"     # bench/run.sh and run-all.sh use it for the tester and collect.py
if [ "$MODE" = qnx ]; then
    [ -f "$SDP/qnxsdp-env.sh" ] || { stage env FAIL "no $SDP/qnxsdp-env.sh"; exit 1; }
    set +u
    # shellcheck disable=SC1091
    . "$SDP/qnxsdp-env.sh" > "$OUT/qnxsdp-env.txt" 2>&1; rc=$?
    set -u
    if [ "$rc" -ne 0 ] || ! command -v qcc > /dev/null; then stage env FAIL "qnxsdp-env.sh rc=$rc"; exit 1; fi
    { echo "qcc_V"; qcc -V 2>&1 | head -20; } >> "$OUT/env.txt"
    HOST_ARG=qnx-x86_64
else
    echo "cc $(cc --version | head -1)" >> "$OUT/env.txt"
    HOST_ARG=linux
fi
stage env PASS "$HOST_ARG"

# ---- 1. upstream tarball ------------------------------------------------------------------------------
if LIBOQS_TARBALL="$KIT/liboqs-0.16.0.tar.gz" bash "$SRC/port/fetch-liboqs.sh" > "$OUT/fetch.txt" 2>&1; then
    stage fetch PASS "$(grep -o 'sha256=[0-9a-f]*' "$OUT/fetch.txt" | head -1)"
else stage fetch FAIL "$(tail -1 "$OUT/fetch.txt")"; exit 1; fi

# ---- 2. builds: liboqs, pqcd (service, tools, resource manager), diagd, ota-agent, cpuload ---------------
BUILD="$W/build"; B="$W/b"
remove_tree "$BUILD"; remove_tree "$B"; mkdir -p "$B"
bash "$SRC/port/build-liboqs.sh" --host "$HOST_ARG" --jobs "$JOBS" --build-dir "$BUILD" > "$OUT/build-liboqs.log" 2>&1
[ -f "$BUILD/lib/liboqs.a" ] || { stage build FAIL "liboqs.a missing"; exit 1; }
if [ "$MODE" = qnx ]; then
    qar=$(qcc -Vgcc_ntox86_64 -print-prog-name=ar 2>/dev/null | head -1)
    [ -n "$qar" ] && [ -x "$qar" ] || qar=$(ls "$QNX_HOST"/usr/bin/*x86_64*-ar 2>/dev/null | head -1)
    QV=(CC="qcc -Vgcc_ntox86_64" AR="${qar:-ar}" PLATFORM_LIBS="-lsocket -lm"
        CFLAGS="-std=gnu11 -O2 -Wall -Wextra -D_QNX_SOURCE -D_POSIX_C_SOURCE=200809L")
    HX=""; [ "$HARDEN" = 1 ] && HX="-DPQCD_LOCKDOWN"
    [ "$PROBE" = 1 ] && { HX="${HX:+$HX }-DPQCD_PRIO_PROBE"; log "PRIO_PROBE build: pqcd with -DPQCD_PRIO_PROBE"; }
    make -C "$SRC/pqcd" qnx QNX_ARCH=x86_64 QNX_LIBOQS_PREFIX="$BUILD" QNX_BUILD="$B/pqcd" QNX_AR="${qar:-ar}" \
        QNX_EXTRA_CFLAGS="$HX" > "$OUT/build-pqcd.log" 2>&1
    brc=$?
    [ -x "$B/pqcd/pqcd-resmgr" ] && cp "$B/pqcd/pqcd-resmgr" "$B/pqcd/pqcd"
else
    QV=()
    make -C "$SRC/pqcd" all LIBOQS_PREFIX="$BUILD" BUILD="$B/pqcd" > "$OUT/build-pqcd.log" 2>&1
    brc=$?
fi
make -C "$SRC/diag" ${QV[@]+"${QV[@]}"} LIBOQS_PREFIX="$BUILD" BUILD="$B/diag" PQCD_BUILD="$B/pqcd" all > "$OUT/build-diag.log" 2>&1 || brc=1
make -C "$SRC/ota/agent" ${QV[@]+"${QV[@]}"} LIBOQS_PREFIX="$BUILD" BUILD="$B/ota-agent" PQCD_BUILD="$B/pqcd" all > "$OUT/build-ota.log" 2>&1 || brc=1
make -C "$SRC/bench" ${QV[@]+"${QV[@]}"} BUILD="$B/bench" all > "$OUT/build-bench.log" 2>&1 || brc=1
TBINS="pqcd-sockd pqc-keygen pqc-vectors pqc-stress pqc-keyscan"
[ "$MODE" = qnx ] && TBINS="pqcd $TBINS"
missing=""
for b in $TBINS; do [ -x "$B/pqcd/$b" ] || missing="$missing $b"; done
for b in diag/diagd ota-agent/ota-agent bench/cpuload; do [ -x "$B/$b" ] || missing="$missing $b"; done
echo "warnings $(cat "$OUT"/build-*.log | grep -c 'warning:')" > "$OUT/build-status.txt"
[ "$MODE" = qnx ] && file "$B/pqcd/pqcd" "$B/diag/diagd" >> "$OUT/build-status.txt" 2>&1
if [ -z "$missing" ] && [ "$brc" -eq 0 ]; then stage build PASS "$(cat "$OUT/build-status.txt" | head -1)"
else stage build FAIL "make rc=$brc missing:${missing:- none}"; exit 1; fi

# ---- 3. target up (same as vm/loop.sh) --------------------------------------------------------------------
if [ "$MODE" = qnx ]; then
    TDIR=/data/pqc
    [ -f "$KEY" ] || { stage target FAIL "no $KEY (run vm/target-smoke.sh first)"; exit 1; }
    [ -d "$IMG/output" ] || { stage target FAIL "no image in $IMG (run vm/target-smoke.sh first)"; exit 1; }
    cd "$IMG" || { stage target FAIL "no $IMG"; exit 1; }
    mkqnximage --stop > /dev/null 2>&1 || true
    rm -f output/qemu.pid
    nohup mkqnximage --run=-h > "$OUT/target-run.log" 2>&1 < /dev/null &
    runpid=$!
    target_up=1
    # 11-19: the boot wait of vm/loop.sh (11-16). One 'mkqnximage --getip' right after the start exits 0 with no
    # address while the guest still boots, so: QEMU pid from output/qemu.pid, accel from that process, then
    # getip again until GETIP_TIMEOUT.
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
          -o "UserKnownHostsFile=$KH" -o ConnectTimeout=20 -o "ControlPath=$HOME/.ssh/qnx-svc-%C" -o LogLevel=ERROR)
    for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
        ssh "${SSHO[@]}" -o ControlMaster=yes -o ControlPersist=yes -f -N "root@$ip" >> "$OUT/target-run.log" 2>&1 \
            && { ssh_master="$ip"; break; }
        sleep 10
    done
    SSH=(ssh "${SSHO[@]}" -o ControlMaster=no "root@$ip")
    trunt() { timeout "$1" "${SSH[@]}" "$2"; }
    TADDR="$ip"
    SVC_BACKEND="devpqc:/dev/pqc/ctl"
    cd "$HOME_DIR" || exit 1
else
    TDIR="$W/target"
    accel=none
    echo "accel none (rehearsal)" >> "$OUT/env.txt"
    trunt() { timeout "$1" bash -c "$2"; }
    TADDR=127.0.0.1
    SVC_BACKEND="sock:$TDIR/pqcd.sock"
fi
trun() { trunt 300 "$1"; }
if trun 'uname -a' > "$OUT/target-uname.txt" 2>&1; then stage target PASS "$accel $(head -1 "$OUT/target-uname.txt" | cut -c1-80)"
else stage target FAIL "uname failed"; exit 1; fi
if [ "$MODE" = qnx ] && ! grep -q QNX "$OUT/target-uname.txt"; then stage target FAIL "uname does not say QNX"; exit 1; fi

# ---- 4. push (one 'cat >' per file, size checked) ----------------------------------------------------------
push_ok=1
trun "rm -r $TDIR > /dev/null 2>&1; mkdir -p $TDIR/bin $TDIR/keys $TDIR/cases $TDIR/cases-mutated $TDIR/ietf/cases $TDIR/inst" || push_ok=0
: > "$OUT/push.txt"
put() {  # put <local file> <target path>
    local want got
    want=$(wc -c < "$1" | tr -d ' ')
    trun "cat > $2" < "$1" || { echo "PUT FAIL $2" >> "$OUT/push.txt"; push_ok=0; return; }
    got=$(trun "wc -c < $2" 2>/dev/null | tr -d ' \r')
    case "$got" in ''|*[!0-9]*) got=$(trun "ls -l $2" 2>/dev/null | awk 'NR==1 {print $5}') ;; esac
    if [ "$want" = "$got" ]; then echo "PUT OK $2 $want" >> "$OUT/push.txt"
    else echo "PUT SIZE $2 want=$want got=$got" >> "$OUT/push.txt"; push_ok=0; fi
}
for b in $TBINS; do put "$B/pqcd/$b" "$TDIR/bin/$b"; done
put "$B/diag/diagd" "$TDIR/bin/diagd"; put "$B/ota-agent/ota-agent" "$TDIR/bin/ota-agent"; put "$B/bench/cpuload" "$TDIR/bin/cpuload"
put "$KIT/acvp/cases/dsa65_sigver_pure.tsv" "$TDIR/cases/dsa65_sigver_pure.tsv"
put "$KIT/acvp/cases-mutated/dsa65_sigver_pure.tsv" "$TDIR/cases-mutated/dsa65_sigver_pure.tsv"
put "$KIT/ietf/ietf-cases.tsv" "$TDIR/ietf/ietf-cases.tsv"
for d in "$KIT"/ietf/cases/*/*/; do
    rel="${d#"$KIT"/ietf/cases/}"; rel="${rel%/}"
    trun "mkdir -p $TDIR/ietf/cases/$rel" || push_ok=0
    for f in tbs.bin sig.bin pk.raw tamper-sig.bin tamper-tbs.bin; do put "$d$f" "$TDIR/ietf/cases/$rel/$f"; done
done
trun "chmod 755 $TDIR/bin/*" || push_ok=0
if [ "$push_ok" = 1 ]; then stage push PASS "$(grep -c '^PUT OK' "$OUT/push.txt") files"
else stage push FAIL "$(grep -m1 -v '^PUT OK' "$OUT/push.txt")"; exit 1; fi

# ---- 5. keys: the ECU key is made on the target and never leaves it; 0x29 test certificates here (pyca);
#      the OTA bundles and the signer public key come signed from the Mac in kit/ota/ -----------------------------
K="$W/keys"; remove_tree "$K"; mkdir -p "$K"
TK="$TDIR/keys"
if trun "$TDIR/bin/pqc-keygen ML-DSA-65 $TK/ecu.sk $TK/ecu.pk" > "$OUT/keys.txt" 2>&1 && trun "cat $TK/ecu.pk" > "$K/ecu.pk" \
   && "$PY" -I "$SRC/tester/uds_tester.py" mkcerts --out "$K" --ecu-pk "$K/ecu.pk" >> "$OUT/keys.txt" 2>&1 \
   && cp -R "$KIT/ota/ota-signer.pk" "$KIT/ota/ota-bundle" "$KIT/ota/ota-bundle-tampered" "$K/"; then
    for f in ca.der ecu.der ota-signer.pk; do put "$K/$f" "$TK/$f"; done
    for b in ota-bundle ota-bundle-tampered; do
        trun "mkdir -p $TK/$b"
        for f in "$K/$b"/*; do put "$f" "$TK/$b/$(basename "$f")"; done
    done
    ls -l "$K" | awk '{print $1, $5, $NF}' > "$OUT/keys-listing.txt"   # names and sizes only
    [ "$push_ok" = 1 ] && stage keys PASS "ecu key on target, certificates and bundle pushed" || { stage keys FAIL "push"; exit 1; }
else stage keys FAIL "$(tail -1 "$OUT/keys.txt")"; exit 1; fi
# the ECU secret key file is only on the target; no copy here
[ ! -e "$K/ecu.sk" ] || { stage keys FAIL "ecu.sk found on the build host"; exit 1; }

# ---- 6. service up: slot 0 ML-DSA-65 (ECU), slot 1 ML-DSA-87 in memory only (long signs for the priority check)
svc_start() {  # svc_start [extra service options]
    if [ "$MODE" = qnx ]; then
        trun "test -e /dev/pqc/ctl" && { log "stale /dev/pqc/ctl"; return 1; }
        SVC_PID=$(trun "cd $TDIR || exit 1; ./bin/pqcd -t 4 -P 10 $* -k 0:ML-DSA-65:$TK/ecu.sk:$TK/ecu.pk -g 1:ML-DSA-87:$TK/slot1.pk > $TDIR/pqcd.log 2>&1 < /dev/null & echo \$!")
        for _ in $(seq 1 50); do trun "test -e /dev/pqc/ctl" && return 0; sleep 0.1; done
    else
        trun "rm -f $TDIR/pqcd.sock"
        SVC_PID=$(trun "cd $TDIR || exit 1; ./bin/pqcd-sockd -s $TDIR/pqcd.sock -t 4 -P 10 -k 0:ML-DSA-65:$TK/ecu.sk:$TK/ecu.pk -g 1:ML-DSA-87:$TK/slot1.pk > $TDIR/pqcd.log 2>&1 < /dev/null & echo \$!")
        for _ in $(seq 1 50); do trun "test -S $TDIR/pqcd.sock" && return 0; sleep 0.1; done
    fi
    return 1
}
svc_stop() {
    [ -n "$SVC_PID" ] || return 0
    trun "kill $SVC_PID" > /dev/null 2>&1
    for _ in $(seq 1 50); do trun "kill -0 $SVC_PID" > /dev/null 2>&1 || break; sleep 0.1; done
    SVC_PID=""
}
if svc_start; then stage service PASS "pid $SVC_PID backend $SVC_BACKEND"
else stage service FAIL "$(trun "cat $TDIR/pqcd.log" 2>&1 | tail -1)"; exit 1; fi
trun "cat $TDIR/pqcd.log" > "$OUT/pqcd-start.log" 2>&1

# ---- 7. answers through the service: ACVP-Server ML-DSA-65 sigVer (pure, with context) and IETF certificates
V="$TDIR/bin/pqc-vectors"
trunt 900 "$V acvp-sigver -b $SVC_BACKEND -l service $TDIR/cases/dsa65_sigver_pure.tsv" > "$OUT/acvp-devpqc-sigver.txt" 2>&1
echo "# exit=$?, service path" >> "$OUT/acvp-devpqc-sigver.txt"
trunt 900 "$V acvp-sigver -b $SVC_BACKEND -l service-mutated $TDIR/cases-mutated/dsa65_sigver_pure.tsv" > "$OUT/acvp-devpqc-sigver-selftest.txt" 2>&1
echo "# exit=$?, service path" >> "$OUT/acvp-devpqc-sigver-selftest.txt"
n_ok=$(grep -c '^CASE .* PASS ' "$OUT/acvp-devpqc-sigver.txt"); n_all=$(grep -c '^CASE ' "$OUT/acvp-devpqc-sigver.txt")
n_mut=$(grep -c '^CASE .* PASS ' "$OUT/acvp-devpqc-sigver-selftest.txt")
if [ "$n_all" -gt 0 ] && [ "$n_ok" = "$n_all" ] && [ "$n_mut" = 0 ]; then stage sigver PASS "$n_ok/$n_all, mutated PASS 0"
else stage sigver FAIL "$n_ok/$n_all, mutated PASS $n_mut"; fi
trunt 1800 "$V ietf -b $SVC_BACKEND $TDIR/ietf/ietf-cases.tsv $TDIR/ietf/cases" > "$OUT/ietf-target.tsv" 2> "$OUT/ietf-target.err"
rc=$?
rows=$(awk 'NR>1' "$OUT/ietf-target.tsv" | grep -c .); pass=$(awk -F'\t' 'NR>1 && $4=="pass"' "$OUT/ietf-target.tsv" | grep -c .)
rej=$(awk -F'\t' 'NR>1 {n+=($5=="fail")+($6=="fail")} END {print n+0}' "$OUT/ietf-target.tsv")
if [ "$rc" -eq 0 ]; then stage ietf PASS "rows $rows pass $pass tampered rejected $rej/$((rows * 2))"
else stage ietf FAIL "rc $rc rows $rows"; fi

# ---- 8. concurrent clients: 8 threads, own handles, sign + verify + tamper check, replies never mixed --------
trunt 1800 "$TDIR/bin/pqc-stress -b $SVC_BACKEND -c 8 -n 100 -x 10" > "$OUT/stress.txt" 2>&1
if grep -q '^STRESS .* PASS$' "$OUT/stress.txt"; then stage stress PASS "$(grep '^STRESS' "$OUT/stress.txt" | cut -c1-90)"
else stage stress FAIL "$(tail -1 "$OUT/stress.txt")"; fi

# ---- 9. priority: two clients (SCHED_FIFO 60 and 10) sign with ML-DSA-87 for 15 s; pool threads sampled -------
prio_snap() {  # prio_snap <label>
    local i
    for i in $(seq 1 20); do
        echo "## sample $i $1"
        if [ "$MODE" = qnx ]; then
            # DOC (QNX 8.0 pidin): default columns "pid tid name prio STATE Blocked", prio like 10r / 1f (number
            # then policy letter). -F "%a %b %h %p %J %B" is the 'threads' shorthand with %p (priority) in place
            # of the process name: pid, tid, thread name (pool threads are 'pqcd-pool'), prio, state, blocked.
            trun "pidin -p $SVC_PID" 2>&1
            trun "pidin -p $SVC_PID -F '%a %b %h %p %J %B'" 2>&1
        else
            trun "ps -L -o pid,tid,cls,rtprio,pri,comm -p $SVC_PID" 2>&1
        fi
        sleep 0.5
    done
}
prio_round() {  # prio_round <label>
    echo "### $1: pqc-stress -c 2 -p 60,10 -s 1 -t 15 (ML-DSA-87 slot 1), service pid $SVC_PID"
    trun "cd $TDIR || exit 1; ./bin/pqc-stress -b $SVC_BACKEND -c 2 -t 15 -p 60,10 -s 1 -x 0 > $TDIR/prio-stress.txt 2>&1 < /dev/null & echo \$!" > /dev/null
    sleep 2
    prio_snap "$1"
    sleep 6
    trun "cat $TDIR/prio-stress.txt"
    echo "### $1: service statistics"
    trun "$V stats -b $SVC_BACKEND" 2>&1
    [ "$MODE" = qnx ] && trun "cat /dev/pqc/stats" 2>&1
}
{
    echo "# QX12 priority check, mode $MODE, $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    prio_round "inherit (normal channel)"
    if [ "$MODE" = qnx ]; then
        svc_stop
        if svc_start -F; then prio_round "fixed (-F, _NTO_CHF_FIXED_PRIORITY)"; else echo "### fixed: pqcd -F did not start"; fi
        svc_stop; svc_start > /dev/null || echo "### restart failed"
    else
        echo "### fixed: no fixed priority channel on Linux (rehearsal)"
    fi
} > "$OUT/pidin-priority.txt" 2>&1
if grep -q '^prio_trace client_prio 60 .* thread_prio_min 60 thread_prio_max 60' "$OUT/pidin-priority.txt"; then
    stage priority PASS "client 60 served at 60"
elif [ "$MODE" = qnx ]; then stage priority FAIL "no prio_trace line with client 60 served at 60 (see pidin-priority.txt)"
else stage priority SKIP "rehearsal: no inheritance on a socket daemon"; fi

# ---- 10. key isolation: the ECU key bytes in diagd (service backend) vs the service and diagd direct ---------
# diagd opens its backend per connection (diag/diagd.c), so each diagd first serves one 0x29 authentication:
# the direct backend has then loaded the key, and the service backend diagd has had a signature made for it.
LISTEN=127.0.0.1; [ "$MODE" = qnx ] && LISTEN=0.0.0.0
ks_auth() {  # ks_auth <port> <label>
    "$PY" -I "$SRC/tester/uds_tester.py" auth --host "$TADDR" --port "$1" --certs "$K" --label "$2" 2>&1 | grep -m1 'AUTH '
}
{
    echo "# QX12 key scan, mode $MODE"
    if [ "$MODE" = qnx ]; then
        D1=$(trun "cd $TDIR || exit 1; ./bin/diagd -l $LISTEN -P $((UDS_PORT + 1)) -b $SVC_BACKEND -s 0 -C $TK/ca.der -E $TK/ecu.der -p 60 -o $TDIR/ks1.csv > $TDIR/ks1.log 2>&1 < /dev/null & echo \$!")
        D2=$(trun "cd $TDIR || exit 1; ./bin/diagd -l $LISTEN -P $((UDS_PORT + 2)) -b direct:0:ML-DSA-65:$TK/ecu.sk:$TK/ecu.pk -s 0 -C $TK/ca.der -E $TK/ecu.der -p 60 -o $TDIR/ks2.csv > $TDIR/ks2.log 2>&1 < /dev/null & echo \$!")
        sleep 2
        echo "## one authentication on each diagd before the scan"
        ks_auth $((UDS_PORT + 1)) ks-service; ks_auth $((UDS_PORT + 2)) ks-direct
        echo "## diagd service backend pid $D1, diagd direct pid $D2, service pid $SVC_PID"
        trun "$TDIR/bin/pqc-keyscan -k $TK/ecu.sk $D1 $SVC_PID $D2" 2>&1
        trun "kill $D1 $D2" 2>&1
    else
        # Linux lets only a parent read another process's memory (ptrace scope): scan each as a child,
        # with the authentication sent from here during the wait.
        echo "## diagd with the service backend"
        (sleep 1; ks_auth $((UDS_PORT + 1)) ks-service) > "$W/ks-auth1.txt" 2>&1 &
        trun "$TDIR/bin/pqc-keyscan -k $TK/ecu.sk -d 4000 -- $TDIR/bin/diagd -l 127.0.0.1 -P $((UDS_PORT + 1)) -b $SVC_BACKEND -s 0 -C $TK/ca.der -E $TK/ecu.der -o $TDIR/ks1.csv" 2>&1
        wait; cat "$W/ks-auth1.txt"
        echo "## the service (a second socket daemon with the same key)"
        trun "$TDIR/bin/pqc-keyscan -k $TK/ecu.sk -d 1500 -- $TDIR/bin/pqcd-sockd -s $TDIR/ks.sock -t 1 -k 0:ML-DSA-65:$TK/ecu.sk:$TK/ecu.pk" 2>&1
        echo "## diagd with the direct backend"
        (sleep 1; ks_auth $((UDS_PORT + 2)) ks-direct) > "$W/ks-auth2.txt" 2>&1 &
        trun "$TDIR/bin/pqc-keyscan -k $TK/ecu.sk -d 4000 -- $TDIR/bin/diagd -l 127.0.0.1 -P $((UDS_PORT + 2)) -b direct:0:ML-DSA-65:$TK/ecu.sk:$TK/ecu.pk -s 0 -C $TK/ca.der -E $TK/ecu.der -o $TDIR/ks2.csv" 2>&1
        wait; cat "$W/ks-auth2.txt"
    fi
} > "$OUT/keyscan.txt" 2>&1
ks=$(grep '^KEYSCAN pid' "$OUT/keyscan.txt" | awk '{print $NF}' | tr '\n' ' ')
na=$(grep -c 'AUTH ACCEPTED' "$OUT/keyscan.txt")
case "$ks:$na" in "ABSENT FOUND FOUND :2") stage keyscan PASS "after one auth each: diagd ABSENT, service FOUND, diagd direct FOUND" ;;
              *) stage keyscan FAIL "got: ${ks:-no KEYSCAN lines}, auths accepted $na/2" ;; esac

# ---- optional hardening view (QNX_SVC_HARDEN=1, qnx only, not a stage) --------------------------------------
if [ "$HARDEN" = 1 ] && [ "$MODE" = qnx ]; then
    {
        echo "# QNX_SVC_HARDEN: pqcd -L (procmgr_ability: root abilities denied and locked), then the key scan as root"
        echo "# and as uid $SCAN_UID (a diagd that does not run as root). Not part of stages.tsv."
        svc_stop
        if svc_start -L; then
            trun "cat $TDIR/pqcd.log" 2>&1 | grep -E 'lockdown|procmgr_ability'
            echo "## service pid $SVC_PID, as root"
            trun "$TDIR/bin/pqc-keyscan -k $TK/ecu.sk $SVC_PID" 2>&1
            echo "## service pid $SVC_PID, as uid $SCAN_UID"
            trun "$TDIR/bin/pqc-keyscan -k $TK/ecu.sk -u $SCAN_UID $SVC_PID" 2>&1
            echo "## /dev/pqc still answers after the lockdown"
            trun "cat /dev/pqc/stats" 2>&1 | head -3
        else
            echo "### pqcd -L did not start: $(trun "cat $TDIR/pqcd.log" 2>&1 | tail -1)"
        fi
        svc_stop; svc_start > /dev/null || echo "### restart without -L failed"
    } > "$OUT/keyscan-harden.txt" 2>&1
    # 11-17: parenthesised (BWK awk rejected the bare comparison in print) and an ERROR line no longer reads as DENIED
    hv=$(grep -E '^KEYSCAN pid' "$OUT/keyscan-harden.txt" \
        | awk '{ r = ($NF == "FOUND" || $NF == "ABSENT") ? $NF : (/ DENIED / ? "DENIED" : "ERROR"); print r }' | tr '\n' ' ')
    log "HARDEN lockdown=$(grep -c 'lockdown: every root ability denied' "$OUT/keyscan-harden.txt") scans: ${hv:-none} (want FOUND DENIED)"
fi

# ---- optional RTOS contrast (QNX_SVC_CONTRAST=1, qnx only, not a stage; values in bench/SPEC-B.md) -----------
# The client runs on the target, not through the network: with no idle time the load starves anything under 40,
# and spec A's direct histogram (signing at 60, yet spread over 0 to 10 ms) says the network path is under 40.
# pqc-stress starts first, then cpuload in the same shell: once cpuload runs, the shell (priority 10) is starved
# until cpuload -d ends, so nothing may be started after it.
if [ "$CONTRAST" = 1 ] && [ "$MODE" = qnx ]; then
    CT_S=8; CT_LOAD_S=15; CT_P2=50   # client: start 0 s, key read, first sign at 2 s, last at 10 s; load 1 s to 16 s
    ct_run() {  # ct_run <backend>
        trunt 120 "cd $TDIR || exit 1; ./bin/pqc-stress -b $1 -c 1 -p 60 -w 2000 -t $CT_S -x 0 -D $CT_P2 > $TDIR/ct.txt 2>&1 < /dev/null & sleep 1; ./bin/cpuload -p 40 -b 10 -i 0 -d $CT_LOAD_S > $TDIR/ct-load.txt 2>&1 < /dev/null; wait; cat $TDIR/ct.txt; tail -2 $TDIR/ct-load.txt" 2>&1
        echo "# exit=$?"
    }
    sockd_start() {
        trun "rm -f $TDIR/ct.sock"
        SVC_PID=$(trun "cd $TDIR || exit 1; ./bin/pqcd-sockd -s $TDIR/ct.sock -t 4 -P 10 -k 0:ML-DSA-65:$TK/ecu.sk:$TK/ecu.pk > $TDIR/ct-sockd.log 2>&1 < /dev/null & echo \$!")
        for _ in $(seq 1 50); do trun "test -S $TDIR/ct.sock" && return 0; sleep 0.1; done
        return 1
    }
    {
        echo "# QNX_SVC_CONTRAST $(date -u '+%Y-%m-%dT%H:%M:%SZ'): pqc-stress -c 1 -p 60 -w 2000 -t $CT_S -x 0 -D $CT_P2, cpuload -p 40 -b 10 -i 0 -d $CT_LOAD_S started 1 s later"
        trun "pidin info" 2>&1 | head -4
        svc_stop
        for rep in 1 2 3; do
            for cfg in direct sockd devpqc devpqc-F; do
                echo "### rep $rep config $cfg"
                be=""
                case "$cfg" in
                    direct) be="direct:0:ML-DSA-65:$TK/ecu.sk:$TK/ecu.pk" ;;
                    sockd) sockd_start && be="sock:$TDIR/ct.sock" ;;
                    devpqc) svc_start && be="devpqc:/dev/pqc/ctl" ;;
                    devpqc-F) svc_start -F && be="devpqc:/dev/pqc/ctl" ;;
                esac
                if [ -n "$be" ]; then ct_run "$be"; else echo "### $cfg did not start"; fi
                trunt 20 true > /dev/null 2>&1 || { echo "### target unreachable after $cfg, contrast stopped"; break 2; }
                svc_stop
                sleep 1
            done
        done
        svc_start > /dev/null || echo "### restart failed"
    } > "$OUT/rtos-contrast.txt" 2>&1
    cv=$(awk '/^### rep/ {c=$5} /^STRESS over_ms/ {split($3,a,"="); s[c]+=a[2]; n[c]++} END {for (k in s) printf "%s=%d/%d ", k, s[k], n[k]}' "$OUT/rtos-contrast.txt")
    log "CONTRAST over_50ms per config (sum/runs): ${cv:-none}"
    if grep -q '^### target unreachable' "$OUT/rtos-contrast.txt"; then
        log "CONTRAST target unreachable, round ends here (later steps need the target)"
        SVC_PID=""; exit 1
    fi
fi

# ---- 11. UDS 0x29 authentication and the negative suite, tester here, diagd on the target -------------------
DP=$(trun "cd $TDIR || exit 1; ./bin/diagd -l $LISTEN -P $UDS_PORT -b $SVC_BACKEND -s 0 -C $TK/ca.der -E $TK/ecu.der -p 60 -o $TDIR/uds29.csv > $TDIR/uds29-diagd.log 2>&1 < /dev/null & echo \$!")
sleep 2
{
    echo "## auth"; "$PY" -I "$SRC/tester/uds_tester.py" auth --host "$TADDR" --port "$UDS_PORT" --certs "$K" --label target 2>&1
    echo "# exit=$?"
    echo "## negative"; "$PY" -I "$SRC/tester/uds_tester.py" negative --host "$TADDR" --port "$UDS_PORT" --certs "$K" --label target \
        --events "$OUT/uds29-events.jsonl" 2>&1
    echo "# exit=$?"
} > "$OUT/uds29.txt"
trun "kill $DP" > /dev/null 2>&1
trun "cat $TDIR/uds29.csv" > "$OUT/uds29-diagd.csv" 2>&1
if grep -q 'AUTH ACCEPTED' "$OUT/uds29.txt" && [ "$(grep -c '^# exit=0' "$OUT/uds29.txt")" = 2 ]; then
    stage uds29 PASS "accepted, $(grep -c ' PASS' "$OUT/uds29.txt") PASS lines"
else stage uds29 FAIL "$(grep -m1 -i 'fail\|error' "$OUT/uds29.txt" || echo 'see uds29.txt')"; fi

# ---- 12. OTA: install the signed liboqs release through the service, reject the 1-byte tampered copy --------
{
    echo "## good bundle"
    trun "cd $TDIR && ./bin/ota-agent -b $SVC_BACKEND -k $TK/ota-signer.pk -i $TDIR/inst -p 10 $TK/ota-bundle" 2>&1; echo "# exit=$?"
    echo "## tampered bundle"
    trun "cd $TDIR && ./bin/ota-agent -b $SVC_BACKEND -k $TK/ota-signer.pk -i $TDIR/inst -p 10 $TK/ota-bundle-tampered" 2>&1; echo "# exit=$?"
    echo "## installed file sha256 (hashed on the build host)"
    trun "cat $TDIR/inst/liboqs-0.16.0.tar.gz" | sha256sum
    echo "## install dir"; trun "ls -l $TDIR/inst" 2>&1
} > "$OUT/ota.txt" 2>&1
want=$(sha256sum "$KIT/liboqs-0.16.0.tar.gz" | cut -d' ' -f1)
if grep -q 'OTA RESULT INSTALLED' "$OUT/ota.txt" && grep -q 'OTA RESULT REJECTED' "$OUT/ota.txt" && grep -q "^$want " "$OUT/ota.txt"; then
    stage ota PASS "installed (sha256 matches), tampered REJECTED"
else stage ota FAIL "see ota.txt"; fi

# ---- 13. the service statistics after all of the above (image 4: target shell stats) -------------------------
if [ "$MODE" = qnx ]; then trun "cat /dev/pqc/stats" > "$OUT/devpqc-stats.txt" 2>&1
else trun "$V stats -b $SVC_BACKEND" > "$OUT/devpqc-stats.txt" 2>&1; fi
stage stats PASS "$(wc -l < "$OUT/devpqc-stats.txt" | tr -d ' ') lines"
svc_stop

# ---- 14. bench: the SPEC measurement (bench/run-all.sh), 9 runs ------------------------------------------------
if [ "$BENCH" = 1 ]; then
    { cat "$OUT/env.txt"; echo "qemu_cmdline $(head -1 "$OUT/qemu-cmdline.txt" 2>/dev/null)"; } > "$W/env-extra.txt"
    if [ "$MODE" = qnx ]; then
        PLACE=(--where target --target-ssh "${SSH[*]}" --target-dir "$TDIR" --target-addr "$TADDR" --env-extra "$W/env-extra.txt")
    else
        PLACE=(--where host --bin "$B/pqcd" --bin "$B/diag" --bin "$B/ota-agent" --bin "$B/bench" --configs direct,sockd --env-extra "$W/env-extra.txt")
    fi
    # bench/run.sh: --keys is the tester side; the service side reads $TDIR/keys on the target. On a rehearsal
    # host both are this host, so the tester files join the target keys dir (inside $W, removed at the end).
    BK="$K"
    if [ "$MODE" = rehearsal ]; then cp -R "$K"/. "$TK"/; BK="$TK"; fi
    bash "$SRC/bench/run-all.sh" --keys "$BK" --results "$OUT/bench" "${PLACE[@]}" > "$OUT/bench.txt" 2>&1
    rc=$?
    if [ "$rc" -eq 0 ]; then stage bench PASS "$(grep -c '^run .* exit 0' "$OUT/bench/run-all.log") runs"
    else stage bench FAIL "run-all exit $rc"; fi
else
    stage bench SKIP "QNX_SVC_BENCH=0"
fi

# ---- 15. secrets check on the way out: no key material in out/ ------------------------------------------------
if grep -rIl -E 'BEGIN .*PRIVATE[ ]KEY' "$OUT" > /dev/null 2>&1 || find "$OUT" -name '*.sk' -o -name '*.pem' | grep -q .; then
    stage secrets FAIL "key material under out/"
else stage secrets PASS "no *.sk, *.pem or private key blocks in out/"; fi

if grep -q $'\tFAIL\t' "$OUT/stages.tsv"; then exit 1; fi
exit 0
