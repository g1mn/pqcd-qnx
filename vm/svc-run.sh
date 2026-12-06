#!/usr/bin/env bash
# QX12 Mac-side driver for one service round (vm/svc.sh): kit, push, run detached, poll, pull, scan.
#   QNX_VM_APPROVED=U1 bash vm/svc-run.sh --target vm [--no-bench]     the Azure VM and the QNX target (evidence/raw/)
#   QNX_SVC_HARDEN=1 [QNX_SVC_SCAN_UID=1000] in front of either line passes the vm/svc.sh hardening view through
#   QNX_SVC_PRIO_PROBE=1 in front of either line builds the vm/svc.sh priority probe into pqcd (root cause only)
#   bash vm/svc-run.sh --target ssh:<alias> [--no-bench]               rehearsal on a Linux host (evidence/rehearsal/)
# With the bench step (default) on the VM it refuses to start unless bench/SPEC.md is frozen: the tag
# spec-frozen exists and the working copy of bench/SPEC.md equals the tagged one (bench/check.py --frozen).
# The VM is started only for the round and deallocated at the end (vm/vmctl.sh), also on errors.
# Exit: 0 round passed, 1 round failed, 2 usage, 3 not approved, 4 host unreachable, 5 spec not frozen.
set -uo pipefail
VMDIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$VMDIR/.." && pwd)"
# shellcheck disable=SC1091
[ -f "$VMDIR/site.local.sh" ] && . "$VMDIR/site.local.sh"
TARGET=""; BENCH=1
while [ $# -gt 0 ]; do
    case "$1" in
        --target) TARGET="${2:-}"; shift 2 ;;
        --no-bench) BENCH=0; shift ;;
        *) echo "usage: $0 --target vm|ssh:<alias> [--no-bench]" >&2; exit 2 ;;
    esac
done
# 11-19: QNX_SVC_HARDEN and QNX_SVC_SCAN_UID reach vm/svc.sh only through the launch env list (they were dropped before)
HARDEN="${QNX_SVC_HARDEN:-0}"; SCAN_UID="${QNX_SVC_SCAN_UID:-1000}"
case "$HARDEN:$SCAN_UID" in [01]:[0-9]*) ;; *) echo "QNX_SVC_HARDEN must be 0 or 1, QNX_SVC_SCAN_UID a number" >&2; exit 2 ;; esac
# 11-19: QNX_SVC_PRIO_PROBE=1 builds the root cause probe into pqcd (vm/svc.sh), same launch env list
PROBE="${QNX_SVC_PRIO_PROBE:-0}"
case "$PROBE" in [01]) ;; *) echo "QNX_SVC_PRIO_PROBE must be 0 or 1" >&2; exit 2 ;; esac
CONTRAST="${QNX_SVC_CONTRAST:-0}"
case "$CONTRAST" in [01]) ;; *) echo "QNX_SVC_CONTRAST must be 0 or 1" >&2; exit 2 ;; esac
STATE="$REPO/.cycle/svc"; mkdir -p "$STATE"
LOG="$STATE/svc-run.log"
say() { echo "$(TZ=Asia/Seoul date '+%Y-%m-%d %H:%M:%S KST') $*" | tee -a "$LOG"; }

case "$TARGET" in
    vm)
        MODE=qnx; RH=qnx-svc; EVROOT="$REPO/evidence/raw"
        # shellcheck disable=SC1091
        . "$VMDIR/vm.conf"; . "$VMDIR/lib.sh"
        [ "${QNX_VM_APPROVED:-}" = U1 ] || { echo "STOP: the VM costs money; run only after approvals.json U1 (QNX_VM_APPROVED=U1)" >&2; exit 3; }
        if [ "$BENCH" = 1 ] && ! python3 -I "$REPO/bench/check.py" --frozen > "$STATE/frozen.txt" 2>&1; then
            cat "$STATE/frozen.txt" >&2; echo "STOP: bench/SPEC.md is not frozen (bash bench/freeze-spec.sh first, or --no-bench)" >&2; exit 5
        fi
        SSHV=(ssh -F "$QNX_VM_SSH_CONFIG" -o ConnectTimeout=20 -o BatchMode=yes qnx-vm)
        RSYNC_E="ssh -F $QNX_VM_SSH_CONFIG -o BatchMode=yes"; RHOST=qnx-vm; WRAP="" ;;
    ssh:*)
        MODE=rehearsal; RH=jobs/qnx-svc-rehearsal; EVROOT="$REPO/evidence/rehearsal"
        RHOST="${TARGET#ssh:}"
        SSHV=(ssh -o ConnectTimeout=20 -o BatchMode=yes "$RHOST")
        RSYNC_E="ssh -o BatchMode=yes"
        WRAP="flock \$HOME/jobs/.one-at-a-time systemd-run --user --scope -q -p MemoryMax=${QNX_CYCLE_MEM:-4G} -p CPUQuota=100% nice -n 19" ;;
    *) echo "--target must be vm or ssh:<alias>" >&2; exit 2 ;;
esac
R() { "${SSHV[@]}" "$@"; }
rs() { rsync -a -e "$RSYNC_E" "$@"; }

if [ -n "${QNX_QUIET_HOST:-}" ] && [ "$RHOST" = "$QNX_QUIET_HOST" ]; then   # the shared server's quiet window
    d=$(TZ=Asia/Seoul date +%F); hm=$(TZ=Asia/Seoul date +%H%M)
    case "$d" in 2026-11-11|2026-11-14|2026-11-17) [ "$hm" -ge 1830 ] && { say "STOP quiet window on $RHOST"; exit 4; } ;; esac
fi

vm_started=0
on_exit() {
    local rc=$?
    if [ "$TARGET" = vm ] && [ "$vm_started" = 1 ]; then
        bash "$VMDIR/vmctl.sh" stop > "$STATE/vm-stop.txt" 2>&1
        say "VM power=$(vm_power)"
    fi
    [ -n "${KIT:-}" ] && [ -d "$KIT" ] && rm -r -- "$KIT"
    exit "$rc"
}
trap on_exit EXIT

if [ "$TARGET" = vm ]; then
    if [ "$(vm_power)" != "VM running" ]; then bash "$VMDIR/vmctl.sh" start > "$STATE/vm-start.txt" 2>&1 || { say "STOP VM start failed"; exit 4; }; fi
    vm_started=1
    for i in 1 2 3 4 5 6 7 8 9 10; do R true 2> /dev/null && break; sleep 20; done
fi
R true 2> /dev/null || { say "STOP unreachable $RHOST"; exit 4; }

KIT="$(mktemp -d)/kit"
bash "$VMDIR/svc-kit.sh" "$KIT" > "$STATE/kit.txt" 2>&1 || { cat "$STATE/kit.txt"; say "STOP kit"; exit 1; }
R "mkdir -p $RH/src $RH/out" || { say "STOP mkdir"; exit 4; }
rs --delete "$KIT/" "$RHOST:$RH/kit/" || { say "STOP kit rsync"; exit 4; }
for d in port pqcd diag ota bench tester conformance/acvp vm; do
    R "mkdir -p $RH/src/$d"
    rs --delete --exclude 'build*/' --exclude 'ssh-config.local' --exclude 'usage.jsonl' --exclude 'cycle.*' \
        --exclude '.env*' --exclude '*.key' --exclude '*.lic' --exclude '__pycache__/' --exclude 'results/' \
        "$REPO/$d/" "$RHOST:$RH/src/$d/" || { say "STOP rsync $d"; exit 4; }
done
id="$(TZ=Asia/Seoul date +%Y%m%d-%H%M%S)-svc"
R "cd $RH || exit 1; setsid nohup $WRAP env QNX_LOOP_MODE=$MODE QNX_LOOP_HOME=\$HOME/$RH QNX_SVC_BENCH=$BENCH QNX_SVC_HARDEN=$HARDEN QNX_SVC_SCAN_UID=$SCAN_UID QNX_SVC_PRIO_PROBE=$PROBE QNX_SVC_CONTRAST=$CONTRAST bash src/vm/svc.sh $id > out/$id.nohup 2>&1 < /dev/null &" \
    || { say "STOP launch"; exit 4; }
say "ROUND $id launched target=$TARGET mode=$MODE bench=$BENCH harden=$HARDEN probe=$PROBE contrast=$CONTRAST"
t0=$(date +%s); misses=0
while :; do
    sleep 60
    st=$(R "test -f $RH/out/$id/DONE && echo done || echo wait" 2> /dev/null) || st=""
    if [ -z "$st" ]; then misses=$((misses + 1)); [ "$misses" -ge 15 ] && { say "STOP lost contact"; exit 4; }; continue; fi
    misses=0
    [ "$st" = done ] && break
    [ $(( $(date +%s) - t0 )) -ge 10800 ] && { say "STOP round over 3 h"; exit 1; }
done
stage="$STATE/stage-$id"; mkdir -p "$stage"
rs "$RHOST:$RH/out/$id/" "$stage/" && rs "$RHOST:$RH/out/$id.nohup" "$stage/svc-nohup.txt" 2> /dev/null
if ! bash "$VMDIR/pull-evidence.sh" --scan "$stage" > "$STATE/scan-$id.txt" 2>&1; then
    say "STOP scan hit, staged copy $stage, see $STATE/scan-$id.txt"; exit 1
fi
ev="$EVROOT/$id"; mkdir -p "$ev"; cp -Rp "$stage"/. "$ev/"; rm -r -- "$stage"  # -p keeps tester.csv times for bench/check.py
R "rm -r $RH/out/$id $RH/out/$id.nohup" > /dev/null 2>&1
say "ROUND $id done in $(( $(date +%s) - t0 ))s: $(awk -F'\t' '{printf "%s=%s ", $1, $2}' "$ev/stages.tsv")"
say "judge: python3 -I conformance/stage2.py --round ${ev#"$REPO"/}"
grep -q $'\tFAIL\t' "$ev/stages.tsv" && exit 1
exit 0
