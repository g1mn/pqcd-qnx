#!/usr/bin/env bash
# QX10 Mac-side driver: push the repo to the build host, run vm/loop.sh there detached, poll, pull the text
# evidence back (scanned). When a round fails it stops with reason needs-fix and writes the fix brief
# (prep/agy/qx10-fix-<round>.md) for a Claude session. The agy auto-fix of port/, conformance/acvp/ or
# pqcd/qnx/ is OFF by default (11-16): agy can bill a paid API, and a call made inside this script never shows
# in the top-level command the paid-api guard hook reads. Turn it on only after the user approves it:
#   QNX_CYCLE_AGY=1 ALLOW_PAID_API=1 vm/cycle.sh ...   (a stub under vm/selftest/ needs only QNX_CYCLE_AGY=1)
# agy never touches the VM or ssh; it only sees the repo and the pulled logs.
#   vm/cycle.sh [--bg] [--rounds N] [--target vm|host:<alias>|ssh:<alias>] [--repo DIR]
#   --bg             run in the background under caffeinate (output in <repo>/vm/cycle.out)
#   --rounds N       at most N rounds (default 6)
#   --target vm      the Azure VM through vm/ssh-config.local (default). Needs QNX_VM_APPROVED=U1 because it
#                    starts the VM. It deallocates the VM while agy works (QNX_CYCLE_PARK_VM=1, default) and always
#                    at exit.
#   --target host:A  U1 fallback: the same qnx round on a free x86_64 host A after QX09 installed
#                    the SDP and proved the target there. Evidence goes to evidence/raw/. No VM calls.
#   --target ssh:A   rehearsal on ssh alias A (QNX_LOOP_MODE=rehearsal, Linux build, no QEMU). Runs under
#                    flock ~/jobs/.one-at-a-time, systemd-run (CPU 100%, 4G) and nice 19, like
#                    the shared server's job wrapper, and honours its quiet window (QNX_QUIET_HOST).
#                    Evidence goes to evidence/rehearsal/, never evidence/raw/.
#                    With QNX_CYCLE_DOUBLE=1 it runs loop.sh in qnx mode against test doubles instead
#                    (vm/selftest/qnx-double/run.sh: fake qcc, mkqnximage and target ssh). Not QNX evidence.
#                    The double needs an x86_64 host; an aarch64 server cannot run it.
#   --repo DIR       repo to push and to let agy fix (default: the repo holding this script)
# Env: QNX_CYCLE_AGY_CMD (default agy-job.sh on PATH, or set in vm/site.local.sh), QNX_CYCLE_AGY_MODEL
#   (gemini-4-argon-high), QNX_CYCLE_AGY_FALLBACK (space separated, tried in order after a quota error;
#   default "claude-opus-5-5-high gemini-3.8-flash-high"), QNX_CYCLE_ROUND_TIMEOUT (seconds, 14400),
#   QNX_CYCLE_AGY_TIMEOUT (seconds, 5700), QNX_CYCLE_POLL (60), QNX_CYCLE_MEM (rehearsal MemoryMax, 4G; use 2G on
#   a 2-core host), QNX_CYCLE_SHUTDOWN_MARGIN (minutes, 90: with --target vm no round starts this close to the
#   daily auto-shutdown QNX_VM_SHUTDOWN_UTC in vm.conf).
# Writes <repo>/vm/cycle.log (one line per event), evidence dirs, prep/agy/qx10-fix-<round>.md and
# <repo>/.cycle/ (gitignored: lock, staging, pre-agy snapshots).
# Stop reasons: pass, needs-fix, same-error-twice, max-rounds, infra, agy-exit, agy-quota, agy-scope,
#   agy-no-change, paid-api-guard, pqcd-outside-scope, lost-contact, round-timeout, scan-hit, quiet-window,
#   shutdown-window, unreachable.
# Exit: 0 stopped on pass, 1 stopped for another reason, 2 usage, 3 VM not approved, 4 host unreachable.
set -uo pipefail

ME="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
ARGS=("$@")
BG=0; ROUNDS=6; TARGET=vm; REPO="$(cd "$(dirname "$0")/.." && pwd)"
while [ $# -gt 0 ]; do
    case "$1" in
        --bg) BG=1; shift ;;
        --rounds) ROUNDS="${2:?}"; shift 2 ;;
        --target) TARGET="${2:?}"; shift 2 ;;
        --repo) REPO="$(cd "${2:?}" && pwd)"; shift 2 ;;
        -h|--help) sed -n '2,36p' "$ME"; exit 0 ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
    esac
done

if [ "$BG" = 1 ]; then
    fwd=(); for a in "${ARGS[@]}"; do [ "$a" = --bg ] || fwd+=("$a"); done
    nohup caffeinate -i bash "$ME" "${fwd[@]}" > "$REPO/vm/cycle.out" 2>&1 < /dev/null &
    echo "cycle.sh pid $! log $REPO/vm/cycle.log output $REPO/vm/cycle.out"
    exit 0
fi

VMDIR="$REPO/vm"
# shellcheck disable=SC1091
[ -f "$VMDIR/site.local.sh" ] && . "$VMDIR/site.local.sh"
LOG="$VMDIR/cycle.log"
STATE="$REPO/.cycle"
AGY_CMD="${QNX_CYCLE_AGY_CMD:-agy-job.sh}"
AUTOFIX="${QNX_CYCLE_AGY:-0}"
AGY_MODEL="${QNX_CYCLE_AGY_MODEL:-gemini-4-argon-high}"
AGY_FALLBACK="${QNX_CYCLE_AGY_FALLBACK:-claude-opus-5-5-high gemini-3.8-flash-high}"
SHUTDOWN_MARGIN="${QNX_CYCLE_SHUTDOWN_MARGIN:-90}"
ROUND_TIMEOUT="${QNX_CYCLE_ROUND_TIMEOUT:-14400}"
AGY_TIMEOUT="${QNX_CYCLE_AGY_TIMEOUT:-5700}"
POLL="${QNX_CYCLE_POLL:-60}"
PARK="${QNX_CYCLE_PARK_VM:-1}"
ALLOWED_RE='^(port/|conformance/acvp/|pqcd/qnx/)'
# Not agy's: ignored build trees, caches, Finder files, and the files this script and vmctl.sh write.
NOT_AGY='(^|/)(build[^/]*|__pycache__)/|(^|/)\.DS_Store$|^vm/(cycle\.log|cycle\.out|usage\.jsonl|ssh-config\.local)$'
KITSRC="$REPO/remote/linux-base/work"

kst() { TZ=Asia/Seoul date '+%Y-%m-%d %H:%M:%S KST'; }
say() { echo "$(kst) $*" | tee -a "$LOG"; }

# agy may bill a paid API (agy-job.sh has no ALLOW_PAID_API check of its own), so the auto-fix needs both flags.
# Checked before the lock and the exit trap: with --target vm that trap deallocates the VM.
if [ "$AUTOFIX" = 1 ]; then
    case "$AGY_CMD" in
        */vm/selftest/*) ;;
        *) [ "${ALLOW_PAID_API:-}" = 1 ] || { say "STOP reason=paid-api-guard QNX_CYCLE_AGY=1 needs ALLOW_PAID_API=1 (user approval) for $(basename "$AGY_CMD")"; exit 2; } ;;
    esac
fi

case "$TARGET" in
    vm)
        MODE=qnx; RH=qnx-loop; EVROOT="$REPO/evidence/raw"; JOBS_REMOTE=4
        # shellcheck disable=SC1091
        . "$VMDIR/vm.conf"; . "$VMDIR/lib.sh"
        if [ "${QNX_VM_APPROVED:-}" != U1 ]; then
            echo "STOP: the VM costs money. Run only after approvals.json U1 is answered yes: QNX_VM_APPROVED=U1 $0 ..." >&2
            exit 3
        fi
        SSHV=(ssh -F "$QNX_VM_SSH_CONFIG" -o ConnectTimeout=20 -o BatchMode=yes qnx-vm)
        RSYNC_E="ssh -F $QNX_VM_SSH_CONFIG -o BatchMode=yes"; RHOST=qnx-vm
        WRAP="" ;;
    ssh:*)
        MODE=rehearsal; RH=jobs/qnx-loop-rehearsal; EVROOT="$REPO/evidence/rehearsal"; JOBS_REMOTE=2
        # QNX_CYCLE_DOUBLE=1: loop.sh in its qnx mode against test doubles (vm/selftest/qnx-double/run.sh),
        # to check the qnx code paths before VM time. Evidence still goes to evidence/rehearsal/.
        [ "${QNX_CYCLE_DOUBLE:-0}" = 1 ] && MODE=qnx-double
        RHOST="${TARGET#ssh:}"
        SSHV=(ssh -o ConnectTimeout=20 -o BatchMode=yes "$RHOST")
        RSYNC_E="ssh -o BatchMode=yes"
        WRAP="flock \$HOME/jobs/.one-at-a-time systemd-run --user --scope -q -p MemoryMax=${QNX_CYCLE_MEM:-4G} -p CPUQuota=100% nice -n 19" ;;
    host:*)
        # U1 fallback (approvals.json U1 declined or unanswered): real qnx mode on a free x86_64 host from
        # ~/.ssh/config that QX09 prepared the same way as the VM (bootstrap.sh, sdp-install.sh, target-smoke.sh
        # with QNX_SSH_HOST=<alias>). No Azure calls, nothing to deallocate. TCG only on that host (no /dev/kvm,
        # 2 cores, about 3.2 GB free), so the round is slow; it queues behind ~/jobs/.one-at-a-time like
        # remote-job.sh, with MemoryMax (QNX_CYCLE_MEM, default 3G, it includes the QEMU guest) and nice 19 but
        # no CPU quota (TCG needs the cores). Evidence goes to evidence/raw/ like the VM, accel is recorded.
        MODE=qnx; RH=jobs/qnx-loop; EVROOT="$REPO/evidence/raw"; JOBS_REMOTE=2
        RHOST="${TARGET#host:}"
        SSHV=(ssh -o ConnectTimeout=20 -o BatchMode=yes -o ForwardAgent=no "$RHOST")
        RSYNC_E="ssh -o BatchMode=yes -o ForwardAgent=no"
        WRAP="flock \$HOME/jobs/.one-at-a-time systemd-run --user --scope -q -p MemoryMax=${QNX_CYCLE_MEM:-3G} nice -n 19" ;;
    *) echo "--target must be vm, host:<alias> or ssh:<alias>" >&2; exit 2 ;;
esac
R() { "${SSHV[@]}" "$@"; }
rs() { rsync -a -e "$RSYNC_E" "$@"; }

for f in "$KITSRC/src/ext/liboqs-0.16.0.tar.gz" "$KITSRC/acvp/VECTORS.txt" "$VMDIR/loop.sh" "$VMDIR/loop-summary.py" \
         "$REPO/remote/linux-base/kat_check.py" "$REPO/prep/agy/qx10-fix.tmpl.md"; do
    [ -f "$f" ] || { echo "missing $f (QX03 work/ or QX10 files)" >&2; exit 2; }
done
ls "$KITSRC"/acvp/cases/*.tsv > /dev/null 2>&1 || { echo "missing $KITSRC/acvp/cases" >&2; exit 2; }

mkdir -p "$STATE" "$EVROOT"
if ! mkdir "$STATE/lock" 2>/dev/null; then
    p=$(cat "$STATE/lock/pid" 2>/dev/null)
    if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then echo "another cycle.sh runs (pid $p)" >&2; exit 2; fi
    rm -f "$STATE/lock/pid"; rmdir "$STATE/lock"; mkdir "$STATE/lock"
fi
echo $$ > "$STATE/lock/pid"

vm_started=0
on_exit() {
    local rc=$?
    if [ "$TARGET" = vm ]; then
        if [ "$(vm_power)" != "VM deallocated" ]; then bash "$VMDIR/vmctl.sh" stop > "$STATE/vm-stop.txt" 2>&1; fi
        say "VM power=$(vm_power)"
    fi
    rm -f "$STATE/lock/pid"; rmdir "$STATE/lock" 2>/dev/null
    exit "$rc"
}
trap on_exit EXIT
trap 'say "STOP reason=signal"; exit 1' INT TERM HUP

stop() { say "STOP reason=$1 ${2:-}"; [ "$1" = pass ] && exit 0; exit 1; }

quiet_window() {  # same rule as the shared server's job wrapper; QNX_QUIET_HOST comes from vm/site.local.sh
    [ -n "${QNX_QUIET_HOST:-}" ] && [ "$RHOST" = "$QNX_QUIET_HOST" ] || return 1
    local d hm
    d=$(TZ=Asia/Seoul date +%F); hm=$(TZ=Asia/Seoul date +%H%M)
    case "$d" in 2026-11-11|2026-11-14|2026-11-17) [ "$hm" -ge 1830 ] && return 0 ;; esac
    return 1
}

# Minutes until the VM's daily auto-shutdown (vm.conf QNX_VM_SHUTDOWN_UTC, HHMM UTC). 9999 when not the VM.
mins_to_shutdown() {
    [ "$TARGET" = vm ] || { echo 9999; return; }
    local sd now
    sd=$((10#${QNX_VM_SHUTDOWN_UTC:0:2} * 60 + 10#${QNX_VM_SHUTDOWN_UTC:2:2}))
    now=$((10#$(date -u +%H) * 60 + 10#$(date -u +%M)))
    echo $(( (sd - now + 1440) % 1440 ))
}

vm_up() {
    [ "$TARGET" = vm ] || return 0
    if [ "$(vm_power)" != "VM running" ]; then bash "$VMDIR/vmctl.sh" start > "$STATE/vm-start.txt" 2>&1 || return 1; fi
    vm_started=1
    local i
    for i in 1 2 3 4 5 6 7 8 9 10; do R true 2>/dev/null && return 0; sleep 20; done
    return 1
}
vm_park() {
    [ "$TARGET" = vm ] && [ "$PARK" = 1 ] || return 0
    bash "$VMDIR/vmctl.sh" stop > "$STATE/vm-park.txt" 2>&1
    say "VM parked while agy works: $(tail -1 "$STATE/vm-park.txt")"
}

# Manifest of non-ignored repo files (path and sha256), for the agy scope check.
manifest() {
    git -C "$REPO" ls-files -co --exclude-standard -z | python3 -I -c '
import hashlib, os, sys
root = sys.argv[1]
for p in sorted(x for x in sys.stdin.buffer.read().decode().split("\0") if x):
    fp = os.path.join(root, p)
    h = hashlib.sha256(open(fp, "rb").read()).hexdigest() if os.path.isfile(fp) else "-"
    print(h, p)' "$REPO"
}

if [ "$AUTOFIX" = 1 ]; then
    say "START target=$TARGET mode=$MODE rounds=$ROUNDS repo=$REPO agy=$(basename "$AGY_CMD") model=$AGY_MODEL"
else
    say "START target=$TARGET mode=$MODE rounds=$ROUNDS repo=$REPO agy=off (a failed round stops with needs-fix)"
fi

if [ "$TARGET" = vm ]; then
    m=$(mins_to_shutdown)
    if [ "$m" -lt "$SHUTDOWN_MARGIN" ]; then
        say "STOP reason=shutdown-window auto-shutdown ${QNX_VM_SHUTDOWN_UTC} UTC in ${m} min, VM not started"; exit 1
    fi
    # Jump host first, before the VM costs anything (vm/ssh-config.local may not exist yet).
    ssh -o ConnectTimeout=15 -o BatchMode=yes -o IdentitiesOnly=yes -i "$HOME/.ssh/id_ed25519" \
        "$QNX_VM_JUMP_USER@$QNX_VM_JUMP_IP" true 2>/dev/null \
        || { say "STOP reason=unreachable jump host (the jump host must allow this address on port 22)"; exit 4; }
    vm_up || stop infra "VM did not come up or ssh failed"
else
    R true 2>/dev/null || { say "STOP reason=unreachable $RHOST"; exit 4; }
fi
# Real QNX rounds need QX09 done on that host: the SDP and a passing vm/target-smoke.sh (it built the image and
# the target ssh key). Checked before the kit goes over, so an unprepared host stops in seconds.
if [ "$MODE" = qnx ]; then
    R 'test -f "$HOME/qnx800/qnxsdp-env.sh" && grep -q "RESULT target-smoke status=0 " "$HOME/qnx-env/target-smoke.txt"' \
        2>/dev/null || stop infra "no SDP (~/qnx800) or no passing vm/target-smoke.sh on $RHOST: finish QX09 there first"
fi

# Kit once per cycle: tarball and ACVP cases (generated data, no secrets)
R "mkdir -p $RH/kit/acvp $RH/src/conformance/acvp $RH/src/remote/linux-base $RH/out" || stop lost-contact "mkdir"
rs "$KITSRC/src/ext/liboqs-0.16.0.tar.gz" "$RHOST:$RH/kit/" || stop lost-contact "kit rsync"
rs --delete "$KITSRC/acvp/cases" "$KITSRC/acvp/cases-mutated" "$KITSRC/acvp/VECTORS.txt" "$RHOST:$RH/kit/acvp/" \
    || stop lost-contact "kit rsync"

prev_sig=""; attempt=0
for r in $(seq 1 "$ROUNDS"); do
    if quiet_window; then stop quiet-window "$QNX_QUIET_HOST 18:30~24:00 KST quiet window"; fi
    m=$(mins_to_shutdown)
    if [ "$m" -lt "$SHUTDOWN_MARGIN" ]; then
        stop shutdown-window "auto-shutdown ${QNX_VM_SHUTDOWN_UTC:-} UTC in ${m} min (margin ${SHUTDOWN_MARGIN}); start again after it"
    fi
    id="$(TZ=Asia/Seoul date +%Y%m%d-%H%M%S)-r$r"
    # Repo subset (no ext/, no build trees, no ssh config, no keys)
    for d in port conformance/acvp pqcd vm; do
        rs --delete --exclude 'build*/' --exclude 'ssh-config.local' --exclude 'usage.jsonl' --exclude 'cycle.*' \
            --exclude '.env*' --exclude '*.key' --exclude '*.lic' --exclude '__pycache__/' \
            "$REPO/$d/" "$RHOST:$RH/src/$d/" || stop lost-contact "rsync $d"
    done
    rs "$REPO/remote/linux-base/kat_check.py" "$RHOST:$RH/src/remote/linux-base/" || stop lost-contact "rsync kat_check"
    # 'cd X && cmd &' would background the whole list with the ssh channel still open, so ssh would wait for
    # the round (seen in the 11-11 rehearsal). cd first, then background only the redirected command.
    LOOP_SH=src/vm/loop.sh; DENV=""
    if [ "$MODE" = qnx-double ]; then
        LOOP_SH=src/vm/selftest/qnx-double/run.sh
        # Double variants: which image path target-smoke "proved" (qsti|minimal) and a target without /data.
        DENV="QNX_DOUBLE_SMOKE_PATH=${QNX_DOUBLE_SMOKE_PATH:-qsti} QNX_DOUBLE_NO_DATA=${QNX_DOUBLE_NO_DATA:-0}"
    fi
    R "cd $RH || exit 1; setsid nohup $WRAP env QNX_LOOP_MODE=$MODE QNX_LOOP_HOME=\$HOME/$RH JOBS=$JOBS_REMOTE $DENV bash $LOOP_SH $id > out/$id.nohup 2>&1 < /dev/null &" \
        || stop lost-contact "launch"
    say "ROUND r=$r id=$id launched"
    t0=$(date +%s); misses=0
    while :; do
        sleep "$POLL"
        st=$(R "test -f $RH/out/$id/DONE && echo done || echo wait" 2>/dev/null) || st=""
        if [ -z "$st" ]; then
            misses=$((misses + 1))
            [ "$misses" -ge 15 ] && stop lost-contact "no ssh answer for $misses polls in round $r"
            continue
        fi
        misses=0
        [ "$st" = done ] && break
        [ $(( $(date +%s) - t0 )) -ge "$ROUND_TIMEOUT" ] && stop round-timeout "round $r over ${ROUND_TIMEOUT}s"
    done
    dur=$(( $(date +%s) - t0 ))

    # Pull, scan, then move into the evidence folder
    stage="$STATE/stage-$id"; mkdir -p "$stage"
    rs "$RHOST:$RH/out/$id/" "$stage/" || stop lost-contact "pull $id"
    rs "$RHOST:$RH/out/$id.nohup" "$stage/loop-nohup.txt" 2>/dev/null
    if ! bash "$VMDIR/pull-evidence.sh" --scan "$stage" > "$STATE/scan-$id.txt" 2>&1; then
        stop scan-hit "staged copy $stage, see $STATE/scan-$id.txt"
    fi
    ev="$EVROOT/$id"; mkdir -p "$ev"; cp -R "$stage"/. "$ev/"; rm -r -- "$stage"
    [ -f "$ev/SUMMARY.json" ] || stop infra "round $r wrote no SUMMARY.json (see ${ev#"$REPO"/}/loop-nohup.txt)"

    eval "$(python3 -I -c '
import json, shlex, sys
s = json.load(open(sys.argv[1]))
a = s.get("acvp", {}).get("normal", {})
b = s.get("acvp", {}).get("selftest", {})
k = s.get("kat") or {}
v = {
 "PASS": "1" if s["pass"] else "0",
 "FAILED": ",".join(s["failed"]) or "-",
 "INFRA": ",".join(s["infra_failure"]),
 "SIG": s["signature"] or "-",
 "ONLY_PQCD": "1" if s["failed"] == ["pqcd"] else "0",
 "PQCD_IN_SCOPE": "1" if any(f.startswith("qnx/") or "/pqcd/qnx/" in f or f.startswith("pqcd/qnx/") for f in s["error_files"]) else "0",
 "PQCD_FILES": " ".join(s["error_files"]) or "-",
 "COUNTS": "tests=%d/6 kat=%s acvp=%s selftest=%s accel=%s" % (s["tests_pass"],
     "%d/%d" % (k["pass"], k["total"]) if k else "-",
     "pass%d/fail%d/na%d/rows%d" % (a["pass"], a["fail"], a["na"], a["rows"]) if a else "-",
     "pass%d/rows%d" % (b["pass"], b["rows"]) if b else "-", s["accel"].replace(" ", "_")),
}
for key, val in v.items():
    print(f"{key}={shlex.quote(val)}")
' "$ev/SUMMARY.json")"
    say "ROUND r=$r id=$id result=$([ "$PASS" = 1 ] && echo PASS || echo FAIL) failed=$FAILED sig=$SIG $COUNTS dur=${dur}s evidence=${ev#"$REPO"/}"

    [ "$PASS" = 1 ] && stop pass "round $r"
    [ -n "$INFRA" ] && stop infra "failed $INFRA (VM, image, ssh or disk: Claude)"
    [ "$SIG" = "$prev_sig" ] && stop same-error-twice "sig $SIG in rounds $((r - 1)) and $r"
    [ "$r" -ge "$ROUNDS" ] && stop max-rounds "$ROUNDS rounds"
    if [ "$ONLY_PQCD" = 1 ] && [ "$PQCD_IN_SCOPE" = 0 ] && [ "$PQCD_FILES" != "-" ]; then
        stop pqcd-outside-scope "liboqs stages passed; pqcd errors in $PQCD_FILES (Claude, QX12)"
    fi
    prev_sig="$SIG"

    # ---- fix brief, then agy only when QNX_CYCLE_AGY=1 ----------------------------------------------
    attempt=$((attempt + 1))
    instr="$REPO/prep/agy/qx10-fix-$id.md"
    python3 -I -c '
import json, sys
tmpl, summ, out, rid, ev, mode, attempt = sys.argv[1:8]
s = json.load(open(summ))
errs = "\n".join(f"[{n}] {ln}" for n, ls in s["errors"].items() for ln in ls[:8])
t = open(tmpl).read()
for k, v in {"@ROUND@": rid, "@ATTEMPT@": attempt, "@MODE@": mode, "@EVIDENCE@": ev,
             "@FAILED@": ", ".join(s["failed"]), "@ERRORS@": errs or "(none extracted, read the logs)",
             "@ERROR_FILES@": ", ".join(s["error_files"]) or "(none)"}.items():
    t = t.replace(k, v)
open(out, "w").write(t)' "$REPO/prep/agy/qx10-fix.tmpl.md" "$ev/SUMMARY.json" "$instr" "$id" "${ev#"$REPO"/}" "$MODE" "$attempt"
    if [ "$AUTOFIX" != 1 ]; then
        stop needs-fix "round $r failed=$FAILED sig=$SIG; fix brief ${instr#"$REPO"/}, evidence ${ev#"$REPO"/} (agy auto-fix off: a Claude session fixes it, then run again)"
    fi
    vm_park
    manifest > "$STATE/pre-$id.manifest"
    touch "$STATE/pre-$id.stamp"
    cut -d' ' -f2- "$STATE/pre-$id.manifest" | tar -cf "$STATE/pre-$id.tar" -C "$REPO" -T - 2>/dev/null
    # Models in order; a quota error (429) moves to the next one. agy-job.sh rejects nothing itself.
    # shellcheck disable=SC2206
    models=($AGY_MODEL $AGY_FALLBACK); mi=0
    while :; do
        model="${models[$mi]}"
        job=$("$AGY_CMD" "$REPO" "$instr" "$model" | head -1)
        say "AGY r=$r job=${job#"$REPO"/} model=$model started"
        ta=$(date +%s)
        until [ -f "$job.status" ]; do
            sleep "$POLL"
            [ $(( $(date +%s) - ta )) -ge "$AGY_TIMEOUT" ] && stop agy-exit "no .status after ${AGY_TIMEOUT}s ($job)"
        done
        ast=$(cat "$job.status")
        if [ "$ast" != "exit 0" ] && grep -Eqi 'quota|429|RESOURCE_EXHAUSTED|rate.?limit' "$job.err" 2>/dev/null; then
            reset=$(grep -Eo 'Resets in [0-9hms]+' "$job.err" | head -1)
            mi=$((mi + 1))
            if [ "$mi" -lt "${#models[@]}" ]; then
                say "AGY r=$r job=${job#"$REPO"/} status=$ast model=$model quota (${reset:-no reset time}), next ${models[$mi]}"
                continue
            fi
            say "AGY r=$r job=${job#"$REPO"/} status=$ast model=$model quota (${reset:-no reset time})"
            stop agy-quota "every model in '${models[*]}' hit its quota; last ${reset:-no reset time}. Fix by hand or rerun later"
        fi
        break
    done
    # Scope: tracked-candidate files changed, added or removed, plus ignored files touched since the snapshot
    # (ext/ edits would bypass port/patches). .agy/ and .cycle/ are tool output.
    manifest > "$STATE/post-$id.manifest"
    changed=$(python3 -I -c '
import sys
a = dict(l.rstrip("\n").split(" ", 1)[::-1] for l in open(sys.argv[1]) if " " in l)
b = dict(l.rstrip("\n").split(" ", 1)[::-1] for l in open(sys.argv[2]) if " " in l)
print("\n".join(sorted(p for p in set(a) | set(b) if a.get(p) != b.get(p))))' "$STATE/pre-$id.manifest" "$STATE/post-$id.manifest" \
        | grep -Ev "$NOT_AGY")
    newer=$(cd "$REPO" && find . -type f -newer "$STATE/pre-$id.stamp" -not -path './.git/*' -not -path './.agy/*' \
        -not -path './.cycle/*' | sed 's|^\./||' | grep -Ev "$NOT_AGY" | sort)
    all=$(printf '%s\n%s\n' "$changed" "$newer" | sed '/^$/d' | sort -u)
    outside=$(echo "$all" | sed '/^$/d' | grep -Ev "$ALLOWED_RE")
    upstream=$(echo "$all" | grep -E 'src/(kem|sig)/' || true)
    say "AGY r=$r job=${job#"$REPO"/} status=$ast model=$model changed=$(echo "$changed" | sed '/^$/d' | tr '\n' ' ')"
    [ "$ast" = "exit 0" ] || stop agy-exit "$ast ($job.err)"
    if [ -n "$outside" ] || [ -n "$upstream" ]; then
        stop agy-scope "outside allowed paths: $(echo "$outside $upstream" | tr '\n' ' ') (not reverted; snapshot $STATE/pre-$id.tar)"
    fi
    [ -n "$(echo "$changed" | sed '/^$/d')" ] || stop agy-no-change "agy result ${job#"$REPO"/}.md"
    chk=""
    for f in $changed; do
        case "$f" in
            *.sh) bash -n "$REPO/$f" 2>/dev/null && chk="$chk $f:ok" || chk="$chk $f:BASH_N_FAIL" ;;
            *.py) python3 -I -c 'import ast,sys; ast.parse(open(sys.argv[1]).read())' "$REPO/$f" 2>/dev/null \
                      && chk="$chk $f:ok" || chk="$chk $f:PY_PARSE_FAIL" ;;
        esac
    done
    [ -n "$chk" ] && say "CHECK r=$r$chk"
    vm_up || stop infra "VM did not come back after agy"
done
stop max-rounds "$ROUNDS rounds"
