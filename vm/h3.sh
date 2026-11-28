#!/usr/bin/env bash
# QNX-H3 in one line (11-16). The user runs this in a Mac terminal and types only the myQNX password:
#   QNX_VM_APPROVED=U1 bash vm/h3.sh [--rounds N] [--no-cycle]
#   bash vm/h3.sh --plan          print the steps and the values it would use, touch nothing
# Steps:
#   1 VM up: vm/start.sh when it is not running (needs QNX_VM_APPROVED=U1, the VM costs money, approval U1)
#   2 push bootstrap.sh, sdp-install.sh, target-smoke.sh, hello.c and h3-vm.sh to ~/qnx-vm/ (tmux if missing)
#   3 tmux session 'h3' on the VM runs h3-vm.sh: sdp-install.sh asks the password there (attached, ssh -t), then
#     target-smoke.sh --auto. With the SDP already installed it starts detached and asks nothing.
#     Ctrl-b d or a dropped ssh leaves it running; this script then waits for its RESULT line.
#   4 pull ~/qnx-env to evidence/raw/<day>-env (scanned by pull-evidence.sh)
#   5 in the background (nohup caffeinate, log vm/h3.out): vm/cycle.sh --target vm (agy auto-fix off, a failed
#     round stops with needs-fix for a Claude session), conformance/stage1.py --auto --write, then vm/stop.sh
#     (deallocate and delete the public IP). The last line of vm/h3.log says 'H3 RESULT ...'.
# QNX_SSH_HOST=<alias> runs steps 2 to 5 against that host instead (cycle.sh --target host:<alias>, no Azure calls).
# Installer link and MD5 come from vm/site.local.sh (QNX_INSTALLER_URL, QNX_INSTALLER_MD5, optional MYQNX_USER);
# the defaults are the ones vm/open-install-iterm.sh uses (myQNX portal, read 2026-11-15). No password is stored.
# Test hooks (vm/selftest/h3-selftest.sh): H3_CYCLE, H3_STAGE1, H3_STOP replace those commands, H3_POLL (30 s).
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
. "$HERE/vm.conf"
# shellcheck disable=SC1091
. "$HERE/lib.sh"
ROUNDS=3; CYCLE=1; PLAN=0; AFTER=""
while [ $# -gt 0 ]; do
    case "$1" in
        --rounds) ROUNDS="${2:?}"; shift 2 ;;
        --no-cycle) CYCLE=0; shift ;;
        --plan) PLAN=1; shift ;;
        --after) AFTER="${2:?}"; shift 2 ;;
        -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
    esac
done
URL="${QNX_INSTALLER_URL:-https://www.qnx.com/download/download/79441/qnx-setup-2.0.4-202501021438-linux.run}"
MD5="${QNX_INSTALLER_MD5:-bca161a97ab3e14189cf8e7c8227fb7d}"
POLL="${H3_POLL:-30}"
LOGF="$HERE/h3.log"
kst() { TZ=Asia/Seoul date '+%Y-%m-%d %H:%M:%S KST'; }
say() { echo "$(kst) $*" | tee -a "$LOGF"; }
if [ -n "${QNX_SSH_HOST:-}" ]; then ONVM=0; CYCLE_TARGET="host:$QNX_SSH_HOST"; else ONVM=1; CYCLE_TARGET=vm; fi
# ssh options go before the host name, so lib.sh vm_ssh (which puts them after it) is not used for these calls.
S() {  # S [-t] <remote command>
    local o=(-o ConnectTimeout=20 -o ForwardAgent=no)
    if [ "${1:-}" = -t ]; then o+=(-t); shift; else o+=(-o BatchMode=yes); fi
    if [ "$ONVM" = 1 ]; then ssh -F "$QNX_VM_SSH_CONFIG" "${o[@]}" qnx-vm "$@"; else ssh "${o[@]}" "$QNX_SSH_HOST" "$@"; fi
}

if [ "$PLAN" = 1 ]; then
    sed -n '5,14p' "$0"
    echo "target: $([ "$ONVM" = 1 ] && echo "Azure VM $QNX_VM_NAME via $QNX_VM_SSH_CONFIG" || echo "host $QNX_SSH_HOST")"
    echo "installer: $URL md5 $MD5 user ${MYQNX_USER:-<typed on the VM>}"
    echo "after: cycle.sh --target $CYCLE_TARGET --rounds $ROUNDS (agy off), stage1.py --auto --write, stop.sh"
    exit 0
fi

# ---- step 5: background part, started by step 4 -----------------------------------------------------------
if [ -n "$AFTER" ]; then
    say "AFTER run=$AFTER start cycle=$CYCLE rounds=$ROUNDS target=$CYCLE_TARGET"
    crc=skipped
    if [ "$CYCLE" = 1 ]; then
        ${H3_CYCLE:-env QNX_VM_APPROVED=U1 bash "$HERE/cycle.sh"} --target "$CYCLE_TARGET" --rounds "$ROUNDS"
        crc=$?
        say "AFTER cycle exit=$crc last: $(grep ' STOP reason=' "$HERE/cycle.log" 2>/dev/null | tail -1 | cut -c1-200)"
    fi
    ${H3_STAGE1:-python3 -I "$QNX_REPO/conformance/stage1.py"} --auto --write
    s1=$?
    case "$s1" in 0) v=pass ;; 1) v=fail ;; 2) v=pending ;; *) v="exit $s1" ;; esac
    say "AFTER stage1 verdict=$v (evidence/stage1.json)"
    src=skipped
    if [ "$ONVM" = 1 ] || [ -n "${H3_STOP:-}" ]; then ${H3_STOP:-bash "$HERE/stop.sh"}; src=$?; fi
    say "H3 RESULT run=$AFTER cycle=$crc stage1=$v vm_stop=$src"
    exit 0
fi

# ---- steps 1 to 4 -------------------------------------------------------------------------------------------
RUN="$(TZ=Asia/Seoul date +%Y%m%d-%H%M%S)"
say "START run=$RUN target=$([ "$ONVM" = 1 ] && echo vm || echo "$QNX_SSH_HOST")"
if [ "$ONVM" = 1 ]; then
    [ "${QNX_VM_APPROVED:-}" = U1 ] || { say "STOP the VM costs money: run as QNX_VM_APPROVED=U1 bash vm/h3.sh (approval U1)"; exit 3; }
    p=$(vm_power)
    if [ "$p" != "VM running" ]; then
        say "VM power '$p', starting (vm/start.sh)"
        bash "$HERE/start.sh" || { say "STOP start.sh failed"; exit 1; }
    fi
    for _ in 1 2 3 4 5 6 7 8 9; do S true 2>/dev/null && break; sleep 20; done
fi
S true 2>/dev/null || { say "STOP no ssh to the build host"; exit 4; }

bash "$HERE/pull-evidence.sh" --push > /dev/null || { say "STOP push failed"; exit 1; }
vm_rsync "$HERE/h3-vm.sh" "$QNX_VM_HOST:qnx-vm/" || { say "STOP push h3-vm.sh failed"; exit 1; }
S 'command -v tmux > /dev/null || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q tmux > /dev/null' \
    || { say "STOP tmux missing on the build host"; exit 1; }

ENVS="H3_RUN=$RUN QNX_INSTALLER_URL=$URL QNX_INSTALLER_MD5=$MD5"
[ -n "${MYQNX_USER:-}" ] && ENVS="$ENVS MYQNX_USER=$MYQNX_USER"
if S 'tmux has-session -t h3 2> /dev/null'; then
    say "tmux session h3 already exists on the build host: attach with ssh -t ... tmux attach -t h3; not starting another"
    exit 1
fi
if S 'test -f "$HOME/qnx800/qnxsdp-env.sh"'; then
    say "SDP present, starting h3 detached (no password needed)"
    S "tmux new-session -d -s h3 'env $ENVS bash ~/qnx-vm/h3-vm.sh; sleep 15'" || { say "STOP tmux start failed"; exit 1; }
else
    say "SDP missing: opening the install window. Type the myQNX password there. Ctrl-b d detaches, it keeps running."
    S -t "tmux new-session -s h3 'env $ENVS bash ~/qnx-vm/h3-vm.sh; echo; echo h3 finished, this window closes in 15 seconds; sleep 15'"
fi

say "waiting for 'RESULT h3 run=$RUN' on the build host (poll ${POLL}s)"
res=""
while :; do
    res=$(S "grep 'RESULT h3 run=$RUN ' ~/qnx-env/h3.txt 2> /dev/null | tail -1" 2>/dev/null)
    [ -n "$res" ] && break
    if ! S 'tmux has-session -t h3 2> /dev/null' 2>/dev/null; then
        res=$(S "grep 'RESULT h3 run=$RUN ' ~/qnx-env/h3.txt 2> /dev/null | tail -1" 2>/dev/null)
        [ -n "$res" ] && break
        say "STOP tmux session ended without RESULT: $(S "grep 'run=$RUN ' ~/qnx-env/h3.txt | tail -1" 2>/dev/null)"; exit 1
    fi
    sleep "$POLL"
done
say "$(echo "$res" | sed 's/^\[[^]]*\] //')"
bash "$HERE/pull-evidence.sh" > "$HERE/h3-pull.txt" 2>&1; prc=$?
say "pull-evidence exit=$prc ($(grep -h 'copied to\|SCAN HIT\|missing' "$HERE/h3-pull.txt" | head -3 | tr '\n' ' '))"
case "$res" in *" status=0 "*) ;; *) say "STOP h3 did not pass on the build host; the VM stays as it is for a Claude session"; exit 1 ;; esac
[ "$prc" = 1 ] && { say "STOP scan hit in the pulled evidence; nothing goes further"; exit 1; }

# shellcheck disable=SC2046
nohup $(command -v caffeinate > /dev/null && echo caffeinate -i) bash "$0" --after "$RUN" --rounds "$ROUNDS" $([ "$CYCLE" = 1 ] || echo --no-cycle) \
    > "$HERE/h3.out" 2>&1 < /dev/null &
say "background part pid $! (cycle.sh, stage1.py, stop.sh); follow vm/h3.log. You can close this terminal."
