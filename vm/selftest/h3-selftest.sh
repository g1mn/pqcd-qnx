#!/usr/bin/env bash
# Offline test of vm/h3.sh and vm/h3-vm.sh with test doubles: fake ssh and rsync acting on a local "VM home"
# (vm/selftest/fake-ssh, fake-rsync), fake tmux (h3-double/tmux) and stubs for cycle.sh, stage1.py and stop.sh
# (h3-double/after-stub). No network, no VM, no SDP, no password. Runs on a copy of vm/ in .cycle/h3-selftest/
# so the real vm/h3.log and evidence/ stay untouched.   bash vm/selftest/h3-selftest.sh
# Cases:
#   unapproved  Azure target without QNX_VM_APPROVED=U1          -> exit 3, no ssh, no az
#   ready       SDP and a passing target-smoke already there    -> RESULT status=0, detached tmux, pull, then
#               cycle.sh --target host:fakehost, stage1.py --auto --write, stop stub, 'H3 RESULT ... stage1=pending'
#   needpw      SDP missing, no terminal for the password        -> attached tmux, RESULT status=1 step=sdp-install,
#               h3.sh stops before the background part
#   busy        an h3 tmux session already runs                  -> refuses to start another
set -uo pipefail
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
ST="$REPO/vm/selftest"
T="$REPO/.cycle/h3-selftest"
[ -d "$T" ] && rm -r -- "$T"
mkdir -p "$T/bin" "$T/repo/conformance" "$T/repo/evidence/raw"
cp "$ST/fake-ssh" "$T/bin/ssh"; cp "$ST/fake-rsync" "$T/bin/rsync"; cp "$ST/h3-double/tmux" "$T/bin/tmux"
chmod +x "$T/bin/"*
REAL_RSYNC=$(command -v rsync)
"$REAL_RSYNC" -a --exclude 'cycle.log' --exclude 'cycle.out' --exclude 'h3.log' --exclude 'h3.out' --exclude 'ssh-config.local' \
    --exclude 'site.local.sh' "$REPO/vm/" "$T/repo/vm/"
bad=0
ok() { echo "PASS $1"; }
no() { echo "FAIL $1"; bad=1; }

home() {  # home <name> <sdp 0|1> : a fresh fake VM home
    local h="$T/home-$1"; mkdir -p "$h/qnx-env"
    echo "[selftest] host.txt placeholder" > "$h/qnx-env/host.txt"
    if [ "$2" = 1 ]; then
        mkdir -p "$h/qnx800"; echo "# selftest placeholder, not the SDP" > "$h/qnx800/qnxsdp-env.sh"
        echo "[selftest] RESULT target-smoke status=0 path=minimal accel=kvm" > "$h/qnx-env/target-smoke.txt"
    fi
    echo "$h"
}
h3() {  # h3 <home> <stub log> <args...>
    local h="$1" lg="$2"; shift 2
    env PATH="$T/bin:$PATH" FAKE_HOME="$h" FAKE_REAL_RSYNC="$REAL_RSYNC" QNX_SSH_HOST=fakehost H3_POLL=1 \
        H3_STUB_LOG="$lg" H3_CYCLE="$ST/h3-double/after-stub cycle" H3_STAGE1="$ST/h3-double/after-stub stage1" \
        H3_STOP="$ST/h3-double/after-stub stop" H3_STUB_RC_stage1=2 "$@" < /dev/null
}

# unapproved: no QNX_SSH_HOST, no approval, PATH has no az: must stop before anything
out=$(env PATH="$T/bin:/usr/bin:/bin" bash "$T/repo/vm/h3.sh" 2>&1); rc=$?
[ "$rc" = 3 ] && echo "$out" | grep -q 'QNX_VM_APPROVED=U1' && ok "unapproved: exit 3" || no "unapproved: rc=$rc $out"

# ready
h=$(home ready 1); lg="$T/ready.stub"
h3 "$h" "$lg" bash "$T/repo/vm/h3.sh" --rounds 2 > "$T/ready.out" 2>&1; rc=$?
for _ in $(seq 1 30); do grep -q 'H3 RESULT' "$T/repo/vm/h3.log" 2>/dev/null && break; sleep 1; done
[ "$rc" = 0 ] && ok "ready: exit 0" || no "ready: exit $rc (see ${T#"$REPO"/}/ready.out)"
grep -q 'RESULT h3 run=.* status=0 step=done' "$h/qnx-env/h3.txt" && ok "ready: VM side RESULT status=0" || no "ready: no VM RESULT"
[ -f "$h/.tmux-fake/h3" ] && [ ! -f "$h/.tmux-fake/h3.attached" ] && ok "ready: detached tmux" || no "ready: tmux mode"
[ -f "$h/qnx-vm/h3-vm.sh" ] && [ -f "$h/qnx-vm/sdp-install.sh" ] && ok "ready: scripts pushed" || no "ready: push"
ls -d "$T/repo/evidence/raw/"*-env > /dev/null 2>&1 && ok "ready: env evidence pulled" || no "ready: no env pull"
want="cycle --target host:fakehost --rounds 2|stage1 --auto --write|stop |"
got=$(tr '\n' '|' < "$lg" 2>/dev/null)
[ "$got" = "$want" ] && ok "ready: after order cycle, stage1, stop" || no "ready: after order '$got'"
grep -q 'H3 RESULT run=[0-9-]* cycle=0 stage1=pending vm_stop=0' "$T/repo/vm/h3.log" && ok "ready: H3 RESULT line" || no "ready: H3 RESULT"

# needpw: SDP missing, sdp-install.sh reads the password from a terminal that is not there
: > "$T/repo/vm/h3.log"
h=$(home needpw 0); lg="$T/needpw.stub"
h3 "$h" "$lg" bash "$T/repo/vm/h3.sh" > "$T/needpw.out" 2>&1; rc=$?
[ "$rc" = 1 ] && ok "needpw: exit 1" || no "needpw: exit $rc"
[ -f "$h/.tmux-fake/h3.attached" ] && ok "needpw: attached tmux for the password" || no "needpw: not attached"
grep -q 'RESULT h3 run=.* status=1 step=sdp-install' "$h/qnx-env/h3.txt" && ok "needpw: RESULT step=sdp-install" || no "needpw: VM RESULT"
[ ! -s "$lg" ] && ok "needpw: no background part" || no "needpw: after ran: $(cat "$lg")"

# busy: a session named h3 is already running
h=$(home busy 1); mkdir -p "$h/.tmux-fake"; sleep 30 & echo $! > "$h/.tmux-fake/h3"; sp=$!
h3 "$h" "$T/busy.stub" bash "$T/repo/vm/h3.sh" > "$T/busy.out" 2>&1; rc=$?
kill "$sp" 2>/dev/null
[ "$rc" = 1 ] && grep -q 'already exists' "$T/busy.out" && ok "busy: refused" || no "busy: rc=$rc"

[ "$bad" -eq 0 ] && echo "SELFTEST PASS" || echo "SELFTEST FAIL"
exit "$bad"
