#!/usr/bin/env bash
# Runs ON the VM inside the tmux session 'h3' that vm/h3.sh opens, so a dropped ssh does not stop it.
#   H3_RUN=<id> [MYQNX_USER=..] QNX_INSTALLER_URL=.. QNX_INSTALLER_MD5=.. bash ~/qnx-vm/h3-vm.sh
# Steps, each skipped when its result is already on the VM:
#   1 bootstrap.sh when ~/qnx-env/host.txt is missing (packages, bridges, kvm group)
#   2 sdp-install.sh when ~/qnx800/qnxsdp-env.sh is missing: the myQNX password is typed here, once
#   3 target-smoke.sh --auto unless ~/qnx-env/target-smoke.txt already has a passing RESULT line
# Status lines go to ~/qnx-env/h3.txt; the last one is 'RESULT h3 run=<id> status=0|1 step=<step>'.
# No credentials are written anywhere: sdp-install.sh reads the password without echo and unsets it.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$HOME/qnx-env"; SDP="${QNX_SDP_DIR:-$HOME/qnx800}"; RUN="${H3_RUN:-manual}"
mkdir -p "$OUT"
# The running installer as the VM shell starts it (tilde already expanded). A Mac-side 'ssh ... ~/qnx-vm/...'
# line does not match, which matters when the self test runs on the Mac while a real install is open.
OTHER='bash /[^ ]*/qnx-vm/sdp-install\.sh'
st() { echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] H3 run=$RUN $*" | tee -a "$OUT/h3.txt"; }
finish() { st "RESULT h3 run=$RUN status=$1 step=$2"; [ "$1" = 0 ] || echo "h3 stopped at $2; the session stays open for reading"; exit "$1"; }

st "start host=$(hostname -s)"
if [ -s "$OUT/host.txt" ]; then st "bootstrap=done-before"
else bash "$HERE/bootstrap.sh"; rc=$?; st "bootstrap exit=$rc"; [ "$rc" = 0 ] || finish 1 bootstrap; fi

if [ -f "$SDP/qnxsdp-env.sh" ]; then st "sdp=present"
elif pgrep -f "$OTHER" > /dev/null; then
    # Another window (for example vm/open-install-iterm.sh) is installing: wait for it instead of starting a second one.
    st "sdp-install already running elsewhere, waiting"
    while pgrep -f "$OTHER" > /dev/null; do sleep 20; done
    [ -f "$SDP/qnxsdp-env.sh" ] || finish 1 sdp-install-other-window
    st "sdp=installed-by-other-window"
else
    echo "QNX SDP 8.0 install: type your myQNX login (if asked) and password below. Running the installer accepts the QNX EULA."
    bash "$HERE/sdp-install.sh"; rc=$?; st "sdp-install exit=$rc"; [ "$rc" = 0 ] || finish 1 sdp-install
fi

if grep -q 'RESULT target-smoke status=0 ' "$OUT/target-smoke.txt" 2>/dev/null; then st "target-smoke=passed-before"
else bash "$HERE/target-smoke.sh" --auto; rc=$?; st "target-smoke exit=$rc"; [ "$rc" = 0 ] || finish 1 target-smoke; fi
finish 0 done
