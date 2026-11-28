#!/usr/bin/env bash
# Opens an iTerm window that runs the QNX SDP 8.0 install on the Azure VM (approval QNX-H3, user said yes on 11-16).
# The user types the myQNX login and password in that window; running the installer accepts the QNX EULA.
# The password never passes through Claude: the prompt is inside the VM script (read -s).
#   bash vm/open-install-iterm.sh        (vm/h3.sh does the same in tmux and continues to target-smoke and the cycle)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
URL='https://www.qnx.com/download/download/79441/qnx-setup-2.0.4-202501021438-linux.run'
MD5='bca161a97ab3e14189cf8e7c8227fb7d'   # posted on the myQNX portal (read 2026-11-15)
CMD="ssh -t -F $HERE/ssh-config.local qnx-vm 'QNX_INSTALLER_URL=$URL QNX_INSTALLER_MD5=$MD5 bash ~/qnx-vm/sdp-install.sh; echo; echo done, you can close this window'"
osascript -e 'tell application "iTerm"' -e 'activate' -e 'set w to (create window with default profile)' \
  -e "tell current session of w to write text \"$CMD\"" -e 'end tell'
echo "opened iTerm: type the myQNX login and password there"
