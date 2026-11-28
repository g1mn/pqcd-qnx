#!/usr/bin/env bash
# Runs ON the VM in an interactive terminal (approval item A3). The user types the myQNX password once.
#   MYQNX_USER='<myQNX login>' QNX_INSTALLER_URL='<Linux installer URL>' QNX_INSTALLER_SHA256='<posted sha256>' \
#     bash ~/qnx-vm/sdp-install.sh [--plan]
# MYQNX_USER, the installer URL and its checksum are not secrets; the main session reads them in A1.
# Steps follow QNX "Unattended installation on Linux or macOS" (QNX Software Center docs, read 2026-11-11):
#   1 login cookie (curl)  2 installer download, sha256 check  3 installer run: this accepts the QNX EULA
#   4 qnxsoftwarecenter_clt -syncLicenseKeys -activateAll  5 -mirror  6 -cleanInstall -installBaseline
#   7 optional -installPackage com.qnx.qnx800.quickstart.qemu (QSTI image for the target-smoke.sh fallback)
# The 8.0 baseline id com.qnx.qnx800 is unverified (the docs show 7.0 and 7.1 examples); override QNX_BASELINE.
# If -installBaseline fails, the script looks in the CLI's own -help for a list/show option that names baselines,
# lists them (raw output in ~/qnx-private, only com.qnx.qnx800* ids copied to ~/qnx-env/baselines-qnx800.txt)
# and retries once with the best qnx800 id, so the typed password is not wasted (11-16). QNX_BASELINE_ALT forces
# the retry id. A partial install folder is moved aside first (-cleanInstall wants a fresh destination).
# Secrets: the password is read without echo into a shell variable, passed to curl and the CLI as the docs
# show (visible to `ps` on this single-user VM while a command runs), and unset at the end; the cookie file
# is deleted. Raw tool output, which can contain license keys or the login, stays in ~/qnx-private (0700,
# never copied off the VM). ~/qnx-env gets status lines only and is what vm/pull-evidence.sh copies.
set -euo pipefail
OUT="$HOME/qnx-env"; PRIV="$HOME/qnx-private"
SC_PARENT="$HOME/qnxinstall"; CLT="$SC_PARENT/qnxsoftwarecenter/qnxsoftwarecenter_clt"
SDP="${QNX_SDP_DIR:-$HOME/qnx800}"; BASELINE="${QNX_BASELINE:-com.qnx.qnx800}"
INSTALLER="$HOME/qnx-installer/qnx-setup-lin.run"
mkdir -p "$OUT" "$PRIV" "$HOME/.qnx" "$(dirname "$INSTALLER")"
chmod 700 "$PRIV" "$HOME/.qnx"
log() { echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] $*" | tee -a "$OUT/sdp-install.txt"; }
step() {  # step <name> <command...>: raw output to PRIV only, status line to OUT
    local name="$1" rc; shift
    set +e; "$@" > "$PRIV/$name.log" 2>&1; rc=$?; set -e
    log "STEP $name exit=$rc"
    [ "$rc" -eq 0 ] || { echo "see $PRIV/$name.log on the VM"; exit 1; }
}

if [ "${1:-}" = "--plan" ]; then
    sed -n '2,15p' "$0"; echo "SDP=$SDP BASELINE=$BASELINE CLT=$CLT"; exit 0
fi
[ -n "${MYQNX_USER:-}" ] || read -rp "myQNX login: " MYQNX_USER
read -rsp "myQNX password (not shown): " MYQNX_PASSWORD; echo
COOKIE="$HOME/.qnx/myqnxcookies.auth"
cleanup() { unset MYQNX_PASSWORD; rm -f "$COOKIE" "$PRIV/login_response.html"; }
trap cleanup EXIT
log "start, sdp=$SDP baseline=$BASELINE"

if [ ! -x "$CLT" ]; then
    : "${QNX_INSTALLER_URL:?set QNX_INSTALLER_URL (Linux installer link from the myQNX download page)}"
    [ -n "${QNX_INSTALLER_SHA256:-}${QNX_INSTALLER_MD5:-}" ] || { echo "set QNX_INSTALLER_SHA256 or QNX_INSTALLER_MD5 (portal posts MD5)"; exit 1; }
    step login curl -sS --cookie-jar "$COOKIE" --form "userlogin=$MYQNX_USER" --form "password=$MYQNX_PASSWORD" \
        -X POST https://www.qnx.com/account/login.html -o "$PRIV/login_response.html"
    step download curl -sS -L --cookie "$COOKIE" "$QNX_INSTALLER_URL" -o "$INSTALLER"
    if [ -n "${QNX_INSTALLER_MD5:-}" ]; then want=$QNX_INSTALLER_MD5; got=$(md5sum "$INSTALLER" | cut -d' ' -f1); kind=md5   # ponytail: portal posts MD5 only (11-15)
    else want=$QNX_INSTALLER_SHA256; got=$(sha256sum "$INSTALLER" | cut -d' ' -f1); kind=sha256; fi
    log "installer $kind $got expected $want size $(stat -c %s "$INSTALLER") sha256 $(sha256sum "$INSTALLER" | cut -d' ' -f1)"
    [ "$got" = "$want" ] || { log "STOP checksum mismatch (login failed or wrong link)"; exit 1; }
    chmod a+x "$INSTALLER"
    step installer "$INSTALLER" force-override disable-auto-start agree-to-license-terms "$SC_PARENT"
fi
[ -x "$CLT" ] || { log "STOP no $CLT after the installer"; exit 1; }
"$CLT" -help > "$OUT/clt-help.txt" 2>&1 || true

cd "$(dirname "$CLT")"
step license "$CLT" -syncLicenseKeys -myqnx.user="$MYQNX_USER" -myqnx.password="$MYQNX_PASSWORD" -activateAll
step mirror "$CLT" -mirror -myqnx.user="$MYQNX_USER" -myqnx.password="$MYQNX_PASSWORD"
install_sdp() {  # install_sdp <baseline id> <log name>; status line only, raw output in PRIV
    local rc
    set +e
    "$CLT" -cleanInstall -destination "$SDP" -installBaseline "$1" \
        -myqnx.user="$MYQNX_USER" -myqnx.password="$MYQNX_PASSWORD" > "$PRIV/$2.log" 2>&1
    rc=$?
    set -e
    log "STEP $2 baseline=$1 exit=$rc"
    [ "$rc" -eq 0 ] && [ -f "$SDP/qnxsdp-env.sh" ]
}
# Pick a retry id from a baseline listing: an id other than the one that failed, preferring one that says
# 'baseline', then the shortest. Prints nothing when there is no candidate.
pick_baseline() {
    grep -vxF "$BASELINE" "$1" | awk '{ print (index($0, "baseline") ? 0 : 1), length($0), $0 }' \
        | sort -n -k1,1 -k2,2 | head -1 | cut -d' ' -f3
}
if [ -f "$SDP/qnxsdp-env.sh" ]; then
    log "SDP already at $SDP, not reinstalling"
elif ! install_sdp "$BASELINE" install; then
    alt="${QNX_BASELINE_ALT:-}"
    if [ -z "$alt" ]; then
        lopt=$(grep -oE -- '-(list|show)[A-Za-z]*[Bb]aseline[A-Za-z]*' "$OUT/clt-help.txt" | head -1 || true)
        if [ -n "$lopt" ]; then
            set +e
            "$CLT" "$lopt" -myqnx.user="$MYQNX_USER" -myqnx.password="$MYQNX_PASSWORD" > "$PRIV/baselines.log" 2>&1
            log "STEP baselines option=$lopt exit=$?"
            set -e
            grep -oE 'com\.qnx\.qnx800[A-Za-z0-9._-]*' "$PRIV/baselines.log" | sort -u > "$OUT/baselines-qnx800.txt" || true
            alt=$(pick_baseline "$OUT/baselines-qnx800.txt") || true
        else
            grep -i baseline "$OUT/clt-help.txt" > "$OUT/clt-help-baseline.txt" || true
            log "no list option for baselines in clt-help.txt (lines with 'baseline' in clt-help-baseline.txt)"
        fi
    fi
    [ -n "$alt" ] || { log "STOP install failed for $BASELINE and no other qnx800 baseline id found; see $PRIV/install.log on the VM"; exit 1; }
    [ -d "$SDP" ] && mv "$SDP" "$SDP.failed-$(date +%s)"
    install_sdp "$alt" install-retry || { log "STOP install failed for $BASELINE and $alt; see $PRIV/install-retry.log on the VM"; exit 1; }
    BASELINE="$alt"
fi
# QSTI QEMU quickstart image, package id from the QNX Everywhere target images guide (read 2026-11-11). It lands
# in $SDP/images/qemu; target-smoke.sh boots it when the minimal mkqnximage image fails. Installed here so the
# password is typed once. -installPackage (alias -i) without -cleanInstall adds to the existing install (QSC docs).
# Optional: a failure is logged and does not stop the script. QNX_EXTRA_PACKAGES='' skips it.
EXTRA="${QNX_EXTRA_PACKAGES-com.qnx.qnx800.quickstart.qemu}"
if [ -n "$EXTRA" ]; then
    set +e
    "$CLT" -destination "$SDP" -installPackage "$EXTRA" \
        -myqnx.user="$MYQNX_USER" -myqnx.password="$MYQNX_PASSWORD" > "$PRIV/extra.log" 2>&1
    rc=$?
    set -e
    log "STEP extra-packages $EXTRA exit=$rc (optional, QSTI fallback for target-smoke.sh)"
fi
cleanup

[ -f "$SDP/qnxsdp-env.sh" ] || { log "STOP no $SDP/qnxsdp-env.sh"; exit 1; }
# The SDP script may read unset variables, so source it without set -u.
set +u
# shellcheck disable=SC1091
. "$SDP/qnxsdp-env.sh" > /dev/null
set -u
{
    echo "QNX_HOST $QNX_HOST"
    echo "QNX_TARGET $QNX_TARGET"
    echo "sdp_size $(du -sh "$SDP" | cut -f1)"
    qcc -V 2>&1 | head -20
} > "$OUT/qcc-version.txt"
# License presence only: entry names under ~/.qnx, never file contents.
find "$HOME/.qnx" -maxdepth 2 -printf '%y %P\n' | sort > "$OUT/qnx-dir-entries.txt"
log "done; next: bash ~/qnx-vm/target-smoke.sh"
