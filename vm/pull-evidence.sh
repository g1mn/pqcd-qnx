#!/usr/bin/env bash
# Mac side. Moves scripts to the VM and brings text evidence back, scanned before it lands in the repo.
#   vm/pull-evidence.sh --push        copy bootstrap.sh, sdp-install.sh, target-smoke.sh, hello.c to ~/qnx-vm/
#   vm/pull-evidence.sh [YYYY-MM-DD]  copy ~/qnx-env/*.txt|*.log to evidence/raw/<date>-env/ (default: today KST)
#   vm/pull-evidence.sh --scan <dir>  only run the scan on a folder
#   QNX_SSH_HOST=<alias> vm/pull-evidence.sh ...   same, against the U1 fallback host (host.txt says which host)
# The VM keeps raw tool output with possible license keys or logins in ~/qnx-private, which is never copied.
# Scan: known key prefixes, private key blocks, e-mail addresses, license-key-like groups, password arguments.
# Exit: 0 copied and clean, 1 scan hit (nothing copied into evidence/), 2 usage, 4 expected files missing.
set -euo pipefail
. "$(dirname "$0")/vm.conf"
. "$QNX_VM_DIR/lib.sh"

scan() {
    local d="$1" hits
    hits=$(grep -rEn -e 'sb''p_|gh''p_|AK''IA|BEGIN .*PRIV''ATE KEY' \
        -e '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' \
        -e '\b[A-Z0-9]{4,5}(-[A-Z0-9]{4,5}){3,}\b' \
        -e 'myqnx\.password=[^"$ ]' -e 'password=[^"$ ]' "$d" || true)
    if [ -n "$hits" ]; then
        echo "SCAN HIT (review on the VM, fix the script, pull again):"
        echo "$hits" | cut -c1-160
        return 1
    fi
    echo "scan clean: $(find "$d" -type f | wc -l | tr -d ' ') files"
}

case "${1:-}" in
    --push)
        vm_ssh 'mkdir -p ~/qnx-vm'
        vm_rsync "$QNX_VM_DIR/bootstrap.sh" "$QNX_VM_DIR/sdp-install.sh" "$QNX_VM_DIR/target-smoke.sh" \
            "$QNX_VM_DIR/hello.c" "$QNX_VM_HOST:qnx-vm/"
        echo "pushed to ~/qnx-vm/" ;;
    --scan)
        [ -d "${2:-}" ] || { echo "usage: $0 --scan <dir>"; exit 2; }
        scan "$2" ;;
    ""|20*)
        day="${1:-$(TZ=Asia/Seoul date +%F)}"
        dest="$QNX_REPO/evidence/raw/$day-env"
        stage=$(mktemp -d)
        vm_rsync --exclude='apt.log' --include='*.txt' --include='*.log' --exclude='*' "$QNX_VM_HOST:qnx-env/" "$stage/"
        if ! scan "$stage"; then echo "staged copy left at $stage for review"; exit 1; fi
        mkdir -p "$dest"
        cp "$stage"/* "$dest/"
        rm -r -- "$stage"
        echo "copied to ${dest#"$QNX_REPO"/}"
        missing=0
        for f in host.txt dev-kvm.txt qcc-version.txt mkqnximage-cmd.txt mkqnximage-build.log \
                 qemu-cmdline.txt target-uname.txt hello.txt ssh.txt target-smoke.txt; do
            [ -s "$dest/$f" ] || { echo "missing: $f"; missing=1; }
        done
        [ "$missing" -eq 0 ] || exit 4
        grep -h -E '^(uname|ACCEL|dev_kvm)' "$dest/host.txt" "$dest/dev-kvm.txt" || true
        cat "$dest/target-uname.txt" "$dest/hello.txt"
        grep -h RESULT "$dest/target-smoke.txt" ;;
    *) sed -n '2,8p' "$0"; exit 2 ;;
esac
