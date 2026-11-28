#!/usr/bin/env bash
# Runs ON the VM after vm/sdp-install.sh. Builds a minimal x86_64 QEMU image with mkqnximage, boots it
# headless, and proves the target with uname -a, a qcc-built hello and an SSH login. No credentials used.
#   bash ~/qnx-vm/target-smoke.sh [--auto|--minimal|--qsti]   (copy vm/ to ~/qnx-vm first: vm/pull-evidence.sh --push)
#   --auto (default): minimal image; if it does not build, boot or answer SSH, the QSTI QEMU quickstart image
#   --minimal / --qsti: one path only
# Evidence goes to ~/qnx-env/ (status text only); vm/pull-evidence.sh copies it to evidence/raw/<date>-env/.
# mkqnximage options come from the QNX 8.0 utilities reference (read 2026-11-11): --type --arch --hostname
# --ssh-ident --build --run[=options|-h] --getip --stop. Each is checked against the installed tool's help
# before use. --ssh-ident is "the path to an ssh identity file"; whether it wants the .pub file is unverified,
# so the build tries KEY.pub first and the private key path second.
# QSTI image (QNX Everywhere target images guide, read 2026-11-11): package com.qnx.qnx800.quickstart.qemu in
# $SDP/images/qemu, unpack_qemu_image.sh unpacks it to ./qemu, 'mkqnximage --run' there starts it with 8 CPUs
# and 4 GB RAM. The guide recommends QEMU 10 for graphics; this run is headless (-h), Ubuntu 22.04 has QEMU 6.2.
# QNX_MKQNXIMAGE_EXTRA adds options to the minimal build (e.g. a data partition size, after reading --options).
# mkqnximage --getip runs host/common/mkqnximage/getip, which reads 'arp -an' for the image MAC and pings it. Without
# arp (Ubuntu: net-tools) it prints 'Cannot find arp command.' and mkqnximage still exits 0 (seen 11-16 on the VM:
# the target booted and got a DHCP lease, the script read no IP). So arp is checked first, the IP is asked again
# until GETIP_TIMEOUT, and the accel is read from the QEMU process in output/qemu.pid once it exists.
# Full build logs stay in ~/qnx-img/logs (not pulled: the verbose QSTI log lists host files like builder@qnx.com
# keys, which the evidence scan flags); ~/qnx-env gets the tail without the 'Warning: Host file' lines.
# Exit: 0 all proofs passed on one path, 1 no path passed, 3 a needed option or host tool is missing.
set -uo pipefail
MODE="${1:---auto}"
case "$MODE" in --auto|--minimal|--qsti) ;; *) sed -n '2,16p' "$0"; exit 2 ;; esac
SDP="${QNX_SDP_DIR:-$HOME/qnx800}"
OUT="$HOME/qnx-env"; IMG="$HOME/qnx-img/x86_64"; LOGS="$HOME/qnx-img/logs"; HERE="$(cd "$(dirname "$0")" && pwd)"
QSTI_DIR="${QNX_QSTI_DIR:-$SDP/images/qemu}"
KEY="$HOME/.ssh/qnx_target_ed25519"; KH="$HOME/.ssh/known_hosts.qnx-target"
GETIP_TIMEOUT="${GETIP_TIMEOUT:-600}"
EXTRA=()
[ -n "${QNX_MKQNXIMAGE_EXTRA:-}" ] && read -r -a EXTRA < <(printf "%s\n" "$QNX_MKQNXIMAGE_EXTRA")
mkdir -p "$OUT" "$IMG" "$LOGS" "$HOME/.ssh"
log() { echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] $*" | tee -a "$OUT/target-smoke.txt"; }
# Outputs of an earlier run move to ~/qnx-img/logs/prev-<utc>/ so a pass never carries files of an old failure.
prev="$LOGS/prev-$(date -u +%Y%m%dT%H%M%SZ)"
for f in "$OUT"/target-uname*.txt "$OUT"/hello*.txt "$OUT"/hello-build*.log "$OUT"/ssh*.txt "$OUT"/qemu-cmdline*.txt \
         "$OUT"/qemu-console-*.txt "$OUT"/target-pidin-info*.txt "$OUT"/mkqnximage-run-*.log "$OUT"/mkqnximage-getip-*.log \
         "$OUT"/mkqnximage-build*.log "$OUT"/mkqnximage-options*.txt "$OUT"/qsti-unpack.log; do
    [ -e "$f" ] || continue
    mkdir -p "$prev" && mv "$f" "$prev/"
done

[ -f "$SDP/qnxsdp-env.sh" ] || { log "FAIL no $SDP/qnxsdp-env.sh"; exit 1; }
# The SDP script may read unset variables, so source it without set -u.
set +u
# shellcheck disable=SC1091
. "$SDP/qnxsdp-env.sh" > /dev/null || { log "FAIL sourcing $SDP/qnxsdp-env.sh"; exit 1; }
set -u
{
    qcc -V 2>&1 | head -20
    echo "QNX_TARGET $QNX_TARGET"
} > "$OUT/qcc-version.txt"
{
    if [ -e /dev/kvm ]; then echo "dev_kvm $(ls -l /dev/kvm)"; else echo "dev_kvm absent"; fi
    id -nG | tr ' ' '\n' | grep -qx kvm && echo "user in kvm group"
    echo "host_nproc $(nproc)"
    echo "host_mem_available_mb $(awk '/^MemAvailable:/ {print int($2/1024)}' /proc/meminfo)"
} > "$OUT/dev-kvm.txt"
log "start mode=$MODE host=$(hostname -s)"

mkqnximage --help > "$OUT/mkqnximage-help.txt" 2>&1
for opt in --type --arch --hostname --ssh-ident --build --run --getip --stop; do
    grep -q -- "$opt" "$OUT/mkqnximage-help.txt" || { log "STOP option $opt not in mkqnximage --help"; exit 3; }
done

# getip needs arp and ping on the host (see the header). Install net-tools once when arp is missing.
if ! command -v arp > /dev/null && [ ! -x /usr/sbin/arp ]; then
    log "[prep] arp missing (mkqnximage --getip needs it), installing net-tools"
    sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y -q net-tools >> "$OUT/apt.log" 2>&1 \
        || { log "STOP arp missing and 'apt-get install net-tools' failed"; exit 3; }
fi
command -v ping > /dev/null || { log "STOP ping missing (mkqnximage --getip needs it)"; exit 3; }

[ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N '' -C qnx-target-smoke -f "$KEY"
SSH=(ssh -i "$KEY" -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new
     -o "UserKnownHostsFile=$KH" -o ConnectTimeout=20 -o LogLevel=ERROR)   # LogLevel: no "Permanently added" line in target-uname.txt
# /data is the read-write data partition of mkqnximage images (QNX 8.0 utilities reference); /tmp if it is missing.
RUN_HELLO='if mkdir -p /data/smoke 2>/dev/null; then d=/data/smoke; else d=/tmp; fi; cat > $d/qnx-smoke-hello && chmod +x $d/qnx-smoke-hello && $d/qnx-smoke-hello'
: > "$OUT/mkqnximage-cmd.txt"

# build <label> <log> <mkqnximage args...>: tries --ssh-ident=KEY.pub, then --ssh-ident=KEY. Records the command.
# The full log goes to $LOGS/<name of blog>; blog gets its tail without the per-file 'Warning: Host file' lines.
build() {
    local label="$1" blog="$2" ident t0 rc full; shift 2
    full="$LOGS/$(basename "$blog")"; : > "$full"
    for ident in "$KEY.pub" "$KEY"; do
        echo "[$label] mkqnximage $* --ssh-ident=$ident --build" >> "$OUT/mkqnximage-cmd.txt"
        t0=$(date +%s)
        mkqnximage "$@" "--ssh-ident=$ident" --build >> "$full" 2>&1; rc=$?
        { echo "(tail of $full, 'Warning: Host file' lines left out)"; grep -v '^Warning: Host file' "$full" | tail -60; } > "$blog"
        if [ "$rc" -eq 0 ]; then
            log "[$label] build ok in $(( $(date +%s) - t0 ))s with --ssh-ident=$(basename "$ident")"
            return 0
        fi
        log "[$label] build failed with --ssh-ident=$(basename "$ident") (see $(basename "$blog"))"
    done
    return 1
}

# boot_and_prove <label>: boots the image in the current folder headless and proves the target.
# Writes the canonical evidence names that pull-evidence.sh checks. Returns 0 when every proof passed.
boot_and_prove() {
    local label="$1" ip="" rc accel ok=0 runpid qpid="" t0 tries=0 left
    mkqnximage --stop > /dev/null 2>&1 || true
    rm -f output/qemu.pid
    echo "[$label] mkqnximage --run=-h (in $(pwd))" >> "$OUT/mkqnximage-cmd.txt"
    nohup mkqnximage --run=-h > "$OUT/mkqnximage-run-$label.log" 2>&1 < /dev/null &
    runpid=$!
    # QEMU writes output/qemu.pid (runimage -pidfile) once it runs; that process is the one to read and stop.
    t0=$SECONDS
    while [ $((SECONDS - t0)) -lt 60 ]; do
        [ -s output/qemu.pid ] && qpid=$(cat output/qemu.pid) && kill -0 "$qpid" 2>/dev/null && break
        qpid=""
        kill -0 "$runpid" 2>/dev/null || break
        sleep 1
    done
    if [ -n "$qpid" ]; then tr '\0' ' ' < "/proc/$qpid/cmdline" > "$OUT/qemu-cmdline.txt"; echo >> "$OUT/qemu-cmdline.txt"
    else echo "no qemu process (no live pid in output/qemu.pid within 60s)" > "$OUT/qemu-cmdline.txt"; fi
    if grep -Eq 'enable-kvm|accel=kvm|accel kvm' "$OUT/qemu-cmdline.txt"; then accel=kvm; else accel="tcg-or-unknown"; fi
    # mkqnximage --getip tries about 50 times itself and exits 0 even when it found nothing, so the IP is the test.
    # Its stderr goes to its own file; the run log is held open by the QEMU process and would overwrite it.
    : > "$OUT/mkqnximage-getip-$label.log"
    t0=$SECONDS
    while [ -n "$qpid" ] && kill -0 "$qpid" 2>/dev/null; do
        left=$((GETIP_TIMEOUT - (SECONDS - t0)))
        [ "$left" -gt 0 ] || break
        tries=$((tries + 1))
        ip=$(timeout "$left" mkqnximage --getip 2>> "$OUT/mkqnximage-getip-$label.log" \
            | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' | tail -1)
        [ -n "$ip" ] && break
        sleep 5
    done
    log "[$label] accel $accel, target ip ${ip:-none} after $((SECONDS - t0))s, $tries getip call(s)"
    [ -f output/qemu.out ] && cp output/qemu.out "$OUT/qemu-console-$label.txt"
    if [ -z "$ip" ]; then
        log "FAIL [$label] no target IP within ${GETIP_TIMEOUT}s: getip said '$(sort -u "$OUT/mkqnximage-getip-$label.log" | head -3 | tr '\n' ' ')' (qemu pid ${qpid:-none})"
        mkqnximage --stop > /dev/null 2>&1 || true
        [ -n "$qpid" ] && kill "$qpid" 2>/dev/null
        return 1
    fi

    # Each build makes new target host keys, so an old entry for this address would refuse the login.
    ssh-keygen -R "$ip" -f "$KH" > /dev/null 2>&1 || true
    # The address answers ping a moment before sshd listens: a few tries.
    for _ in 1 2 3 4 5 6; do
        "${SSH[@]}" "root@$ip" 'uname -a' > "$OUT/target-uname.txt" 2>&1
        rc=$?
        [ "$rc" -eq 0 ] && break
        sleep 5
    done
    echo "[$label] ssh root@<target ip> key auth, uname -a exit $rc" > "$OUT/ssh.txt"
    [ "$rc" -eq 0 ] || { log "FAIL [$label] ssh uname"; ok=1; }
    grep -q QNX "$OUT/target-uname.txt" || { log "FAIL [$label] uname does not say QNX"; ok=1; }
    log "[$label] target uname: $(head -1 "$OUT/target-uname.txt")"

    if [ "$ok" -eq 0 ]; then
        if qcc -Vgcc_ntox86_64 -o "$IMG/hello" "$HERE/hello.c" > "$OUT/hello-build.log" 2>&1; then
            file "$IMG/hello" >> "$OUT/hello-build.log" 2>&1
            "${SSH[@]}" "root@$ip" "$RUN_HELLO" < "$IMG/hello" \
                > "$OUT/hello.txt" 2>&1 || { log "FAIL [$label] run hello"; ok=1; }
            log "[$label] hello: $(tr '\n' ' ' < "$OUT/hello.txt")"
            grep -q 'built with qcc, __QNX__=' "$OUT/hello.txt" || { log "FAIL [$label] hello was not built with __QNX__"; ok=1; }
        else
            log "FAIL [$label] qcc hello"; ok=1
        fi
        "${SSH[@]}" "root@$ip" 'pidin info' > "$OUT/target-pidin-info.txt" 2>&1 || true
    fi
    mkqnximage --stop > /dev/null 2>&1 || true
    ACCEL="$accel"
    return "$ok"
}

# Before a second path, keep the first path's outputs under a suffix so the canonical names hold the last try.
set_aside() {
    local f
    for f in target-uname.txt hello.txt ssh.txt qemu-cmdline.txt target-pidin-info.txt hello-build.log; do
        [ -f "$OUT/$f" ] && mv "$OUT/$f" "$OUT/${f%.*}-$1.${f##*.}"
    done
}

path_minimal() {
    cd "$IMG" || return 1
    : > "$OUT/mkqnximage-build.log"
    build minimal "$OUT/mkqnximage-build.log" --type=qemu --arch=x86_64 --hostname=qnx-pqc "${EXTRA[@]}" || return 1
    mkqnximage --options > "$OUT/mkqnximage-options.txt" 2>&1 || true
    boot_and_prove minimal
}

path_qsti() {
    [ -d "$QSTI_DIR" ] || { log "FAIL [qsti] no $QSTI_DIR (sdp-install.sh installs com.qnx.qnx800.quickstart.qemu)"; return 1; }
    local unpacked=0 free_gb
    if [ ! -d "$QSTI_DIR/qemu" ]; then
        [ -f "$QSTI_DIR/unpack_qemu_image.sh" ] || { log "FAIL [qsti] no unpack_qemu_image.sh in $QSTI_DIR"; return 1; }
        # The unpacked image took about 48 GB on 11-16: the 64 GB VM disk kept 1.6 GB and loop.sh stopped at its
        # 5 GB check. So unpack only with room for both (QSTI_MIN_FREE_GB, default 60).
        free_gb=$(df -Pk "$QSTI_DIR" | awk 'NR==2 {print int($4 / 1048576)}')
        [ "$free_gb" -ge "${QSTI_MIN_FREE_GB:-60}" ] || {
            log "FAIL [qsti] ${free_gb} GB free, unpacking needs about 48 GB plus 5 GB for vm/loop.sh (QSTI_MIN_FREE_GB=${QSTI_MIN_FREE_GB:-60})"
            return 1; }
        unpacked=1
        (cd "$QSTI_DIR" && bash ./unpack_qemu_image.sh) > "$OUT/qsti-unpack.log" 2>&1 \
            || { log "FAIL [qsti] unpack_qemu_image.sh (see qsti-unpack.log)"; return 1; }
    fi
    cd "$QSTI_DIR/qemu" || { log "FAIL [qsti] no $QSTI_DIR/qemu after unpacking"; return 1; }
    log "[qsti] host MemAvailable $(awk '/^MemAvailable:/ {print int($2/1024)}' /proc/meminfo) MB, nproc $(nproc) (guide: image runs with 8 CPUs, 4 GB)"
    mkqnximage --options > "$OUT/mkqnximage-options-qsti.txt" 2>&1 || true
    # Our key goes in so root SSH works as on the minimal path. If the rebuild fails, boot the image as shipped.
    : > "$OUT/mkqnximage-build-qsti.log"
    build qsti "$OUT/mkqnximage-build-qsti.log" || log "WARN [qsti] rebuild with our key failed, booting the image as shipped (key login may fail)"
    boot_and_prove qsti && return 0
    # A failed QSTI path gives its disk back (the parts in $QSTI_DIR stay, so it can be unpacked again).
    if [ "$unpacked" = 1 ]; then cd "$QSTI_DIR" && rm -r -- "$QSTI_DIR/qemu" && log "[qsti] failed, removed the unpacked image"; fi
    return 1
}

ACCEL=none; used=none; status=1
case "$MODE" in
    --minimal) path_minimal && { used=minimal; status=0; } ;;
    --qsti) path_qsti && { used=qsti; status=0; } ;;
    --auto)
        if path_minimal; then used=minimal; status=0
        else
            log "minimal image path failed, trying the QSTI QEMU image"
            set_aside minimal
            path_qsti && { used=qsti; status=0; }
        fi ;;
esac
# A failed build leaves no boot evidence; say so in the files pull-evidence.sh checks.
for f in qemu-cmdline.txt target-uname.txt hello.txt ssh.txt; do
    [ -s "$OUT/$f" ] || echo "not produced (status=$status, path=$used)" > "$OUT/$f"
done
log "RESULT target-smoke status=$status path=$used accel=$ACCEL"
exit "$status"
