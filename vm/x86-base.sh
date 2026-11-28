#!/usr/bin/env bash
# Rerun the QX03 Linux baseline (remote/linux-base/run.sh) on the Azure x86_64 VM and compare it with
# the aarch64 result from the OCI server. No QNX license needed. Mac side; the VM must be running.
#   vm/x86-base.sh
# Results come back to remote/linux-base/results/x86_64-azure/ (the first x86_64 run stays in results/x86_64/).
set -euo pipefail
. "$(dirname "$0")/vm.conf"
. "$QNX_VM_DIR/lib.sh"

BASE="$QNX_REPO/remote/linux-base"
DEST="$BASE/results/x86_64-azure"
[ -d "$BASE/work/src/port" ] && [ -d "$BASE/work/acvp/cases" ] || vm_die "prepare $BASE/work first (QX03)"
[ -f "$QNX_VM_SSH_CONFIG" ] || vm_die "no $QNX_VM_SSH_CONFIG, run vm/vmctl.sh start"

vm_ssh 'mkdir -p ~/jobs/qnx-linux-base'
vm_rsync --delete --exclude results/ --exclude job.log --exclude '.env*' --exclude '*.key' \
    "$BASE/" qnx-vm:jobs/qnx-linux-base/
set +e
vm_ssh "cd ~/jobs/qnx-linux-base && JOBS=$QNX_VM_VCPUS bash run.sh > job.log 2>&1; echo \"exit \$?\" >> job.log; tail -3 job.log"
set -e
mkdir -p "$DEST"
vm_rsync qnx-vm:jobs/qnx-linux-base/results/x86_64/ "$DEST/"
vm_rsync qnx-vm:jobs/qnx-linux-base/job.log "$DEST/job.log"
tail -1 "$DEST/job.log"
python3 -I "$QNX_VM_DIR/compare-base.py" "$BASE/results/aarch64" "$DEST" | tee "$DEST/compare-aarch64.txt"
