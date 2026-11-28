# Shared helpers for vm/*.sh (Mac side). Source after vm.conf.
# shellcheck shell=bash

vm_note() { echo "[$(date '+%H:%M:%S')] $*" >&2; }
vm_die() { echo "STOP: $1" >&2; exit "${2:-1}"; }
vm_utc() { date -u '+%Y-%m-%dT%H:%M:%SZ'; }

# Append one JSON line to vm/usage.jsonl. Only timestamps and names, never addresses or credentials.
#   vm_usage <event> <note> [utc]   event: create | start | deallocate | deallocated_observed | delete
vm_usage() {
    local note="${2:-}"
    note="${note//\"/\'}"
    printf '{"utc":"%s","event":"%s","vm":"%s","size":"%s","note":"%s"}\n' \
        "${3:-$(vm_utc)}" "$1" "$QNX_VM_NAME" "$QNX_VM_SIZE" "$note" >> "$QNX_VM_USAGE"
}

# Last event recorded in usage.jsonl, or "none".
vm_last_event() {
    if [ -s "$QNX_VM_USAGE" ]; then
        tail -1 "$QNX_VM_USAGE" | python3 -I -c 'import json,sys; print(json.loads(sys.stdin.read())["event"])'
    else
        echo none
    fi
}

# "VM running", "VM deallocated", ... or "absent".
vm_power() {
    az vm get-instance-view -g "$QNX_VM_RG" -n "$QNX_VM_NAME" \
        --query "instanceView.statuses[?starts_with(code,'PowerState/')].displayStatus | [0]" -o tsv 2>/dev/null || echo absent
}

vm_public_ip() {
    az vm list-ip-addresses -g "$QNX_VM_RG" -n "$QNX_VM_NAME" \
        --query "[0].virtualMachine.network.publicIpAddresses[0].ipAddress" -o tsv
}

# Write vm/ssh-config.local from the vm/ssh-config template (gitignored, holds the VM address).
vm_write_ssh_config() {
    local ip="$1"
    [ -n "$ip" ] || vm_die "no public IP for $QNX_VM_NAME"
    sed -e "s/@VM_IP@/$ip/" -e "s/@JUMP_IP@/$QNX_VM_JUMP_IP/" -e "s/@JUMP_USER@/$QNX_VM_JUMP_USER/" \
        -e "s/@VM_USER@/$QNX_VM_ADMIN/" "$QNX_VM_DIR/ssh-config" > "$QNX_VM_SSH_CONFIG"
    chmod 600 "$QNX_VM_SSH_CONFIG"
}

# ssh/rsync to the VM through the jump host. Agent forwarding is off in the config.
# QNX_SSH_HOST=<alias> points the QX09 scripts (pull-evidence.sh) at a host from ~/.ssh/config instead,
# for the U1 fallback (a free x86_64 host, TCG only). rsync paths use "$QNX_VM_HOST:".
QNX_VM_HOST="${QNX_SSH_HOST:-qnx-vm}"
vm_ssh() {
    if [ -n "${QNX_SSH_HOST:-}" ]; then ssh -o ForwardAgent=no "$QNX_SSH_HOST" "$@"
    else ssh -F "$QNX_VM_SSH_CONFIG" qnx-vm "$@"; fi
}
vm_rsync() {
    if [ -n "${QNX_SSH_HOST:-}" ]; then rsync -a -e "ssh -o ForwardAgent=no" "$@"
    else rsync -a -e "ssh -F $QNX_VM_SSH_CONFIG" "$@"; fi
}
