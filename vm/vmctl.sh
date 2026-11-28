#!/usr/bin/env bash
# Power and bookkeeping for the QX09 VM. Every start and deallocate goes into vm/usage.jsonl.
#   vm/vmctl.sh start        start, refresh vm/ssh-config.local, log 'start'
#   vm/vmctl.sh stop         az vm deallocate, log 'deallocate', confirm 'VM deallocated'
#   vm/vmctl.sh status       power state, tags, inbound NSG rules, usage pairs
#   vm/vmctl.sh reconcile    if the log says running but Azure says deallocated (auto-shutdown), log it
#   vm/vmctl.sh cost         running hours from usage.jsonl and the retail estimate in vm.conf
#   vm/vmctl.sh check        the QX09 done_check items that Azure answers (power, tag, NSG, pairs)
set -euo pipefail
. "$(dirname "$0")/vm.conf"
. "$QNX_VM_DIR/lib.sh"

start() {
    bash "$0" reconcile
    az vm start -g "$QNX_VM_RG" -n "$QNX_VM_NAME" -o none
    vm_usage start "vmctl start"
    vm_write_ssh_config "$(vm_public_ip)"
    vm_note "running; ssh -F $QNX_VM_SSH_CONFIG qnx-vm"
}

stop() {
    az vm deallocate -g "$QNX_VM_RG" -n "$QNX_VM_NAME" -o none
    vm_usage deallocate "vmctl stop"
    local p
    p=$(vm_power)
    echo "power: $p"
    [ "$p" = "VM deallocated" ] || vm_die "expected 'VM deallocated', got '$p'"
}

reconcile() {
    local last p
    last=$(vm_last_event)
    case "$last" in
        create|start)
            p=$(vm_power)
            if [ "$p" = "VM deallocated" ] || [ "$p" = "VM stopped" ]; then
                # Newest successful deallocate in the activity log (auto-shutdown included, unverified);
                # --offset, not --start-time. Falls back to now, which overstates the hours.
                local at
                at=$(az monitor activity-log list -g "$QNX_VM_RG" --offset 7d \
                    --query "[?operationName.value=='Microsoft.Compute/virtualMachines/deallocate/action' && status.value=='Succeeded'].eventTimestamp | sort(@) | [-1]" \
                    -o tsv 2>/dev/null | cut -c1-19)
                vm_usage deallocated_observed "found $p after $last (auto-shutdown or portal), time from ${at:+activity log}${at:-observation}" \
                    "${at:+${at}Z}"
                vm_note "logged deallocated_observed ${at:-now}"
            fi ;;
    esac
}

status() {
    echo "power: $(vm_power)"
    az vm show -g "$QNX_VM_RG" -n "$QNX_VM_NAME" --query tags -o json
    az network nsg rule list -g "$QNX_VM_RG" --nsg-name "$QNX_VM_NSG" \
        --query "[?direction=='Inbound'].{name:name,port:destinationPortRange,src:sourceAddressPrefix,access:access}" -o table
    cost
}

# Hours between each create/start and the next deallocate/deallocated_observed line.
cost() {
    python3 -I -c '
import json, sys
from datetime import datetime, timezone
path, vm_h, ip_h, disk_m = sys.argv[1], *map(float, sys.argv[2:5])
try:
    rows = [json.loads(l) for l in open(path) if l.strip()]
except FileNotFoundError:
    rows = []
ts = lambda r: datetime.strptime(r["utc"], "%Y-%m-%dT%H:%M:%SZ")
up, sessions, hours, first = None, 0, 0.0, None
for r in rows:
    if r["event"] in ("create", "start"):
        first = first or ts(r)
        if up is None:
            up = ts(r)
    elif r["event"] in ("deallocate", "deallocated_observed", "delete") and up is not None:
        hours += (ts(r) - up).total_seconds() / 3600
        sessions += 1
        up = None
print(f"sessions closed {sessions}, open {1 if up else 0}, running hours {hours:.2f}")
if first:
    days = max(0.0, (datetime.now(timezone.utc).replace(tzinfo=None) - first).total_seconds() / 86400)
    print(f"so far: VM {hours*vm_h:.2f} + IP {days*24*ip_h:.2f} + disk {disk_m*days/30:.2f} USD (retail list estimate, not a bill)")
sys.exit(1 if up else 0)
' "$QNX_VM_USAGE" "$QNX_VM_PRICE_VM_H" "$QNX_VM_PRICE_IP_H" "$QNX_VM_PRICE_DISK_MONTH"
}

check() {
    local bad=0 p tag rules
    p=$(vm_power); echo "power: $p"
    [ "$p" = "VM deallocated" ] || { echo "FAIL: not deallocated"; bad=1; }
    tag=$(az vm show -g "$QNX_VM_RG" -n "$QNX_VM_NAME" --query 'tags."delete-after"' -o tsv)
    echo "tag delete-after: ${tag:-missing}"
    [ -n "$tag" ] || bad=1
    rules=$(az network nsg rule list -g "$QNX_VM_RG" --nsg-name "$QNX_VM_NSG" \
        --query "[?direction=='Inbound' && access=='Allow'].[destinationPortRange,sourceAddressPrefix]" -o tsv)
    echo "inbound allow rules:"; echo "$rules" | sed 's/^/  /'
    [ "$(echo "$rules" | grep -c .)" -eq 1 ] && echo "$rules" | grep -Eq '^22[[:space:]]+[0-9.]+/32$' \
        || { echo "FAIL: expected exactly one inbound rule, 22 from a /32"; bad=1; }
    cost || { echo "FAIL: a start has no matching deallocate in usage.jsonl"; bad=1; }
    return "$bad"
}

case "${1:-}" in
    start|stop|status|reconcile|cost|check) "$1" ;;
    *) sed -n '2,8p' "$0"; exit 2 ;;
esac
