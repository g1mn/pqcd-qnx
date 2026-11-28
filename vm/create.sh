#!/usr/bin/env bash
# Temporary Azure Intel VM for the QNX SDP 8.0 host and the KVM target (task QX09).
#   vm/create.sh --check [--skus]   read-only: account, quota, image, jump path, existing resources, cost estimate
#                                   (--skus also runs az vm list-skus, which took about 10 minutes on 2026-11-11)
#   QNX_VM_APPROVED=U1 vm/create.sh --create
#                                   creates the resource group, an NSG with one inbound rule (22 from the
#                                   jump host /32), the VM, daily auto-shutdown and tags; logs 'create' to usage.jsonl
# Creating costs money (the owner's Azure subscription). Run --create only after the owner approved it (U1).
# The VM never receives repository secrets. myQNX credentials are typed only on the VM (vm/sdp-install.sh).
# Exit: 0 ok, 2 usage, 3 not approved, 4 check failed, 5 already exists, 6 az call failed.
set -euo pipefail
. "$(dirname "$0")/vm.conf"
. "$QNX_VM_DIR/lib.sh"

mode="${1:-}"
with_skus=0
[ "${2:-}" = "--skus" ] && with_skus=1

check() {
    local ok=0 sub cur lim fam_cur fam_lim
    sub=$(az account show --query name -o tsv) || vm_die "az not logged in" 6
    echo "subscription: $sub"
    # --security-type Standard needs Azure CLI 2.86.0+ (Microsoft Trusted Launch FAQ, read 2026-11-11).
    local azv
    azv=$(az version --query '"azure-cli"' -o tsv 2>/dev/null || echo 0)
    echo "azure-cli: $azv, security type $QNX_VM_SECURITY_TYPE"
    if [ "$QNX_VM_SECURITY_TYPE" = Standard ] && ! python3 -I -c '
import sys
v = tuple(int(x) for x in sys.argv[1].split(".")[:3] if x.isdigit())
sys.exit(0 if v >= (2, 86, 0) else 1)' "$azv"; then
        echo "CHECK FAILED: Standard security type needs azure-cli 2.86.0+ (az upgrade), or set QNX_VM_SECURITY_TYPE=TrustedLaunch"; ok=1
    fi
    az vm list -d --query "[].{name:name,rg:resourceGroup,loc:location,size:hardwareProfile.vmSize,power:powerState}" -o tsv \
        | sed 's/^/existing vm: /'

    read -r cur lim < <(az vm list-usage -l "$QNX_VM_LOC" --query "[?name.value=='cores'].[currentValue,limit]" -o tsv)
    read -r fam_cur fam_lim < <(az vm list-usage -l "$QNX_VM_LOC" \
        --query "[?name.value=='$QNX_VM_FAMILY_QUOTA'].[currentValue,limit]" -o tsv)
    echo "quota $QNX_VM_LOC: cores $cur/$lim, $QNX_VM_FAMILY_QUOTA $fam_cur/$fam_lim, need $QNX_VM_VCPUS"
    if [ $((lim - cur)) -lt "$QNX_VM_VCPUS" ] || [ $((fam_lim - fam_cur)) -lt "$QNX_VM_VCPUS" ]; then
        echo "CHECK FAILED: not enough vCPU quota"; ok=1
    fi

    if [ "$with_skus" = 1 ]; then
        az vm list-skus -l "$QNX_VM_LOC" --size "$QNX_VM_SIZE" --resource-type virtualMachines \
            --query "[?name=='$QNX_VM_SIZE'].{name:name,zones:locationInfo[0].zones,restrictions:restrictions[].reasonCode}" -o json \
            | tee /dev/stderr | python3 -I -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d and not d[0]["restrictions"] else 1)' \
            || { echo "CHECK FAILED: $QNX_VM_SIZE not offered or restricted in $QNX_VM_LOC"; ok=1; }
    else
        echo "sku: skipped (2026-11-11 result: $QNX_VM_SIZE in $QNX_VM_LOC zones 1,2,3, no restrictions)"
    fi

    az vm image show --urn "$QNX_VM_IMAGE" -l "$QNX_VM_LOC" --query "{name:name,arch:architecture,gen:hyperVGeneration}" -o tsv \
        | sed 's/^/image: /' || { echo "CHECK FAILED: image $QNX_VM_IMAGE"; ok=1; }

    [ -r "$QNX_VM_PUBKEY" ] && echo "pubkey: $QNX_VM_PUBKEY" || { echo "CHECK FAILED: no $QNX_VM_PUBKEY"; ok=1; }

    # az vm auto-shutdown writes a Microsoft.DevTestLab schedule.
    local devtest
    devtest=$(az provider show -n Microsoft.DevTestLab --query registrationState -o tsv 2>/dev/null || echo unknown)
    echo "provider Microsoft.DevTestLab: $devtest (auto-shutdown needs Registered)"
    [ "$devtest" = "Registered" ] || echo "WARN: auto-shutdown may fail; az provider register -n Microsoft.DevTestLab (free, after approval)"

    # The NSG allows only the jump host. Its egress address must still be the configured one.
    local egress
    egress=$(ssh -o BatchMode=yes -o ConnectTimeout=10 "$QNX_VM_JUMP_USER@$QNX_VM_JUMP_IP" \
        'curl -s -m 10 https://checkip.amazonaws.com' 2>/dev/null || true)
    echo "jump egress: ${egress:-unreachable} (configured $QNX_VM_JUMP_IP)"
    [ "$egress" = "$QNX_VM_JUMP_IP" ] || { echo "CHECK FAILED: jump egress differs or unreachable (tethered? see vm/ssh-config)"; ok=1; }

    if az group show -n "$QNX_VM_RG" -o none 2>/dev/null; then
        echo "resource group $QNX_VM_RG exists: $(vm_power)"
    else
        echo "resource group $QNX_VM_RG: absent"
    fi

    python3 -I -c '
import sys
vm_h, ip_h, disk_m = (float(x) for x in sys.argv[1:4])
for hours in (30, 40):
    days = 31  # 11/15 to 12/16, IP and disk are billed while deallocated
    total = hours * vm_h + days * 24 * ip_h + disk_m * days / 30
    print(f"estimate {hours} h running over {days} days: VM {hours*vm_h:.2f} + IP {days*24*ip_h:.2f} + disk {disk_m*days/30:.2f} = {total:.2f} USD (retail list, not a bill)")
' "$QNX_VM_PRICE_VM_H" "$QNX_VM_PRICE_IP_H" "$QNX_VM_PRICE_DISK_MONTH"
    return "$ok"
}

create() {
    [ "${QNX_VM_APPROVED:-}" = "U1" ] || vm_die "set QNX_VM_APPROVED=U1 only after the user approved U1 (money)" 3
    check || vm_die "pre-create check failed" 4
    if az vm show -g "$QNX_VM_RG" -n "$QNX_VM_NAME" -o none 2>/dev/null; then
        vm_die "$QNX_VM_NAME already exists, use vm/vmctl.sh start" 5
    fi

    vm_note "resource group"
    az group create -n "$QNX_VM_RG" -l "$QNX_VM_LOC" --tags "${QNX_VM_TAGS[@]}" -o none
    [ -n "$QNX_VM_JUMP_IP" ] || vm_die "QNX_VM_JUMP_IP is empty: set it in vm/site.local.sh or the environment" 2
    vm_note "NSG with one inbound rule: 22 from $QNX_VM_JUMP_IP/32"
    az network nsg create -g "$QNX_VM_RG" -n "$QNX_VM_NSG" -l "$QNX_VM_LOC" --tags "${QNX_VM_TAGS[@]}" -o none
    az network nsg rule create -g "$QNX_VM_RG" --nsg-name "$QNX_VM_NSG" -n ssh-from-jump \
        --priority 100 --direction Inbound --access Allow --protocol Tcp \
        --source-address-prefixes "$QNX_VM_JUMP_IP/32" --source-port-ranges '*' \
        --destination-address-prefixes '*' --destination-port-ranges 22 -o none

    vm_note "VM $QNX_VM_SIZE in $QNX_VM_LOC (security type $QNX_VM_SECURITY_TYPE)"
    az vm create -g "$QNX_VM_RG" -n "$QNX_VM_NAME" -l "$QNX_VM_LOC" \
        --size "$QNX_VM_SIZE" --image "$QNX_VM_IMAGE" --security-type "$QNX_VM_SECURITY_TYPE" \
        --admin-username "$QNX_VM_ADMIN" --ssh-key-values "$QNX_VM_PUBKEY" --authentication-type ssh \
        --os-disk-size-gb "$QNX_VM_DISK_GB" --storage-sku "$QNX_VM_DISK_SKU" \
        --nsg "$QNX_VM_NSG" --public-ip-sku Standard \
        --nic-delete-option Delete --os-disk-delete-option Delete \
        --tags "${QNX_VM_TAGS[@]}" -o none
    vm_usage create "az vm create"

    az vm auto-shutdown -g "$QNX_VM_RG" -n "$QNX_VM_NAME" --time "$QNX_VM_SHUTDOWN_UTC" -o none
    vm_write_ssh_config "$(vm_public_ip)"
    vm_note "wrote $QNX_VM_SSH_CONFIG"
    bash "$QNX_VM_DIR/vmctl.sh" status
    echo "next: ssh -F $QNX_VM_SSH_CONFIG qnx-vm 'bash -s' < vm/bootstrap.sh, then vm/vmctl.sh stop when done"
}

case "$mode" in
    --check) check ;;
    --create) create ;;
    *) sed -n '2,9p' "$0"; exit 2 ;;
esac
