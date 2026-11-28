#!/usr/bin/env bash
# Deallocate the VM and delete its public IP (saves 0.005 USD/h while off). start.sh attaches a new one.
# NSG, NIC, disk stay. Usage: vm/stop.sh
set -euo pipefail
. "$(dirname "$0")/vm.conf"
. "$QNX_VM_DIR/lib.sh"
bash "$QNX_VM_DIR/vmctl.sh" stop
nic=$(az vm show -g "$QNX_VM_RG" -n "$QNX_VM_NAME" --query 'networkProfile.networkInterfaces[0].id' -o tsv | sed 's#.*/##')
cfg=$(az network nic show -g "$QNX_VM_RG" -n "$nic" --query 'ipConfigurations[0].name' -o tsv)
pip=$(az network nic show -g "$QNX_VM_RG" -n "$nic" --query 'ipConfigurations[0].publicIPAddress.id' -o tsv | sed 's#.*/##')
if [ -n "$pip" ]; then
    az network nic ip-config update -g "$QNX_VM_RG" --nic-name "$nic" -n "$cfg" --remove publicIpAddress -o none
    az network public-ip delete -g "$QNX_VM_RG" -n "$pip" -o none
    vm_usage ip_deleted "public ip $pip removed"
fi
left=$(az network public-ip list -g "$QNX_VM_RG" --query 'length(@)' -o tsv)
vm_note "power: $(vm_power), public IPs left in RG: $left"
[ "$left" = 0 ] || vm_die "a public IP is still in the RG"
