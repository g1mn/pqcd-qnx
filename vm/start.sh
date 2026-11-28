#!/usr/bin/env bash
# Create a new public IP, attach it to the NIC, start the VM, refresh ssh-config.local.
set -euo pipefail
. "$(dirname "$0")/vm.conf"
. "$QNX_VM_DIR/lib.sh"
nic=$(az vm show -g "$QNX_VM_RG" -n "$QNX_VM_NAME" --query 'networkProfile.networkInterfaces[0].id' -o tsv | sed 's#.*/##')
cfg=$(az network nic show -g "$QNX_VM_RG" -n "$nic" --query 'ipConfigurations[0].name' -o tsv)
have=$(az network nic show -g "$QNX_VM_RG" -n "$nic" --query 'ipConfigurations[0].publicIPAddress.id' -o tsv)
if [ -z "$have" ]; then
    pip="pip-$QNX_VM_NAME-$(date +%m%d%H%M)"
    az network public-ip create -g "$QNX_VM_RG" -n "$pip" -l "$QNX_VM_LOC" --sku Standard --allocation-method Static \
        --tags "${QNX_VM_TAGS[@]}" -o none
    az network nic ip-config update -g "$QNX_VM_RG" --nic-name "$nic" -n "$cfg" --public-ip-address "$pip" -o none
    vm_usage ip_created "$pip"
fi
bash "$QNX_VM_DIR/vmctl.sh" start
