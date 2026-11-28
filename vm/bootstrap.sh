#!/usr/bin/env bash
# Runs ON the VM (Ubuntu 22.04). Installs host packages, prepares QEMU bridge networking for
# mkqnximage, and records whether KVM is usable.
#   ssh -F vm/ssh-config.local qnx-vm 'bash -s' < vm/bootstrap.sh
# Writes ~/qnx-env/host.txt; vm/pull-evidence.sh copies it into evidence/raw/<date>-env/.
# No credentials are needed or stored. Safe to run again.
# Bridge notes (QNX docs read 2026-11-11): the QSTI QEMU guide uses '-netdev bridge,br=virbr0' with
# 'allow virbr0' in /etc/qemu/bridge.conf linked to /usr/local/etc/qemu/bridge.conf. A secondary source says
# mkqnximage --run uses br=br0 (unverified). Both bridges are made here, each a libvirt NAT network with DHCP.
set -euo pipefail
OUT="$HOME/qnx-env"
mkdir -p "$OUT"
export DEBIAN_FRONTEND=noninteractive

sudo apt-get update -q
sudo apt-get install -y -q build-essential cmake ninja-build python3 python3-venv python3-pip \
    qemu-system-x86 qemu-utils cpu-checker libvirt-daemon-system libvirt-clients bridge-utils \
    rsync unzip file curl tmux net-tools > "$OUT/apt.log" 2>&1
# net-tools: mkqnximage --getip reads 'arp -an' (host/common/mkqnximage/getip); without it no target IP (11-16).
# KVM access without sudo for the admin user (takes effect on the next login)
sudo usermod -aG kvm,libvirt "$USER"

# libvirt default network (virbr0) and a second NAT network on br0
sudo virsh net-autostart default > /dev/null 2>&1 || true
sudo virsh net-start default > /dev/null 2>&1 || true
if ! ip link show br0 > /dev/null 2>&1; then
    xml=$(mktemp)
    printf '%s\n' "<network><name>qnxbr0</name><forward mode='nat'/><bridge name='br0' stp='on' delay='0'/>" \
        "<ip address='192.168.123.1' netmask='255.255.255.0'><dhcp><range start='192.168.123.10' end='192.168.123.99'/></dhcp></ip></network>" > "$xml"
    sudo virsh net-define "$xml" > /dev/null
    rm -f "$xml"
    sudo virsh net-autostart qnxbr0 > /dev/null
    sudo virsh net-start qnxbr0 > /dev/null
fi
sudo mkdir -p /etc/qemu /usr/local/etc/qemu
for br in virbr0 br0; do
    grep -qx "allow $br" /etc/qemu/bridge.conf 2>/dev/null || echo "allow $br" | sudo tee -a /etc/qemu/bridge.conf > /dev/null
done
[ -e /usr/local/etc/qemu/bridge.conf ] || sudo ln -s /etc/qemu/bridge.conf /usr/local/etc/qemu/bridge.conf
helper=/usr/lib/qemu/qemu-bridge-helper
if [ -x "$helper" ] && [ ! -u "$helper" ]; then sudo chmod u+s "$helper"; fi

{
    echo "date_utc $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    echo "uname $(uname -a)"
    echo "os $(. /etc/os-release && echo "$PRETTY_NAME")"
    echo "nproc $(nproc)"
    echo "cpu $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //')"
    echo "vmx_flag $(grep -c -w vmx /proc/cpuinfo) of $(grep -c ^processor /proc/cpuinfo) cpus"
    echo "mem $(free -h | awk '/^Mem:/ {print $2}')"
    echo "disk $(df -h "$HOME" | tail -1)"
    if [ -e /dev/kvm ]; then echo "dev_kvm $(ls -l /dev/kvm)"; else echo "dev_kvm absent"; fi
    echo "kvm_ok $(kvm-ok 2>&1 | tr '\n' ' ')"
    echo "kvm_modules $(lsmod | awk '$1 ~ /^kvm/ {print $1}' | tr '\n' ' ')"
    echo "qemu $(qemu-system-x86_64 --version | head -1)"
    echo "bridge_helper $(ls -l "$helper" 2>&1)"
    echo "bridges $(ip -br link show type bridge | awk '{print $1}' | tr '\n' ' ')"
    echo "bridge_conf $(tr '\n' ' ' < /etc/qemu/bridge.conf)"
    echo "arp $(command -v arp || echo missing)"
    echo "cmake $(cmake --version | head -1)"
    echo "ninja $(ninja --version)"
    echo "cc $(cc --version | head -1)"
    echo "python3 $(python3 --version 2>&1)"
} | tee "$OUT/host.txt"

# KVM verdict for the plan: KVM if /dev/kvm exists and kvm-ok agrees, otherwise TCG (slower, still functional)
if [ -e /dev/kvm ] && kvm-ok > /dev/null 2>&1; then
    echo "ACCEL kvm" | tee -a "$OUT/host.txt"
else
    echo "ACCEL tcg (no usable /dev/kvm; continue with TCG and record it)" | tee -a "$OUT/host.txt"
fi
