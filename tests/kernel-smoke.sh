#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Boot a kernel and its out-of-tree module without touching host networking.
set -euo pipefail
kernel=${1:?expected path to bzImage}
module=${2:?expected path to ipt_NETFLOW.ko}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/root/proc"
gcc -static -Os -Wall -Wextra -o "$work/root/init" "$(dirname "$0")/kernel_smoke.c"
cp "$module" "$work/root/ipt_NETFLOW.ko"
(cd "$work/root" && find . -print | cpio -o --quiet -H newc) > "$work/initramfs"

timeout 90 qemu-system-x86_64 -nodefaults -no-reboot -display none -nic none \
    -cpu max -m 256 -serial stdio -kernel "$kernel" -initrd "$work/initramfs" \
    -append 'console=ttyS0 quiet oops=panic panic=1 rdinit=/init' | tee "$work/console"
grep -q '^NETFLOW smoke test passed' "$work/console"
if grep -Eq 'Kernel panic|BUG:|WARNING:' "$work/console"; then
    exit 1
fi
