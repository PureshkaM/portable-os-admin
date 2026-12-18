#!/bin/sh
# Запуск в отдельном пространстве монтирования. Цель всегда новый файл в RAM.
set -eu
umask 077
work=$(mktemp -d /tmp/poa-receipt.XXXXXXXX)
name="poa-receipt-test-$$"
cleanup() {
    if mountpoint -q "$work/state"; then umount "$work/state"; fi
    if [ -e "/dev/mapper/$name" ]; then cryptsetup close "$name"; fi
    if mountpoint -q "$work"; then umount "$work"; fi
    rmdir "$work"
}
trap cleanup EXIT
mount -t tmpfs -o size=96M,mode=0700 tmpfs "$work"
device="$work/disk"
NEW_KEY="$work/new"
POA_MEDIA_ID=12345678
POA_USER_SLOT=0
recovery_slot=3
POA_RECOVERY_FIRST=3
POA_RECOVERY_LAST=31
truncate -s 64M "$device"
head -c 32 /dev/urandom > "$NEW_KEY"
head -c 32 /dev/urandom > "$work/response"
cryptsetup luksFormat --type luks2 --batch-mode --key-file "$NEW_KEY" "$device"
cryptsetup luksAddKey --key-file "$NEW_KEY" --key-slot "$recovery_slot" "$device" "$work/response"
cryptsetup open --key-file "$NEW_KEY" "$device" "$name"
mkfs.ext4 -q "/dev/mapper/$name"
mkdir "$work/state"
mount "/dev/mapper/$name" "$work/state"
mkdir -p "$work/state/state/poa"
umount "$work/state"
cryptsetup close "$name"
sed -n '/^record_recovery() (/,/^)/p' src/portable_os_admin/recovery/recovery_module.sh > "$work/record.sh"
python3 -c 'from portable_os_admin.install.overlay import recovery_check; print(recovery_check())' > "$work/check.sh"
. "$work/check.sh"
# Прерываем настоящий сценарий на каждой стороне удаления слота.
sed '/^    cryptsetup luksKillSlot/i\    exit 42' "$work/record.sh" > "$work/before.sh"
sed '/^    mv -T "\$pending"/i\    exit 43' "$work/record.sh" > "$work/after.sh"
check_interrupted() {
    . "$1"
    result=0
    record_recovery || result=$?
    test "$result" = "$2"
}
check_interrupted "$work/before.sh" 42
cryptsetup open --key-file "$NEW_KEY" "$device" "$name"
mount "/dev/mapper/$name" "$work/state"
dir="$work/state/state/poa"
test -s "$dir/.applying-3"
if poa_finish_recovery "$dir" "$device"; then exit 1; fi
test ! -e "$dir/recovery-3"
umount "$work/state"
cryptsetup close "$name"
check_interrupted "$work/after.sh" 43
. "$work/record.sh"
if cryptsetup open --test-passphrase --key-file "$work/response" "$device" 2>/dev/null; then exit 1; fi
cryptsetup open --key-file "$NEW_KEY" "$device" "$name"
mount "/dev/mapper/$name" "$work/state"
test -s "$dir/.applying-3"
if poa_finish_recovery "$dir" "$work/missing"; then exit 1; fi
poa_finish_recovery "$dir" "$device"
poa_finish_recovery "$dir" "$device"
python3 - "$work" <<'PY'
from portable_os_admin.install.access.runtime.poa_events import Queue
from pathlib import Path
import sys
root = Path(sys.argv[1])
state = root/"state/state/poa"
queue = Queue(root/"events")
queue.recoveries(state/"access.json", "12345678")
entry, = queue.pending()
assert entry["code"] == "L05" and entry["p"] == {"n": 3} and entry["boot"]
assert not list(state.iterdir())
print("LUKS2: consumed slot refused, encrypted receipt delivered, no marker left")
PY
