"""Модуль ранней загрузки для Рутокен Flash на РЕД ОС 8 x86_64."""
from pathlib import Path
import hashlib

from ..errors import InstallError

# Оригинальная библиотека поставляется организацией отдельно от исходного кода.
DRIVER = Path("/etc/portable-os-admin/boot/x86_64/librtpkcs11ecp.so")
DIGEST = "c39c9c570e222b5ab30a83b4ecc19610e4cad1aea0b9a6ccb388d5e33f75c531"
SETUP = r'''#!/bin/bash
check() { return 0; }
depends() { echo pcsc; }
install() {
    inst_multiple /usr/lib64/libpcsclite_real.so.1 /usr/bin/python3 /usr/lib64/librtpkcs11ecp.so /usr/sbin/pcscd \
        /usr/lib64/pcsc/drivers/ifd-ccid.bundle/Contents/Linux/libccid.so \
        /usr/lib64/pcsc/drivers/ifd-ccid.bundle/Contents/Info.plist || return 1
    inst_simple "$moddir/rutoken.py" /poa/rutoken.py || return 1
    # В initramfs нет D-Bus и polkit. Сокет доступен исключительно root.
    local policy="$initdir/etc/systemd/system"
    mkdir -p "$policy"/pcscd.{socket,service}.d || return 1
    printf '%s\n' '[Unit]' 'Conflicts=initrd-switch-root.target' 'Before=initrd-switch-root.target' \
        '[Socket]' 'SocketUser=root' 'SocketMode=0600' > "$policy/pcscd.socket.d/boot.conf" || return 1
    printf '%s\n' '[Unit]' 'Conflicts=initrd-switch-root.target' 'Before=initrd-switch-root.target' \
        '[Service]' 'ExecStart=' 'ExecStart=/usr/sbin/pcscd --foreground --auto-exit --disable-polkit' \
        > "$policy/pcscd.service.d/boot.conf" || return 1
    local modules item
    modules=$(python3 -ISB "$moddir/rutoken.py" --dependencies) || return 1
    while read -r item; do
        [[ "$item" == /usr/* ]] || return 1
        inst_multiple "$item" || return 1
    done <<< "$modules"
    chroot "$initdir" /usr/bin/python3 -ISB /poa/rutoken.py --check || return 1
}
'''


def components():
    if not DRIVER.exists():
        return {}
    data = DRIVER.read_bytes()
    if hashlib.sha256(data).hexdigest() != DIGEST:
        raise InstallError("Не подтверждена контрольная сумма PKCS#11 для РЕД ОС.")
    prefix = "usr/lib/dracut/modules.d/92poa-token/"
    return {
        "usr/lib64/librtpkcs11ecp.so": (data, 0o755),
        prefix+"rutoken.py": ((Path(__file__).parents[1]/"rutoken.py").read_text(), 0o644),
        prefix+"module-setup.sh": (SETUP, 0o755),
        "etc/dracut.conf.d/92-poa-token.conf": ('add_dracutmodules+=" poa-token "\ndo_strip="no"\n', 0o644)
    }

# dracut может завершиться успешно, пропустив необязательный модуль.
VERIFY = r'''set -eu
for image in /boot/initramfs-*.img; do
    test -s "$image"
    actual=$(lsinitrd -f usr/lib64/librtpkcs11ecp.so "$image" | sha256sum)
    test "${actual%% *}" = "@DIGEST@" || {
        echo "Библиотека Рутокена изменилась при упаковке" >&2
        exit 1
    }
    listing=$(LC_ALL=C lsinitrd "$image")
    for item in usr/lib64/libpcsclite_real.so.1 poa/rutoken.py poa/ui.sh poa/recovery_module.sh \
        usr/lib64/librtpkcs11ecp.so usr/lib64/libpcsclite.so.1 usr/sbin/pcscd \
        usr/lib64/pcsc/drivers/ifd-ccid.bundle/Contents/Linux/libccid.so \
        usr/lib/dracut/hooks/initqueue/settled/50-poa-machine-unlock.sh \
        etc/systemd/system/pcscd.socket.d/boot.conf etc/systemd/system/pcscd.service.d/boot.conf \
        etc/systemd/system/sockets.target.wants/pcscd.socket; do
        printf '%s\n' "$listing" | awk '{print $9}' | grep -Fxq "$item" || {
            echo "В загрузочной среде отсутствует $item" >&2
            exit 1
        }
    done
done
'''.replace("@DIGEST@", DIGEST)
