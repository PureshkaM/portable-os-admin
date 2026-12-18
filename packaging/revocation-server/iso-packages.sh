#!/bin/sh
# Единственный источник зависимостей штатной поставки.
set -eu
[ "$#" -eq 2 ] || { echo "Использование: iso-packages.sh server|server-vpn|gateway|admin /путь/к/образу.iso" >&2; exit 2; }
profile=$1
image=$2
case "$profile" in
    server|server-vpn|gateway|admin) ;;
    *) echo "Неизвестный профиль РЕД ОС" >&2; exit 2 ;;
esac
[ -f "$image" ] && [ -r "$image" ] || { echo "Нужен файл ISO РЕД ОС 8.0c" >&2; exit 1; }
. /etc/os-release
[ "$ID" = redos ] && [ "${EDITION:-}" = Certified ] && [ "$VERSION_ID" = 8.0 ] &&
    [ "$(uname -m)" = x86_64 ] || { echo "Требуется РЕД ОС 8.0 Certified x86_64" >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Требуются права root" >&2; exit 1; }
# Сеть недоступна даже при ошибке в метаданных или системных настройках DNF.
if [ "$(readlink /proc/self/ns/net)" = "$(readlink /proc/1/ns/net)" ] ||
   [ "$(readlink /proc/self/ns/mnt)" = "$(readlink /proc/1/ns/mnt)" ]; then
    exec unshare --mount --net --propagation private /bin/sh "$0" "$profile" "$image"
fi
work=$(mktemp -d /var/tmp/poa-iso.XXXXXXXX)
cleanup() {
    if mountpoint -q "$work"; then umount "$work"; fi
    if [ -n "${loop:-}" ]; then losetup -d "$loop"; fi
    rmdir "$work"
}
trap cleanup EXIT
loop=$(losetup --find --show --read-only -- "$image")
echo "ea8e89863a893845b8934916bb5ab5820dd811dd26e763b2e6215d588d9ff1b0  $loop" | sha256sum -c -
mount -t iso9660 -o ro,nosuid,nodev,noexec "$loop" "$work"
case "$profile" in
    server|server-vpn)
        set -- python3 python3-cryptography openssl nginx postgresql-server-16.9-1.red80.x86_64 \
            postgresql-16.9-1.red80.x86_64 postgresql-private-libs-16.9-1.red80.x86_64 libpq-17.5-1.red80.x86_64
        if [ "$profile" = server-vpn ]; then set -- "$@" openvpn; fi ;;
    gateway) set -- openvpn openssl nftables curl ;;
    admin) set -- python3 gtk3 python3-gobject python3-cryptography python3-kickstart python3-requests polkit parted gdisk cryptsetup cryptsetup-libs \
        dnf attr dosfstools e2fsprogs util-linux systemd zstd squashfs-tools ca-certificates rpm cpio \
        qemu-system-x86 qemu-ui-gtk qemu-img edk2-ovmf adwaita-icon-theme dejavu-sans-fonts ;;
esac
dnf --noplugins --disablerepo='*' --repofrompath="poa-iso,file://$work" --enablerepo=poa-iso \
    --setopt=poa-iso.gpgcheck=1 --setopt=localpkg_gpgcheck=1 --setopt=poa-iso.skip_if_unavailable=False \
    --setopt=install_weak_deps=False install -y -q "$@"
if [ "$profile" = server ] || [ "$profile" = server-vpn ]; then
    for name in postgresql postgresql-server postgresql-private-libs libpq; do
        case "$name" in
            libpq) package="$work/Packages/l/libpq-17.5-1.red80.x86_64.rpm" ;;
            *) package="$work/Packages/p/$name-16.9-1.red80.x86_64.rpm" ;;
        esac
        rpmkeys -K "$package"
        expected=$(rpm -qp --qf '%{SHA256HEADER}' "$package")
        installed=$(rpm -q --qf '%{SHA256HEADER}' "$name")
        [ "${#expected}" = 64 ] && [ "$expected" = "$installed" ] ||
            { echo "Установленный $name отличается от ISO" >&2; exit 1; }
        rpm -V --noconfig "$name"
    done
fi
