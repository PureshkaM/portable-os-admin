"""Сверить RPM графического интерфейса с primary.xml на переданном ISO."""
from __future__ import annotations

import gzip
import hashlib
import subprocess
import sys
import xml.etree.ElementTree as ET

HOST = {"gtk3", "python3-gobject", "python3-gobject-base", "gobject-introspection", "glib2",
        "pango", "cairo", "python3-cairo", "adwaita-icon-theme", "dejavu-sans-fonts"}
PORTABLE = HOST | {"NetworkManager", "NetworkManager-libnm", "webkit2gtk4.1", "gtk-vnc2", "gvnc",
                   "xprintidle", "setxkbmap", "marco"}
VM = {"qemu-system-x86", "qemu-system-x86-core", "qemu-ui-gtk", "qemu-img", "edk2-ovmf"}


def read(iso, name):
    return subprocess.check_output(["bsdtar", "-xOf", iso, name])


def audit(iso):
    index = ET.fromstring(read(iso, "repodata/repomd.xml"))
    item = index.find("{*}data[@type='primary']")
    compressed = read(iso, item.find("{*}location").attrib["href"])
    assert hashlib.sha256(compressed).hexdigest() == item.find("{*}checksum").text
    packages = ET.fromstring(gzip.decompress(compressed))
    print("# Состав графической среды по установочному ISO\n")
    print("Сверены контрольные суммы файлов RPM с индексом. Полнота зависимостей и установка на чистую ОС не проверены.\n")
    print("| Назначение | Пакет с ISO | SHA-256 |\n|---|---|---|")
    found = set()
    for package in packages:
        name = package.findtext("{*}name")
        if name not in HOST | PORTABLE | VM or package.findtext("{*}arch") not in {"x86_64", "noarch"}:
            continue
        location = package.find("{*}location").attrib["href"]
        digest = hashlib.sha256(read(iso, location)).hexdigest()
        assert digest == package.findtext("{*}checksum"), location
        scope = "Оба" if name in HOST else "ВМ" if name in VM else "Носитель"
        print(f"| {scope} | {location} | {digest} |", flush=True)
        found.add(name)
    if found != HOST | PORTABLE | VM:
        raise ValueError(sorted((HOST | PORTABLE | VM) - found))


if __name__ == "__main__":
    audit(sys.argv[1])
