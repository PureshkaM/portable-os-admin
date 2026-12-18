"""Сверка RPM и библиотек распакованного штатного выпуска с проверенным ISO.

Выполняется вне образа. Корень SquashFS и ISO должны быть доступны только для
чтения. Из проверяемой системы ничего не запускается.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from portable_os_admin.install.distribution import sha256_of


def rpm_fields(packages, query):
    if not packages:
        raise ValueError("Нет пакетов на диске")
    for start in range(0, len(packages), 80):
        result = subprocess.check_output(["rpm", "-qp", "--qf", query,
            *packages[start:start + 80]], text=True, stderr=subprocess.PIPE)
        yield from result.splitlines()


def index(lines):
    trusted = {}
    for line in lines:
        name, digest = line.split()
        if not re.fullmatch(r"[a-f0-9]{64}", digest):
            raise ValueError(f"Нет SHA-256 заголовка пакета {name}")
        trusted.setdefault(name, set()).add(digest)
    if not trusted:
        raise ValueError("Пустая опись ISO")
    return trusted


def installed(root):
    # Переносится только реестр RPM. Не используем настройки rpm из гостя.
    import shutil
    with tempfile.TemporaryDirectory() as work:
        source = next((p for p in (root/"usr/lib/sysimage/rpm", root/"var/lib/rpm")
                       if p.is_dir() and not p.is_symlink() and root in p.resolve().parents
                       and any((p/name).is_file() and not (p/name).is_symlink()
                               for name in ("rpmdb.sqlite", "Packages", "Packages.db"))), None)
        if source is None:
            raise ValueError("Нет реестра RPM в образе")
        for path in source.iterdir():
            if path.is_file() and not path.is_symlink():
                shutil.copyfile(path, Path(work) / path.name)
        command = ["rpm", "--dbpath", work, "-qa", "--qf"]
        packages = subprocess.check_output(command+[r"%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH} %{SHA256HEADER}\n"],
                                           text=True).splitlines()
    return packages


def audit(root, headers, packages, files):
    observed, issues = [], []
    for line in packages:
        name, digest = line.split()
        if name.startswith("gpg-pubkey-"):
            continue
        observed.append(name)
        if digest not in headers.get(name, set()):
            issues.append("Неизвестный пакет " + name)
    if not observed:
        raise ValueError("Нет сведений об установленных пакетах")
    expected = {}
    aliases = {}
    for area in ("lib", "lib64"):
        if (root / area).is_symlink() and os.readlink(root / area) in ("usr/" + area, "/usr/" + area):
            aliases[area] = "usr/" + area
    for line in files:
        name, _, digest = line.rpartition("\t")
        if digest and name:
            parts = name.split("/", 2)
            if len(parts) == 3 and parts[1] in aliases:
                name = "/" + aliases[parts[1]] + "/" + parts[2]
            expected.setdefault(name, set()).add(digest)
    count = 0
    for directory, _, filenames in os.walk(root, followlinks=False):
        for name in filenames:
            path = Path(directory) / name
            if path.is_symlink() or not path.is_file():
                continue
            relative = "/" + path.relative_to(root).as_posix()
            python = name.endswith(".py") and re.match(r"^/usr/lib(?:64)?/python[0-9.]+/", relative)
            if not python and not re.search(r"\.so(?:\.[0-9.]+)?$", name):
                continue
            count += 1
            if relative not in expected:
                issues.append("Нет эталона " + relative)
                continue
            if sha256_of(path) not in expected[relative]:
                issues.append("Изменён файл " + relative)
    if not count:
        raise ValueError("Не обнаружены библиотеки")
    return dict(packages=sorted(observed), checked_files=count, differences=sorted(issues))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iso", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    for path in (root, args.iso):
        if not os.statvfs(path).f_flag & os.ST_RDONLY or not os.path.ismount(path):
            parser.error("Нужны отдельные файловые системы только для чтения")
    packages = installed(root)
    names = {line.split()[0] + ".rpm" for line in packages}
    rpms = sorted(p for p in args.iso.glob("Packages/*/*.rpm") if p.name in names)
    headers = index(rpm_fields(rpms, r"%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH} %{SHA256HEADER}\n"))
    files = rpm_fields(rpms, r"[%{FILENAMES}\t%{FILEDIGESTS}\n]")
    data = audit(root, headers, packages, files)
    with args.output.open("x", encoding="utf-8") as file:
        json.dump(data, file, ensure_ascii=False, indent=2)
    print("Пакетов", len(data["packages"]), "файлов", data["checked_files"], "расхождений", len(data["differences"]))
    return int(bool(data["differences"]))


if __name__ == "__main__":
    raise SystemExit(main())
