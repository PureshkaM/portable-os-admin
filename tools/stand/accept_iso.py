"""Независимые транзакции DNF из пустого installroot. Только проверенный ISO."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import tempfile
import xml.etree.ElementTree as ET

import dnf
import dnf.repo

from check_redos_ui import HOST, PORTABLE, VM

ADMIN = {"python3-kickstart", "python3-requests", "python3", "python3-cryptography", "polkit", "parted", "gdisk", "cryptsetup",
         "cryptsetup-libs", "dnf", "attr", "dosfstools", "e2fsprogs", "util-linux", "systemd",
         "zstd", "squashfs-tools", "ca-certificates", "rpm", "cpio"}


SERVER = {"python3", "python3-cryptography", "openssl", "nginx", "postgresql-server",
          "postgresql", "postgresql-private-libs", "libpq"}
GATEWAY = {"openvpn", "openssl", "nftables", "curl"}


def resolve(iso, requested, work):
    with dnf.Base() as base:
        conf = base.conf
        conf.installroot = str(work)
        conf.cachedir = str(work/"cache")
        conf.persistdir = str(work/"db")
        conf.logdir = str(work/"logs")
        for name in ("logs", "cache", "db"):
            (work / name).mkdir()
        conf.reposdir = []
        conf.plugins = False
        conf.arch = "x86_64"
        conf.substitutions.update(arch="x86_64",basearch="x86_64",releasever="8.0c")
        conf.install_weak_deps = False
        repo = dnf.repo.Repo("cert-iso",conf)
        repo.baseurl = [iso.as_uri()]
        base.repos.add(repo)
        base.fill_sack(load_system_repo=False)
        for package in sorted(requested):
            base.install(package)
        base.resolve()
        selected = {}
        for package in base.transaction.install_set:
            if package.reponame != "cert-iso":
                raise ValueError("Источник вне установочного диска")
            selected[package.location] = package.name
        assert requested <= set(selected.values()), requested - set(selected.values())
        return selected


def audit(iso):
    if os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net"):
        raise RuntimeError("Требуется отдельная сеть без интерфейсов")
    repomd = ET.parse(iso/"repodata/repomd.xml")
    item = repomd.find("{*}data[@type='primary']")
    compressed = (iso/item.find("{*}location").attrib["href"]).read_bytes()
    assert hashlib.sha256(compressed).hexdigest() == item.find("{*}checksum").text
    packages = ET.fromstring(gzip.decompress(compressed))
    expected = {p.find("{*}location").attrib["href"]:p.findtext("{*}checksum") for p in packages}
    selection = {}
    for mode, requested in (("admin", HOST | VM | ADMIN), ("server", SERVER), ("gateway", GATEWAY),
                            ("kiosk", PORTABLE | {"freerdp", "openvpn", "python3-cryptography"})):
        with tempfile.TemporaryDirectory() as work:
            chosen = resolve(iso, requested, Path(work))
        print(mode,len(chosen),flush=True)
        for path in chosen:
            selection.setdefault(path,[]).append(mode)
    rows = []
    for path, scopes in sorted(selection.items()):
        source = (iso/path).resolve()
        source.relative_to(iso)
        with source.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        assert digest == expected[path]
        rows.append(dict(scope=scopes, rpm=path, sha256=digest))
    Path("iso-closure.json").write_text(json.dumps(rows, indent=1))
    print("verified",len(rows),flush=True)


if __name__ == "__main__":
    audit(Path("iso").resolve())
