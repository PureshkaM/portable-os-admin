"""Проверка фактического содержимого слота до передачи управления GRUB."""
from __future__ import annotations

import hashlib
from pathlib import Path
import re

FILES = (
    ("rootfs.squashfs", "images", "image"),
    ("rootfs.verity", "images", "verity"),
    ("vmlinuz", "boot", "kernel"),
    ("initrd.img", "boot", "initrd"),
)


class SlotError(ValueError):
    pass


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def config(root_hash, serial):
    if not isinstance(root_hash, str) or not re.fullmatch("[0-9a-f]{64}", root_hash):
        raise SlotError("Некорректный корневой хеш образа.")
    if type(serial) is not int or serial <= 0:
        raise SlotError("Некорректный номер выпуска.")
    return f"set poa_roothash={root_hash}\nset poa_serial={serial}\n"


def verify_file(path, digest, size=None):
    path = Path(path)
    if (path.is_symlink() or not path.is_file()
            or (size is not None and path.stat().st_size != size)
            or sha256_file(path) != digest):
        raise SlotError(f"Файл {path.name} не совпадает с утверждённым выпуском.")


def verify(payload, images, boot, *, release_digest=None):
    for name, location, key in FILES:
        item = payload[key]
        if (item.get("file", name) != name or type(item.get("size")) is not int or item["size"] <= 0):
            raise SlotError(f"Неверное описание файла {name}.")
        verify_file(Path(images if location == "images" else boot)/name, item["sha256"], item["size"])
    if release_digest is not None:
        verify_file(Path(boot)/"release.json", release_digest)
        expected = config(payload["verity_root_hash"], payload["serial"]).encode("ascii")
        verify_file(Path(boot)/"slot.cfg", hashlib.sha256(expected).hexdigest(), len(expected))
