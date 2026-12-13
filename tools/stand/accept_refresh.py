"""Новый стендовый выпуск из проверенного базового SquashFS и обновлений киоска.

Запускать только в отдельном пространстве монтирования без сети.
Исходный выпуск и его подписи остаются только для чтения.
"""
from contextlib import contextmanager, ExitStack
from datetime import datetime, timezone
import os
from pathlib import Path
import subprocess as sp
import tempfile
import time

from accept_image import lab
from portable_os_admin.install import OSInstaller, distribution, verity
from portable_os_admin.install.access import files
from portable_os_admin.install.installer import _directory_size, _pick_compressor
from portable_os_admin.session import AdminSession

BASE = "0cbbd2e632f0f7183f3045d822ba0d73eb4938ef5f3df48337ddc29283a6d1e0"
CHANGES = {"poa_accessd.py", "poa_launch.py", "poa_connect.py", "poa_palette.py"}


@contextmanager
def mounted(target, *args):
    target.mkdir()
    sp.run(["mount", *args, str(target)], check=True)
    try:
        yield target
    finally:
        sp.run(["umount", str(target)], check=True)


def check(directory, owner):
    meta = distribution.read_metadata(str(directory))
    verdict = distribution.verify_distribution(str(directory), owner.admin_secret, expected=meta)
    if verdict.status != distribution.SIGNED_BY_THIS_CONTAINER:
        raise RuntimeError("Неподтверждённая подпись")
    distribution.verify_archive(str(directory), meta)
    return meta


def refresh():
    os.umask(0o077)
    for ns in ("mnt", "net"):
        if os.stat("/proc/self/ns/"+ns).st_ino == os.stat("/proc/1/ns/"+ns).st_ino:
            raise RuntimeError("Нужен изолированный запуск")
    base = Path.cwd()/"aligned/release"
    out = Path.cwd()/"refreshed"
    session = AdminSession(lab())
    try:
        meta = check(base, session.container)
        if meta.sha256 != BASE or meta.archive != distribution.ARCHIVE_NAME:
            raise RuntimeError("Нужен исходный проверенный выпуск стенда")
        out.mkdir(mode=0o700)
        with tempfile.TemporaryDirectory() as work, ExitStack() as stack:
            tmp = Path(work)
            lower = stack.enter_context(mounted(tmp/"base", "-t", "squashfs", "-o",
                                               "loop,ro,nodev,nosuid,noexec", base/meta.archive))
            for part in ("upper", "work"):
                (tmp/part).mkdir()
            options = f"lowerdir={lower},upperdir={tmp}/upper,workdir={tmp}/work,nodev,nosuid,noexec"
            root = stack.enter_context(mounted(tmp/"root", "-t", "overlay", "overlay", "-o", options))
            changed = set()
            for name in files.RUNTIME_FILES:
                target = root/files.RUNTIME_DIR/name
                if not target.is_file() or target.is_symlink() or root not in target.resolve().parents:
                    raise RuntimeError("Некорректная структура исходного выпуска")
                source = (files.RUNTIME_SOURCE/name).read_bytes()
                if target.read_bytes() != source:
                    if name not in CHANGES:
                        raise RuntimeError("Неожиданный компонент " + name)
                    target.write_bytes(source)
                    changed.add(name)
            if changed != CHANGES:
                raise RuntimeError("Состав изменений отличается от проверенного")
            print("Заменены в новом выпуске", sorted(changed), flush=True)
            compressor, archive = _pick_compressor()
            image = str(out/archive)
            sp.run(distribution.archive_command(str(root), image, compressor=compressor), check=True)
            meta.rootfs_bytes = _directory_size(str(root))
            meta.verity_root_hash, meta.verity_salt = verity.format_image(image, str(out/meta.verity))
            meta.built_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
            meta.release_serial = int(time.time())
            meta.sha256 = distribution.write_checksum(image)[1]
            OSInstaller(session)._write_release(str(out), str(root), meta)
            meta.release_sha256 = distribution.sha256_of(str(out/distribution.RELEASE_NAME))
            distribution.write_metadata(str(out), meta)
            distribution.sign_distribution(str(out), session.container.admin_secret)
        updated = check(out, session.container)
        if check(base, session.container).sha256 != BASE:
            raise RuntimeError("Изменился исходный выпуск")
        for name in files.RUNTIME_FILES:
            raw = sp.check_output(["unsquashfs", "-cat", str(out/meta.archive), files.RUNTIME_DIR+"/"+name])
            if raw != (files.RUNTIME_SOURCE/name).read_bytes():
                raise RuntimeError("Не совпадает " + name)
        print("Проверены подпись и файлы", updated.release_serial, updated.sha256)
    finally:
        session.close()


if __name__ == "__main__":
    refresh()
