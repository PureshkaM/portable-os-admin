"""Новый стендовый выпуск из проверенного базового SquashFS и обновлений киоска.

Запускать только в отдельном пространстве монтирования с изолированной службой на loopback.
Исходный выпуск и его подписи остаются только для чтения.
"""
from contextlib import contextmanager, ExitStack
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess as sp
import tempfile
import time

from accept_image import lab
from portable_os_admin.config.schema import InstallConfig
from portable_os_admin.install import OSInstaller, approval, distribution, verity
from portable_os_admin.install.access import files
from portable_os_admin.install.installer import _directory_size, _pick_compressor
from portable_os_admin.session import AdminSession

BASE = "2657daf80df8bf477a03932ee2f3f5e8bea12a9fcb6f842cb6e1db512e404843"
CHANGES = {"poa_connect.py"}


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
    base = Path.cwd()/"release"
    out = Path.cwd()/"refreshed"
    session = AdminSession(lab())
    try:
        meta = check(base, session.container)
        if meta.sha256 != BASE or meta.archive != distribution.ARCHIVE_NAME:
            raise RuntimeError("Нужен исходный проверенный выпуск стенда")
        manifest = base / distribution.RELEASE_NAME
        if distribution.sha256_of(manifest) != meta.release_sha256:
            raise RuntimeError("Подменён исходный выпуск")
        document = json.loads(manifest.read_bytes())
        payload = document["release"]
        distribution.verify_slot_files(payload, base, base)
        checksum = approval.verify_inputs(payload, meta.config)
        config = InstallConfig.from_dict(meta.config)
        signer = document["signer"]["cert"]["key"]
        approval.require(session.container, config, checksum, signer)
        out.mkdir(mode=0o700)
        with tempfile.TemporaryDirectory() as work, ExitStack() as stack:
            tmp = Path(work)
            lower = stack.enter_context(mounted(tmp/"base", "-t", "squashfs", "-o",
                                               "loop,ro,nodev,nosuid,noexec", base/meta.archive))
            for part in ("upper", "work"):
                (tmp/part).mkdir()
            (tmp/"upper").chmod(lower.stat().st_mode & 0o777)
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
            approval.require(session.container, config, checksum, signer)
            installer = OSInstaller(session)
            installer._inputs = payload["inputs"]
            installer._token_boot = payload.get("token_boot") == 1
            installer._write_release(str(out), str(root), meta)
            meta.release_sha256 = distribution.sha256_of(str(out/distribution.RELEASE_NAME))
            distribution.write_metadata(str(out), meta)
            distribution.sign_distribution(str(out), session.container.admin_secret)
        updated = check(out, session.container)
        current = json.loads((out / distribution.RELEASE_NAME).read_bytes())["release"]
        distribution.verify_slot_files(current, out, out)
        if approval.verify_inputs(current, updated.config) != checksum:
            raise RuntimeError("Не совпадает опись после упаковки")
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
