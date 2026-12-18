"""Состав выпуска для независимой сверки главным администратором."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from ..errors import InstallError
from . import distribution, machine_binding, token_boot
from .access.runtime import poa_trust
from .backends import get_backend


CERTIFIED_ISO = "ea8e89863a893845b8934916bb5ab5820dd811dd26e763b2e6215d588d9ff1b0"


def digest(value):
    return hashlib.sha256(poa_trust.canonical(value)).hexdigest()


def settings(data):
    return digest({k: v for k, v in data.items() if k not in ("validation_errors", "validation_status")})


def _file(path):
    item = Path(path)
    if not item.is_file() or item.is_symlink():
        raise InstallError(f"Нужен обычный файл для сверки состава выпуска. {item.name}")
    return distribution.sha256_of(str(item))


def inventory(config, image, packages):
    if not image:
        raise InstallError("Для защищённого выпуска выберите установочный ISO РЕД ОС.")
    names = [Path(p).name for p in packages]
    if len(set(names)) != len(names):
        raise InstallError("Имена файлов пакетов должны различаться.")
    backend = get_backend(config.target_os)
    key = backend.organization_key(config.mirror.strip().rstrip("/")) if config.network_packages else None
    driver = None
    if config.machine_binding.token_boot:
        if backend.normalize_arch(config.arch) != "x86_64" or not machine_binding.is_enabled(config):
            raise InstallError("Рутокен Flash требует привязку компьютеров и архитектуру x86_64.")
        if not token_boot.DRIVER.exists():
            raise InstallError("Не установлена библиотека Рутокена для загрузки Flash.")
        driver = _file(token_boot.DRIVER)
        if driver != token_boot.DIGEST:
            raise InstallError("Не подтверждена контрольная сумма PKCS#11 для РЕД ОС.")
    return dict(format=1, config=settings(config.to_dict()), arch=backend.normalize_arch(config.arch),
                iso=_file(image), packages=[dict(name=n, sha256=_file(p)) for n, p in zip(names, packages)],
                token_driver=driver, repository_key=_file(key) if key else None)


def export(path, config, image, packages):
    items = inventory(config, image, packages)
    checksum = digest(items)
    with open(path, "x", encoding="utf-8") as stream:
        json.dump(dict(inputs=items, sha256=checksum), stream, ensure_ascii=False, indent=2)
    return checksum


def require(container, config, checksum, signer=None):
    from ..admin import org_root
    from ..admin.access_actions import client

    if config.revocation.url.rstrip("/") != container.data.revocation_server_url.rstrip("/"):
        raise InstallError("Адрес службы выпуска изменился. Требуется сверка.")
    cert = container.data.working_key_cert_json
    if not cert:
        raise InstallError("Нужен заверенный ключ выпуска.")
    retired = container.data.revoked_keys_json
    key = poa_trust.accepted_key(org_root.anchors(container), json.loads(cert),
                                 json.loads(retired) if retired else None)
    if key != poa_trust.b64(poa_trust.raw_public(org_root.working_key(container))) or signer not in (None, key):
        raise InstallError("Ключ выпуска не соответствует контейнеру.")
    reply = client(container).command("prepare_release", signer=key, build=checksum)
    if reply.get("authorized") is not True or reply.get("build") != checksum:
        raise InstallError("Служба не подтвердила состав выпуска. Проверьте её версию и полномочия.")


def verify_inputs(payload, config):
    entries = payload.get("inputs")
    if (not isinstance(entries, dict) or entries.get("format") != 1
            or entries.get("config") != settings(config) or entries.get("arch") != payload.get("arch")
            or bool(entries.get("token_driver")) != bool(payload.get("token_boot"))):
        raise InstallError("Состав выпуска не подтверждён. Требуется повторная сборка.")
    return digest(entries)
