"""Раздельные ключи на изолированном стенде PostgreSQL."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
import secrets
from urllib.error import HTTPError

from accept_image import URL
from portable_os_admin.admin import access_actions, access_client, org_root
from portable_os_admin.install import approval, distribution


def database():
    if os.getenv("POA_STAND_POSTGRES") != "1":
        raise RuntimeError("Укажите POA_STAND_POSTGRES=1 и PGHOST закрытого стенда")
    sock = Path(os.environ["PGHOST"])
    if (os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino
            or not sock.is_absolute() or sock.is_symlink() or sock.stat().st_mode & 0o077
            or not (sock/".s.PGSQL.5432").is_socket()):
        raise RuntimeError("Нужен изолированный стенд и отдельный закрытый сокет PostgreSQL")
    url = "postgresql://poa_stand@/poa_stand"
    marker = Path("lab/active-schema")
    if marker.is_file():
        schema = marker.read_text().strip()
        if not re.fullmatch("recovery_[0-9a-f]{24}", schema):
            raise RuntimeError("Неверная схема восстановления")
        url += "?options=-csearch_path%3D" + schema
    return url


def operator(role):
    database()
    if role not in ("chief", "system", "reader"):
        raise ValueError("Неизвестный оператор испытаний")
    return access_client.AccessClient(URL, (Path("lab") / f"{role}.seed").read_bytes())


def setup():
    database()
    for role in ("chief", "system", "reader"):
        path = Path("lab") / f"{role}.seed"
        with path.open("xb") as file:
            file.write(secrets.token_bytes(32))


def check_denied(api, cmd, **params):
    try:
        api.command(cmd, **params)
    except access_client.AccessServerError as exc:
        if isinstance(exc.__cause__, HTTPError) and exc.__cause__.code == 403:
            print("403", cmd, flush=True)
            return
        raise
    raise RuntimeError(f"Операция за пределами роли выполнена: {cmd}")


def authorize(owner, *, assignments, device=None):
    chief = operator("chief")
    system = operator("system")
    reader = operator("reader")
    media = access_actions.client(owner)
    if len({a.identity() for a in (chief, system, reader, media)}) != 4:
        raise RuntimeError("Совпали ключи разных ролей")
    meta = distribution.read_metadata("release")
    raw = Path("release/release.json")
    if (distribution.verify_distribution("release", owner.admin_secret, expected=meta).status
            != distribution.SIGNED_BY_THIS_CONTAINER or distribution.sha256_of(raw) != meta.release_sha256):
        raise RuntimeError("Недостоверный выпуск")
    checksum = approval.verify_inputs(json.loads(raw.read_bytes())["release"], meta.config)
    if checksum != Path("lab/approved-build").read_text().strip():
        raise RuntimeError("Выпуск не входит в испытательный профиль")
    if not assignments:
        chief.command("permissions", key=system.identity(), roles=["system"], objects=["*"])
        check_denied(system, "permissions", key=system.identity(), roles=["chief"], objects=["*"])
        check_denied(chief, "vpn", remotes=[])
        check_denied(media, "permissions", key=media.identity(), roles=["chief"], objects=["*"])
    else:
        device = device or owner.data.media_records[-1].media_id
        check_denied(media, "get_targets", media=device)
        chief.command("permissions", key=reader.identity(), roles=["reader"], read=[device])
        check_denied(reader, "unblock", media=device)
        check_denied(reader, "log", media="deadbeef")
        if not reader.log(media=device)["server"]:
            raise RuntimeError("Журнал выдачи недоступен читателю")
    chief.command("permissions", key=media.identity(), roles=["media", "assign"] if assignments else ["media"],
                  objects=["*"], signer=org_root.admin_request(owner, "")["key"], builds=[checksum])
    check_denied(media, "vpn", remotes=[])
    check_denied(media, "log")
    print("Проверены роли", "после выдачи" if assignments else "до выдачи", flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    setup()
