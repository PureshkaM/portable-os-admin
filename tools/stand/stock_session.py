"""Проверка двух серверных контейнеров в отдельном стенде РЕД ОС."""
from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import sys
import time

from accept_image import URL
from accept_roles import authorize, database, operator, check_denied
from portable_os_admin.admin import vault, access_actions, revocation_client, revocation_publish, org_root
from portable_os_admin.container import ContainerManager
from portable_os_admin.install import distribution, approval

RUN = Path("/run/poa-stock-qa")
OUT = Path("e2e")
LOGIN = {"system", "issuer"}


def credentials(name):
    if name not in LOGIN or os.geteuid() != 0:
        raise PermissionError
    return RUN / (name+".pem"), RUN / (name+".pass")


def open_remote(name):
    key, secret = credentials(name)
    owner = vault.connect(URL, key, secret.read_text())
    if owner.path is not None or not owner.remote or owner.data.vault_version < 1:
        raise RuntimeError("Нет подтверждения серверного контейнера")
    return owner


def enroll(name):
    key, secret = credentials(name)
    password = "Q7!" + secrets.token_hex(24)
    with secret.open("x") as stream:
        stream.write(password)
    public = vault.generate_login(key, password)
    fingerprint, raw = vault.public_login(public)
    operator("chief").command("permissions", key=fingerprint[:16], login_public=raw)
    options = dict(mode="create")
    if name == "issuer":
        options = dict(mode="migrate", source="lab/test.container", previous=Path("lab/container.pass").read_text())
    created = vault.connect(URL, key, password, **options)
    try:
        if created.path is not None or created.data.vault_version != 1:
            raise RuntimeError("Локальная копия или неверная версия")
        created.data.revocation_server_url = URL
        ContainerManager().save(created)
        number = created.data.vault_version
        identity = access_actions.client(created).identity()
    finally:
        created.close()
    owner = open_remote(name)
    try:
        api = access_actions.client(owner)
        if api.identity() != identity or owner.data.vault_version != number:
            raise RuntimeError("После открытия изменился ключ или версия")
        if name == "system":
            one_time = secrets.token_hex(16)
            with Path("service/enrollment-code").open("x") as stream:
                stream.write(one_time)
            revocation_client.enroll(URL, owner.admin_authority_secret, one_time)
            operator("chief").command("permissions", key=identity, roles=["system"], objects=["*"])
            check_denied(api, "permissions", key=identity, roles=["chief"], objects=["*"])
            api.set_vpn_remotes([dict(host="10.0.2.2", port=443, proto="tcp")], "gw.stand")
        else:
            if owner.data.media_records:
                raise RuntimeError("Для первой выдачи нужен исходный контейнер стенда без носителей")
            meta = distribution.read_metadata("release")
            if meta.release_serial != 1797574098 or meta.sha256 != "8c6dd08aacf30b3198261e249ab2fa4ea4bc6ddb9df682681b06f54fb77b57c7":
                raise RuntimeError("Выбран другой выпуск")
            if distribution.verify_distribution("release", owner.admin_secret, expected=meta).status != distribution.SIGNED_BY_THIS_CONTAINER:
                raise RuntimeError("Не подтверждён первоначальный подписант")
        print(name, "создан" if name == "system" else "перенесён", "и повторно открыт с сервера, версия", number, flush=True)
        return identity
    finally:
        owner.close()


def prepare():
    RUN.mkdir(mode=0o700)
    system = enroll("system")
    issuer = enroll("issuer")
    if system == issuer:
        raise RuntimeError("Совпали ключи разных ролей")


def verify():
    from approved_guest import REFERENCE
    from portable_os_admin.install.access.runtime import poa_trust
    owner = open_remote("issuer")
    try:
        record, = owner.data.media_records
        if not record.employee_id or record.is_revoked or record.token_serial:
            raise RuntimeError("Нет подтверждённой выдачи")
        anchors = org_root.anchors(owner)
        retired = json.loads(owner.data.revoked_keys_json or "null")
        document = json.loads(Path("usb.start.json").read_bytes())
        payload = poa_trust.verify_document(anchors, document, "start", retired)
        release = poa_trust.verify_document(anchors, record.release_proof, "release", retired)
        if (payload["media"] != record.media_id or payload["release"] != approval.digest(record.release_proof)
                or payload["firmware"] != REFERENCE or release["serial"] != 1797574098
                or document["signer"]["cert"]["key"] != record.release_proof["signer"]["cert"]["key"]):
            raise RuntimeError("Не подтверждена идентичность или выпуск")
        (OUT/"public.json").write_text(json.dumps(dict(anchors=anchors, revoked=retired, start=document,
                                                       release=record.release_proof, media=record.media_id)))
        print("Выдача и подпись подтверждены после открытия серверного контейнера", owner.data.vault_version)
    finally:
        owner.close()


def clock():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def authorize_target(record, api, resource):
    pair = dict(media=record.media_id, employee=record.employee_id, resource=resource)
    decision = api.command("decision", **pair, allowed=True)
    api.command("approve", **pair, version=record.assignment_source["versions"][resource],
                decision=decision["revision"])


def access(cmd):
    owner = open_remote("issuer")
    try:
        record, = owner.data.media_records
        if not record.employee_id or record.employee_id != "demo-qa" or record.token_serial:
            raise RuntimeError("Нужна единственная стендовая выдача")
        media = record.media_id
        api = access_actions.client(owner)
        if cmd == "assign":
            authorize(owner, assignments=True)
            pin = access_actions.normalize_pin("rdp", (OUT/"target.sha256").read_text())
            target = dict(id="rdp-qa", type="rdp", name="Офисный ПК", host="10.99.0.1", port=3389,
                          user="poa-qa-second", pin=pin, security="tls")
            access_actions.set_targets(owner, media, [target])
            ContainerManager().save(owner)
            if not api.overview()["groups"]:
                raise RuntimeError("Группа проверки не определена")
            api.allow_vm("root", True)
            authorize_target(record, api, target["id"])
            with (RUN/"usb.activation").open("x") as stream:
                stream.write(api.issue_activation(media))
            print("Назначение сверено. Активация выдана отдельно от USB.")
        elif cmd == "restore-right":
            authorize_target(record, api, "rdp-qa")
            print("Новое решение и сверка подтверждены")
        elif cmd == "revoke":
            before = clock()
            api.command("decision", media=media, employee=record.employee_id, resource="rdp-qa", allowed=False)
            print("decision bounds", before, clock())
        elif cmd == "revoke-media":
            owner.revoke_media(media, "Закрытие стендовой выдачи")
            ContainerManager().save(owner)
            before = clock()
            revocation_publish.publish_record(owner, media)
            print("identity bounds", before, clock())
            owner.note_confirmed_revocation(media)
            ContainerManager().save(owner)
        elif cmd == "close":
            api.allow_vm("root", False)
            print("Группа ВМ закрыта")
        elif cmd == "log":
            data = operator("reader").log(media=media)
            # Убираем данные входа и технические идентификаторы до передачи.
            output = []
            for side in ("server", "device"):
                for entry in data[side]:
                    obj = {k: entry[k] for k in ("kind","code","seq","t","received","timing") if k in entry}
                    detail = json.loads(entry.get("detail") or entry.get("params") or "{}")
                    for key in ("connection","resource","generation","reason","result","allowed"):
                        if key in detail:
                            obj[key] = detail[key]
                    obj["source"] = side
                    output.append(obj)
            (OUT/"events.json").write_text(json.dumps(output, indent=2))
            print("Принято событий", len(output), "на носителе", len(data["device"]))
    finally:
        owner.close()


def main():
    os.umask(0o077)
    database()
    if Path.cwd().stat().st_mode & 0o077 or not OUT.is_dir():
        raise PermissionError
    cmd = sys.argv[1]
    if cmd == "prepare":
        prepare()
    elif cmd == "issue":
        from accept_issue import issue
        owner = open_remote("issuer")
        try:
            issue(owner)
        finally:
            if not owner.closed:
                owner.close()
        verify()
    elif cmd == "verify":
        verify()
    elif cmd in ("assign", "restore-right", "revoke", "revoke-media", "close", "log"):
        access(cmd)
    else:
        raise ValueError("Неизвестный шаг")


if __name__ == "__main__":
    main()
