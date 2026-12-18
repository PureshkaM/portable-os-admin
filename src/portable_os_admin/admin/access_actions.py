"""Прослойка между экранами и сервером доступа v3 (Э7).

Как `revocation_publish` для отзыва: экранам не нужно знать ни про ключ
полномочий, ни про номера команд. Сервер доступа -- тот же сервер, с которым
контейнер познакомился для отзыва.
"""
from __future__ import annotations

from ..container.models import MediaRecord
from . import access_client


def is_connected(container) -> bool:
    return bool(container.data.revocation_server_url.strip())


def client(container) -> access_client.AccessClient:
    records = {r.media_id: r for r in getattr(container.data, "media_records", [])}
    return access_client.AccessClient(container.data.revocation_server_url, container.admin_authority_secret,
                                      records=records, sources={k: r.assignment_source for k, r in records.items()})


def _require_media_service(container, media_id: str) -> MediaRecord | None:
    record = container.find_media(media_id)
    if record is not None and record.target_os != "redos":
        raise AccessActionError("Настройка доступа доступна только для переносных систем на базе РЕД ОС.")
    return record


def issue_activation(container, media_id: str) -> str:
    """Новый код активации. Показывается администратору один раз."""
    _require_media_service(container, media_id)
    code = client(container).issue_activation(media_id)
    container.record_event("access_activation", media_id, "выдан код активации")
    return code


def set_targets(container, media_id: str, targets: list[dict]) -> int:
    record = _require_media_service(container, media_id)
    if any(target.get("type") not in ("rdp", "vnc", "rudesktop") for target in targets):
        raise AccessActionError("Носителю можно назначить только графическое рабочее место.")
    if record:
        for target in targets:
            if target.get("program") and target["program"] not in record.program_refs:
                raise AccessActionError("Профиль отсутствует на носителе.")
            if target["type"] == "rudesktop" and not any(
                    name.lower().startswith("rudesktop") for name in record.installed_clients):
                raise AccessActionError("Установка RuDesktop на этом носителе не подтверждена.")
    recipient_b64 = record.assignment_public_key_b64 if record is not None else ""
    count = client(container).set_targets(media_id, targets, recipient_b64=recipient_b64)
    container.record_event("access_targets", media_id, f"рабочих мест: {count}")
    return count


def normalize_pin(kind: str, text: str) -> str:
    """Отпечаток цели в том виде, в каком его ждёт носитель, или ошибка.

    * RDP -- `sha256:<64 hex>`; принимается и с двоеточиями, и заглавными;
    * VNC -- сертификат CA в PEM. Поле в диалоге однострочное, и вставленный
      PEM теряет переводы строк, поэтому тело собирается заново и проверяется
      разбором сертификата: битый PEM здесь лучше, чем отказ VNC у
      пользователя без объяснения.
    """
    import base64
    import binascii
    import re

    text = text.strip()
    if kind == "rdp":
        digest = text[len("sha256:"):] if text.lower().startswith("sha256:") else text
        digest = digest.replace(":", "").lower()
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise AccessActionError("RDP: нужен отпечаток sha256 сертификата — 64 шестнадцатеричных знака")
        return f"sha256:{digest}"
    if kind == "vnc":
        from cryptography import x509

        match = re.search(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", text, re.S)
        if not match:
            raise AccessActionError("VNC: нужен сертификат CA в PEM (-----BEGIN CERTIFICATE-----…)")
        body = re.sub(r"\s+", "", match.group(1))
        try:
            x509.load_der_x509_certificate(base64.b64decode(body, validate=True))
        except (binascii.Error, ValueError) as exc:
            raise AccessActionError(f"VNC: сертификат не разбирается: {exc}") from exc
        lines = [body[i:i + 64] for i in range(0, len(body), 64)]
        return "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n"
    raise AccessActionError(f"неизвестный тип цели: {kind}")


def get_targets(container, media_id: str) -> list[dict]:
    record = _require_media_service(container, media_id)
    recipient_b64 = record.assignment_public_key_b64 if record is not None else ""
    targets = client(container).get_targets(media_id, recipient_b64=recipient_b64)
    return [target for target in targets if target.get("type") in ("rdp", "vnc", "rudesktop")]


def unblock(container, media_id: str) -> None:
    _require_media_service(container, media_id)
    client(container).unblock(media_id)
    container.record_event("access_unblock", media_id, "носитель разблокирован на сервере")


#: Записи журнала сервера словами (Э20). Поля -- из detail записи; чего нет,
#: то просто не подставляется. Неизвестный вид показывается как есть.
SERVER_EVENTS = {
    "media_registered": "Подтверждена регистрация носителя",
    "media_revoked": "Подтверждён отзыв носителя",
    "activation": "Начата привязка фактора",
    "lease_denied": "Допуск прекращён · {reason}",
    "lease_select": "Выдан допуск к ресурсу {resource}",
    "lease_renew": "Продлён допуск к ресурсу {resource}",
    "resource_lock": "Блокировка рабочего места {resource} · {result}",
    "factor_confirmed": "Владение фактором подтверждено",
    "login_confirmed": "Служебный сеанс открыт",
    "logout": "Служебный сеанс закрыт",
    "activation_repeated": "Повторная активация тем же кодом",
    "activation_unknown_code": "Активация с неизвестным кодом",
    "activation_expired": "Отказ в активации из-за истечения срока кода",
    "activation_foreign_code": "Отклонён код другого носителя",
    "session_granted": "Выдан доступ к VPN ({provider})",
    "totp_failed": "Неверный код TOTP (подряд: {fails})",
    "blocked_totp_limit": "Носитель заблокирован: исчерпаны попытки TOTP",
    "clone": "Обнаружен клон носителя: носитель заблокирован, сертификатов отозвано: {revoked_certs}",
    "link_anomaly": "Звено предъявлено повторно до подтверждения",
    "denied_update_required": "Отказ: выпуск {serial} ниже обязательного {min_serial}",
    "denied_virtualization": "Отказ: вход с виртуальной машины ({virt})",
    "events_gap": "Пропуск номеров {first}–{last}. Создание записей не подтверждено",
}
#: Команды администратора, касающиеся носителя (`admin_<команда>`).
ADMIN_EVENTS = {
    "key_revoked": "отозвал ключ владельца",
    "scope_removed": "снял право назначения",
    "lease_revoked": "прекратил допуск",
    "activation": "выдал код активации",
    "targets": "изменил рабочие места",
    "replace_factor": "начал замену фактора",
    "decision": "изменил решение о праве на ресурс",
    "approve": "сверил назначение",
    "issue": "подтвердил выдачу",
    "recovery": "зарегистрировал выдачу ответа восстановления",
    "unblock": "снял блокировку",
    "media_group": "перенёс носитель в другую группу",
    "dst": "задал пароль ключей ViPNet",
}


class _Fields(dict):
    def __missing__(self, key):
        return "?"


def server_event_text(kind: str, detail) -> str:
    import json

    try:
        fields = _Fields(json.loads(detail) if isinstance(detail, str) else (detail or {}))
    except ValueError:
        fields = _Fields()
    if kind.startswith("admin_"):
        action = ADMIN_EVENTS.get(kind[len("admin_"):], kind[len("admin_"):])
        if kind == "admin_decision" and type(fields.get("allowed")) is bool:
            action = "предоставил право" if fields["allowed"] else "отозвал право"
        if kind == "admin_recovery" and fields.get("pin_action"):
            action = "получил разрешение на обслуживание PIN"
        who = " · ".join(str(fields[k]) for k in ("employee", "resource", "connection") if fields.get(k))
        return f"Администратор {fields.get('admin', '')[:8]} {action}".replace("  ", " ") + (
            " · " + who if who else "")
    template = SERVER_EVENTS.get(kind)
    text = template.format_map(fields) if template else f"{kind} {detail or ''}".strip()
    if fields.get("connection"):
        text += " · " + str(fields["connection"])
    return text


def _when(stamp) -> str:
    import datetime

    try:
        return datetime.datetime.fromtimestamp(int(stamp)).strftime("%d.%m.%Y %H:%M:%S")
    except (TypeError, ValueError, OverflowError, OSError):
        return str(stamp)


def media_events(container, media_id: str) -> list[str]:
    """Журнал сервера об этом носителе словами, новые сверху (Э20).

    События носителя сервер уже расшифровал (`ID: текст`); идентификатор в
    окне самого носителя лишний и отрезается. Записи сервера переводятся
    здесь. Время -- местное, а не секунды Unix.
    """
    api = client(container)
    log = {"server": [], "device": []}
    since = events_since = 0
    while True:
        page = api.log(since, events_since, media=media_id)
        for key in log:
            log[key].extend(page.get(key, []))
        if len(page["server"]) < 500 and len(page["device"]) < 2000:
            break
        if page["server"]:
            since = page["server"][-1]["id"]
        if page["device"]:
            events_since = page["device"][-1]["id"]
    items = []
    for e in log.get("device", []):
        if e.get("media_id") != media_id:
            continue
        text = e["text"]
        if text.startswith(f"{media_id}: "):
            text = text[len(media_id) + 2:]
        if e.get("source") == "device":
            timing = {"delayed": "доставка задержана", "unknown": "время события не подтверждено"}
            suffix = timing.get(e.get("timing"), "")
            text = f"Носитель · {text} · принято {_when(e['received'])}" + (" · " + suffix if suffix else "")
        items.append((int(e.get("t") or e["received"]), text))
    for e in log.get("server", []):
        if e.get("media_id") == media_id:
            items.append((int(e["t"]), server_event_text(e["kind"], e.get("detail"))))
    return [f"{_when(t)}  {text}" for t, text in sorted(items, key=lambda item: -item[0])]


def publish_descriptor(container, endpoints: list[str] | None = None,
                       fallback: list[str] = ()) -> int:
    """Подписывает рабочим ключом и публикует описатель сервера (Э18).

    По умолчанию -- текущий адрес сервера, его отпечаток TLS (снятый с обычной
    проверкой УЦ) и ключ подписи сервера из контейнера: то же, что носитель
    получает при записи. Смена адреса или ключей -- передать новые.
    """
    import base64

    from cryptography.hazmat.primitives import serialization

    from . import org_root

    endpoints = list(endpoints or [container.data.revocation_server_url.rstrip("/")])
    pins = [access_client.fetch_tls_spki(url) for url in endpoints if url.startswith("https://")]
    key = serialization.load_pem_public_key(container.data.revocation_public_key_pem.encode("ascii"))
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    document = org_root.descriptor(container, endpoints, sorted(set(pins)),
                                   [base64.b64encode(raw).decode("ascii")], list(fallback))
    serial = client(container).publish_descriptor(document)
    container.record_event("access_descriptor", "", f"опубликован описатель {serial}")
    return serial


# -- выпуски и группы (Э7) ------------------------------------------------------------
#: Файлы выпуска, которые носитель скачивает (`poa_update.FILES` + сам выпуск).
RELEASE_FILES = ("release.json", "rootfs.squashfs", "rootfs.verity", "vmlinuz", "initrd.img")


class AccessActionError(Exception):
    pass


def _require_redos_release(family: str | None) -> None:
    if family != "redos":
        raise AccessActionError("Поддерживаются только выпуски переносных систем на базе РЕД ОС.")


def overview(container) -> dict:
    return client(container).overview()


def publish_distribution(container, directory: str, dist_id: str, progress=None) -> int:
    """Собранный дистрибутив -- выпуском на сервер. Возвращает номер выпуска.

    Неподписанный выпуск носитель не примет (`poa_update.verify`), поэтому он
    и не публикуется: ошибка здесь дешевле, чем парк, который молча не
    обновляется. Имя дистрибутива на сервере -- линейка выпусков: у неё одно
    семейство, архитектура и разметка, и чужой выпуск в неё не кладётся.
    """
    import json
    import os

    with open(os.path.join(directory, "release.json"), encoding="utf-8") as handle:
        document = json.load(handle)
    if "signer" not in document:
        raise AccessActionError(
            "выпуск не подписан: рабочий ключ контейнера не заверен корнем организации "
            "(Настройки → Ключи), а неподписанный выпуск носитель не примет")
    release = document["release"]
    _require_redos_release(release.get("family"))
    from ..install.access.runtime.poa_trust import EMPLOYEE_PROFILE

    if release.get("employee_profile") != EMPLOYEE_PROFILE:
        raise AccessActionError("Для публикации требуется заново собранный графический выпуск без SSH.")
    api = client(container)
    known = {d["id"]: d for d in api.overview()["distributions"]}
    line = known.get(dist_id)
    if line and (line["family"], line["arch"], line["layout"]) != \
            (release["family"], release["arch"], release["layout"]):
        raise AccessActionError(
            f"{dist_id} -- это {line['family']}/{line['arch']}, разметка {line['layout']}; "
            f"выпуск {release['family']}/{release['arch']} сюда не подходит")
    if line and line["releases"] and release["serial"] <= line["releases"][0]:
        raise AccessActionError(
            f"выпуск {release['serial']} не новее опубликованного {line['releases'][0]}")
    api.distribution(dist_id, release["family"], release["arch"], release["layout"],
                     min_serial=line["min_serial"] if line else 0)
    api.publish_release(dist_id, release["serial"],
                        [os.path.join(directory, name) for name in RELEASE_FILES], progress)
    container.record_event("access_release", "", f"{dist_id}: выпуск {release['serial']}")
    return int(release["serial"])


def set_min_serial(container, dist_id: str, serial: int) -> None:
    """Ниже этого номера сервер отвечает 426: носитель обновляется до входа."""
    api = client(container)
    line = {d["id"]: d for d in api.overview()["distributions"]}.get(dist_id)
    if line is None:
        raise AccessActionError(f"дистрибутива {dist_id} на сервере нет")
    _require_redos_release(line["family"])
    api.distribution(dist_id, line["family"], line["arch"], line["layout"], min_serial=serial)
    container.record_event("access_min_serial", "", f"{dist_id}: не ниже {serial}")


def create_group(container, group_id: str, parent: str) -> None:
    client(container).group(group_id, parent)
    container.record_event("access_group", "", f"группа {group_id} в {parent}")


def assign(container, group_id: str, dist_id: str | None) -> None:
    api = client(container)
    if dist_id:
        line = next((d for d in api.overview()["distributions"] if d["id"] == dist_id), None)
        if line is not None:
            _require_redos_release(line["family"])
    api.assign(group_id, dist_id)
    container.record_event("access_assign", "",
                           f"{group_id}: {dist_id or 'по наследству'}")


def set_vm_policy(container, group_id: str, allow: bool | None) -> None:
    client(container).allow_vm(group_id, allow)
    word = {True: "разрешены", False: "запрещены", None: "по наследству"}[allow]
    container.record_event("access_policy", "", f"{group_id}: ВМ {word}")


def move_media(container, media_id: str, group_id: str) -> None:
    _require_media_service(container, media_id)
    client(container).move_media(media_id, group_id)
    container.record_event("access_group", media_id, f"в группу {group_id}")
