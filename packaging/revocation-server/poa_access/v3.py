"""Обработчики протокола v3. Договор -- `docs/ACCESS-PROTOCOL.md`.

Функции принимают обработчик HTTP (`Handler` из `poa-revocation-server.py`) и
пользуются его атрибутами класса: `store`, `secrets`, `state_dir`, `admins`.
Так v3 добавляется к v2, не переписывая его.

Порядок каждого шага носителя один и тот же: подпись проверяется вне
транзакции (дорого и ничего не меняет), а всё, что меняет состояние, --
nonce, TOTP, звено, сертификаты -- внутри одной транзакции `store.tx()`.
Отказ внутри транзакции не откатывает её: погашенный nonce и счётчик неудач
TOTP должны сохраниться, иначе перебор шёл бы бесплатно.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import secrets
import time
import tempfile

from cryptography.hazmat.primitives.asymmetric import ed25519

from . import assignment, ca, canon, catalog, tlscrypt, totp
from . import authority, event_fields
from .store import ROOT_GROUP, Store

MEDIA_RE = re.compile(r"\A[0-9a-f]{8}(?:-[0-9a-f]{8})?\Z")
NONCE_RE = re.compile(r"\A[0-9a-f]{32}\Z")
NAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
NONCE_TTL = 120
MFA_SECONDS = 8 * 3600
# Испытательный предел включает закрытие клиента, показ последнего кадра
# и погрешность наблюдения. Срок разрешения заканчивается до этого предела.
AUTONOMY_SECONDS = 300
STOP_RESERVE_SECONDS = 4
LEASE_SECONDS = AUTONOMY_SECONDS - STOP_RESERVE_SECONDS
#: Ответ на пробу портала (`GET /v3/probe`); носитель сверяет его побайтно.
PROBE_BODY = b"poa-probe 1\n"
#: Неудач TOTP подряд, после которых носитель блокируется до администратора.
#: Перебор шести цифр онлайн с таким лимитом бессмыслен, а пользователь,
#: ошибившийся десять раз подряд, всё равно звонит администратору.
TOTP_FAIL_LIMIT = 10
BODY_LIMIT = 64 * 1024
ASSIGNMENT_LIMIT = 2 * 1024 * 1024
EVENTS_LIMIT = 256 * 1024
TARGET_TYPES = ("rdp", "vnc")
PORTABLE_FAMILY = "redos"

FORBIDDEN = {"error": "forbidden"}


class Refused(Exception):
    """Отказ шага с кодом и телом ответа; транзакция при этом фиксируется."""

    def __init__(self, code: int, body: dict) -> None:
        super().__init__(body.get("error"))
        self.code, self.body = code, body


# ---------------------------------------------------------------------------
# общее
# ---------------------------------------------------------------------------
def send_json(h, code: int, obj: dict) -> None:
    h._send(code, canon.canonical(obj), content_type="application/json", no_store=True)


def read_body(h, limit: int = BODY_LIMIT) -> bytes:
    raw = (h.headers.get("Content-Length") or "").strip()
    if not raw.isascii() or not raw.isdigit() or not 0 <= int(raw) <= limit:
        raise Refused(400, {"error": "bad_length"})
    return h.rfile.read(int(raw)) if int(raw) else b""


def parse_json(body: bytes) -> dict:
    try:
        obj = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise Refused(400, {"error": "bad_json"}) from None
    if not isinstance(obj, dict):
        raise Refused(400, {"error": "bad_json"})
    return obj


def link_hash(link_b64: str) -> str:
    try:
        raw = canon.unb64(link_b64)
    except (binascii.Error, ValueError, TypeError):
        raise Refused(403, FORBIDDEN) from None
    if len(raw) != 32:
        raise Refused(403, FORBIDDEN)
    return hashlib.sha256(raw).hexdigest()


def new_link() -> tuple[str, str]:
    raw = secrets.token_bytes(32)
    return canon.b64(raw), hashlib.sha256(raw).hexdigest()


def device_key_of(record):
    if record is None or not record["device_key"]:
        return None
    if (record["alg"] or "ed25519") != "ed25519":
        return None  # другие алгоритмы -- вместе с токеном
    try:
        raw = base64.b64decode(record["device_key"], validate=True)
        return ed25519.Ed25519PublicKey.from_public_bytes(raw) if len(raw) == 32 else None
    except (binascii.Error, ValueError):
        return None


def authenticate(h, path: str, limit: int = BODY_LIMIT) -> tuple[str, str, dict]:
    """(носитель, nonce, тело) после проверки подписи. Nonce гасит вызывающий."""
    media = (h.headers.get("X-POA-Media") or "").strip()
    nonce = (h.headers.get("X-POA-Nonce") or "").strip()
    signature = (h.headers.get("X-POA-Signature") or "").strip()
    body = read_body(h, limit)
    if not MEDIA_RE.match(media) or not NONCE_RE.match(nonce):
        raise Refused(403, FORBIDDEN)
    with h.store.tx() as db:
        record = Store.media(db, media)
    key = device_key_of(record)
    if key is None:
        raise Refused(403, FORBIDDEN)
    try:
        key.verify(canon.unb64(signature), canon.device_message("POST", path, media, nonce, body))
    except Exception:
        raise Refused(403, FORBIDDEN) from None
    h.authenticated_device_key = record["device_key"]
    return media, nonce, parse_json(body)


def begin_step(h, db, media: str, nonce: str):
    """Общее начало шага в транзакции: nonce, отзыв, блокировка."""
    if not Store.consume_nonce(db, media, nonce):
        raise Refused(403, FORBIDDEN)
    record = Store.media(db, media)
    if record is None or record["state"] != "ok" or record["device_key"] != h.authenticated_device_key:
        raise Refused(403, FORBIDDEN)
    if record["blocked"]:
        raise Refused(423, {"error": "blocked"})
    if not getattr(h, "legacy_lab", False) or record["assignment_key"]:
        h.employee = _evidence(h, db, record)["employee"]
    else:
        h.employee = media
    return record


def run_step(h, step, *, after_commit=None) -> None:
    """Выполняет шаг в транзакции; отказ фиксирует транзакцию и отвечает."""
    try:
        h.step_events = []
        with h.store.tx() as db:
            try:
                code, body = step(db)
            except Refused as refusal:
                code, body = refusal.code, refusal.body
        for kind, media, detail in h.step_events:
            _audit(h, kind, media, **detail)
        if code == 200 and after_commit is not None:
            body = after_commit(body)
        send_json(h, code, body)
    except Refused as refusal:
        send_json(h, refusal.code, refusal.body)


def signed_grant(h, grant: dict) -> dict:
    if hasattr(h, "employee"):
        grant["employee"] = h.employee
    grant["server_time"] = int(time.time())
    return canon.signed("grant", grant, h.secrets.sign_key)


# ---------------------------------------------------------------------------
# носитель
# ---------------------------------------------------------------------------
def nonce(h) -> None:
    try:
        obj = parse_json(read_body(h))
    except Refused as refusal:
        send_json(h, refusal.code, refusal.body)
        return
    media = obj.get("media")
    if not isinstance(media, str) or not MEDIA_RE.match(media):
        send_json(h, 400, {"error": "bad_media"})
        return
    # Выдаётся и неизвестному носителю: иначе ответ подсказывал бы, какие
    # носители существуют. Ничего, кроме права на одну подпись, nonce не даёт.
    value = secrets.token_hex(16)
    h.store.issue_nonce(media, value, NONCE_TTL)
    send_json(h, 200, {"nonce": value, "ttl": NONCE_TTL})


def _normalized_code(code) -> str:
    if not isinstance(code, str):
        return ""
    return code.replace("-", "").replace(" ", "").upper()


def activation_hash(code: str) -> str:
    return hashlib.sha256(_normalized_code(code).encode("ascii", "replace")).hexdigest()


def activate(h) -> None:
    if not h.secrets.v3_ready:
        send_json(h, 503, {"error": "not_configured"})
        return
    try:
        media, nonce_value, obj = authenticate(h, "/v3/activate")
        challenge = _challenge(obj) if "nonce" in obj else None
    except Refused as refusal:
        send_json(h, refusal.code, refusal.body)
        return

    def step(db):
        begin_step(h, db, media, nonce_value)
        # Учетная запись взята из проверенной выдачи. До выбора места
        # нет ресурса и рабочего подключения, поля запроса здесь не нужны.
        subject = {"employee": h.employee} if h.employee != media else {}
        row = db.execute("SELECT * FROM activations WHERE code_hash = ?",
                         (activation_hash(obj.get("code")),)).fetchone()
        if row is None:
            Store.log(db, "activation_unknown_code", media, **subject)
            raise Refused(403, FORBIDDEN)
        if row["media_id"] != media:
            Store.log(db, "activation_foreign_code", media, **subject)
            raise Refused(403, FORBIDDEN)
        if row["expires"] < time.time():
            Store.log(db, "activation_expired", media, **subject)
            raise Refused(410, {"error": "expired"})
        access = Store.access(db, media)
        if access["activated"] or row["used_by"]:
            Store.log(db, "activation_repeated", media, **subject)
            raise Refused(409, {"error": "already_activated"})
        pending = db.execute("SELECT * FROM pending_factor WHERE media_id=?", (media,)).fetchone()
        if pending and pending["code_hash"] == row["code_hash"]:
            secret = h.secrets.unseal("totp", media, access["totp"]).decode("ascii")
            link = h.secrets.unseal("activation", media, pending["link"]).decode("ascii")
        else:
            secret = totp.new_secret()
            link, link_h = new_link()
            db.execute("UPDATE access SET totp=?,last_step=0,link_c=?,link_p=NULL WHERE media_id=?",
                       (h.secrets.seal("totp", media, secret.encode("ascii")), link_h, media))
            db.execute("INSERT INTO pending_factor VALUES (?,?,?)",
                       (media, row["code_hash"], h.secrets.seal("activation", media, link.encode("ascii"))))
            Store.log(db, "activation", media, **subject)
        grant = {"totp": {"secret": secret, "digits": totp.DIGITS, "period": totp.PERIOD,
                          "algorithm": "SHA1"},
                 "link": link}
        if challenge:
            grant.update(purpose="activation", media=media, nonce=challenge)
        return 200, signed_grant(h, grant)

    run_step(h, step)


def activation_status(h) -> None:
    """Сверка записанного звена без выдачи семени, каталога или нового сеанса."""
    try:
        media, nonce_value, obj = authenticate(h, "/v3/activation/status")
        challenge = _challenge(obj)
        presented = link_hash(obj.get("link"))
    except Refused as refusal:
        send_json(h, refusal.code, refusal.body)
        return

    def step(db):
        begin_step(h, db, media, nonce_value)
        access = Store.access(db, media)
        state = "invalid"
        if presented in (access["link_c"], access["link_p"]):
            if access["activated"]:
                state = "confirmed"
            elif _pending_hash(db, media):
                state = "pending"
        return 200, signed_grant(h, dict(purpose="activation_status", nonce=challenge,
                                        media=media, state=state))

    run_step(h, step)


def _release_info(db, record) -> tuple[dict | None, int]:
    distribution = Store.effective(db, record["group_id"], "distribution")
    if not distribution:
        return None, 0
    dist = db.execute("SELECT min_serial FROM distributions WHERE id = ? AND family = ?",
                      (distribution, PORTABLE_FAMILY)).fetchone()
    if dist is None:
        return None, 0
    latest = Store.latest_release(db, distribution)
    if latest is None or latest["serial"] < dist["min_serial"]:
        # Отсутствие подходящего файла для скачивания не снимает запрет
        # на работу версии ниже утверждённого минимума.
        return None, dist["min_serial"]
    info = {"distribution": distribution, "serial": latest["serial"],
            "min_serial": dist["min_serial"],
            "url": f"/v3/release/{distribution}/{latest['serial']}/",
            "digest": json.loads(latest["files"]).get("release.json"),
            "files": sorted(json.loads(latest["files"]))}
    return info, dist["min_serial"]


def _record_step(h, kind, media, **detail):
    # Ошибка записи в server_log не должна прерывать транзакцию блокировки.
    h.step_events.append((kind, media, detail))


def session(h) -> None:
    if not h.secrets.v3_ready:
        send_json(h, 503, {"error": "not_configured"})
        return
    try:
        media, nonce_value, obj = authenticate(h, "/v3/session")
    except Refused as refusal:
        send_json(h, refusal.code, refusal.body)
        return
    status = obj.get("status") if isinstance(obj.get("status"), dict) else {}

    def step(db):
        record = begin_step(h, db, media, nonce_value)
        access = Store.access(db, media)
        if not access["activated"]:
            _pending(db, media)
        if not access["totp"]:
            raise Refused(403, FORBIDDEN)

        virt = status.get("virt", "none")
        if virt not in ("none", "", None) and Store.effective(db, record["group_id"], "allow_vm") != 1:
            _record_step(h, "denied_virtualization", media, **event_fields.safe_fields({"virt":virt}))
            raise Refused(403, {"error": "virtualization"})

        secret = h.secrets.unseal("totp", media, access["totp"]).decode("ascii")
        step_no = totp.accept(secret, obj.get("totp"), access["last_step"])
        if step_no is None:
            fails = (access["fails"] or 0) + 1
            db.execute("UPDATE access SET fails = ? WHERE media_id = ?", (fails, media))
            _record_step(h, "totp_failed", media, fails=fails)
            if fails >= getattr(h, "totp_fail_limit", TOTP_FAIL_LIMIT):
                db.execute("UPDATE media SET blocked = 1 WHERE media_id = ?", (media,))
                _record_step(h, "blocked_totp_limit", media, **Store.close_session(db, media))
            raise Refused(401, {"error": "totp"})
        db.execute("UPDATE access SET last_step = ?, fails = 0 WHERE media_id = ?", (step_no, media))

        release, min_serial = _release_info(db, record)
        serial = status.get("serial")
        if min_serial and (type(serial) is not int or serial < min_serial):
            _record_step(h, "denied_update_required", media, serial=serial if type(serial) is int else None, min_serial=min_serial)
            raise Refused(426, {"error": "update_required", "release": release})

        presented = link_hash(obj.get("link"))
        if presented == access["link_c"]:
            if access["link_p"]:
                db.execute("INSERT INTO link_history (media_id, h) VALUES (?, ?) ON CONFLICT DO NOTHING",
                           (media, access["link_p"]))
                _record_step(h, "link_anomaly", media)
        elif access["link_p"] and presented == access["link_p"]:
            # Запись удалась, подтверждение потерялось: засчитываем.
            db.execute("INSERT INTO link_history (media_id, h) VALUES (?, ?) ON CONFLICT DO NOTHING",
                       (media, access["link_c"]))
            db.execute("UPDATE access SET link_c = link_p WHERE media_id = ?", (media,))
        elif db.execute("SELECT 1 FROM link_history WHERE media_id = ? AND h = ?",
                        (media, presented)).fetchone():
            db.execute("UPDATE media SET blocked = 1 WHERE media_id = ?", (media,))
            _record_step(h, "clone", media, **Store.close_session(db, media))
            raise Refused(409, {"error": "clone"})
        else:
            raise Refused(403, FORBIDDEN)

        proposal, proposal_h = new_link()
        db.execute("UPDATE access SET link_p = ? WHERE media_id = ?", (proposal_h, media))
        Store.close_session(db, media)
        db.execute("INSERT INTO employee_sessions (media_id, media_counter, mfa_until, status)"
                   " VALUES (?, ?, ?, ?)", (media, record["counter"], int(time.time()) + MFA_SECONDS,
                                            json.dumps(status)))
        db.execute("UPDATE media SET last_seen = ?, version = ?, machine = ? WHERE media_id = ?",
                   (time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()),
                    str(status.get("version", ""))[:32] or None,
                    str(status.get("machine", ""))[:16] or None, media))
        return 200, {"proposal": proposal, "release": release, "server_time": int(time.time())}

    run_step(h, step)


def _targets(db, media: str) -> list[dict]:
    rows = db.execute("SELECT spec FROM targets WHERE media_id = ? ORDER BY target_id",
                      (media,)).fetchall()
    return [json.loads(r["spec"]) for r in rows]


def _setting(db, name):
    row = db.execute("SELECT document FROM service_settings WHERE name=?", (name,)).fetchone()
    return json.loads(row[0]) if row else {}


def _save_setting(db, name, document):
    db.execute("INSERT INTO service_settings(name,document) VALUES (?,?)"
               " ON CONFLICT(name) DO UPDATE SET document=excluded.document",
               (name, canon.canonical(document).decode("utf-8")))


def _vpn_settings(db) -> dict:
    return _setting(db, "vpn")


def _work_catalog(h, db, media, settings):
    """Версия различает и возврат к прежнему содержимому назначения."""
    transport = {"remotes": settings.get("remotes", []), "gateway_name": settings.get("gateway_name", ""),
                 "version": settings.get("version", ""), "ca": hashlib.sha256(h.secrets.ca_cert_pem).hexdigest(),
                 "tls_crypt": hashlib.sha256(h.secrets.tls_crypt_v2_server).hexdigest()}
    record = Store.media(db, media)
    if record["assignment_key"]:
        if not authority.allows(db, record["owner"], "targets", media):
            return [], {}, None
        bundle = _assignment_bundle(db, media)
        if bundle is None:
            return [], {}, None
        try:
            manifest = assignment.verify_manifest(bundle["document"], h.admins[record["owner"]],
                                                  media, record["assignment_key"])
        except (assignment.AssignmentError, KeyError) as exc:
            raise Refused(409, {"error": "assignment_changed"}) from exc
        entries = []
        for item in manifest["entries"]:
            if not _approved(db, media, h.employee, item):
                continue
            entry = {key: item[key] for key in ("id", "name", "version")}
            if "transport" in item:
                entry["transport"] = item["transport"]
                entry["revision"] = assignment.revision(item, {"provider": item["transport"]})
            else:
                entry["revision"] = assignment.revision(item, transport)
            entries.append(entry)
        return entries, {}, bundle
    rows = db.execute("SELECT t.spec, COALESCE(v.version, 1) AS version FROM targets t"
                      " LEFT JOIN target_versions v ON v.media_id = t.media_id"
                      " AND v.target_id = t.target_id WHERE t.media_id = ? ORDER BY t.target_id",
                      (media,)).fetchall()
    entries = []
    profiles = {}
    for row in rows:
        spec = json.loads(row["spec"])
        # Сохранённая конфигурация старого текстового рабочего места.
        if spec.get("type") == "ssh":
            continue
        spec = _valid_target(spec)
        snapshot = {"version": row["version"], "target": spec, "transport": transport}
        revision = hashlib.sha256(canon.canonical(snapshot)).hexdigest()
        entries.append({"id": spec["id"], "name": spec["name"] or spec["host"],
                        "version": row["version"], "revision": revision})
        profiles[spec["id"]] = spec
    return entries, profiles, None


def _catalog_grant(entries, bundle):
    payload = {"targets": entries}
    if bundle is not None:
        try:
            payload["assignment"] = assignment.catalog_document(bundle, {e["id"] for e in entries})
        except (KeyError, TypeError) as exc:
            raise Refused(409, {"error": "assignment_changed"}) from exc
    return payload


def _challenge(obj):
    value = obj.get("nonce")
    if not isinstance(value, str) or not NONCE_RE.fullmatch(value):
        raise Refused(400, {"error": "bad_challenge"})
    return value


def confirm(h) -> None:
    try:
        media, nonce_value, obj = authenticate(h, "/v3/session/confirm")
        challenge = _challenge(obj)
    except Refused as refusal:
        send_json(h, refusal.code, refusal.body)
        return

    def step(db):
        record = begin_step(h, db, media, nonce_value)
        access = Store.access(db, media)
        pending = db.execute("SELECT * FROM employee_sessions WHERE media_id = ?", (media,)).fetchone()
        if not access["link_p"] or link_hash(obj.get("link")) != access["link_p"] or pending is None \
                or pending["session_id"] or pending["media_counter"] != record["counter"] \
                or pending["mfa_until"] <= time.time():
            raise Refused(403, FORBIDDEN)
        targets, _, bundle = _work_catalog(h, db, media, _vpn_settings(db))
        if not access["activated"]:
            code_hash = _pending(db, media)
            Store.log(db, "factor_confirmed", media, employee=h.employee)
            db.execute("UPDATE activations SET used_by=? WHERE code_hash=?", (media, code_hash))
            db.execute("DELETE FROM pending_factor WHERE media_id=?", (media,))
        session_id = secrets.token_hex(16)
        db.execute("INSERT INTO link_history (media_id, h) VALUES (?, ?) ON CONFLICT DO NOTHING",
                   (media, access["link_c"]))
        db.execute("UPDATE access SET link_c = link_p, link_p = NULL, activated = 1"
                   " WHERE media_id = ?", (media,))
        db.execute("UPDATE employee_sessions SET session_id = ? WHERE media_id = ?", (session_id, media))
        Store.log(db, "login_confirmed", media, employee=h.employee)
        return 200, signed_grant(h, {"purpose": "catalog", "nonce": challenge, "media": media,
                                     "session": session_id, "not_after": pending["mfa_until"],
                                     **_catalog_grant(targets, bundle)})

    run_step(h, step)


def _openvpn_for_stand(h, db, media, request, settings):
    """Переходный адаптер прежнего стенда. Выпуск реквизитов вызывается только при выборе."""
    if not h.secrets.lab_vpn_ready or not settings.get("remotes"):
        raise Refused(503, {"error": "not_configured"})
    if not isinstance(request, dict) or request.get("provider") != "openvpn":
        raise Refused(400, {"error": "bad_provider"})
    try:
        public_key = ca.load_client_public_key(request.get("public_key", ""))
    except (TypeError, ValueError, AttributeError):
        raise Refused(400, {"error": "bad_vpn_key"}) from None
    cert, serial, expires = ca.issue_client(h.secrets.ca_key, h.secrets.ca_cert_pem, media, public_key)
    vpn = {"provider": "openvpn", "cert": cert.decode("ascii"), "ca": h.secrets.ca_cert_pem.decode("ascii"),
           "remotes": settings["remotes"], "gateway_name": settings.get("gateway_name", ""),
           "version": settings.get("version", ""),
           "tls_crypt_revision": hashlib.sha256(h.secrets.tls_crypt_v2_server).hexdigest()}
    if h.secrets.tls_crypt_v2_server:
        if not tlscrypt.available():
            raise Refused(503, {"error": "not_configured"})
        vpn["tls_crypt_v2"] = tlscrypt.client_key(h.secrets.tls_crypt_v2_server).decode("ascii")
    db.execute("INSERT INTO certs (serial, media_id, not_after) VALUES (?, ?, ?)",
               (str(serial), media, expires))
    return vpn


def _end_mfa(h, db, media, code, reason):
    impact = Store.close_session(db, media)
    _record_step(h, "lease_denied", media, employee=h.employee, reason=reason, **impact)
    raise Refused(code, {"error": reason})


def _selection(h, action):
    try:
        media, nonce_value, obj = authenticate(h, "/v3/session/" + action)
        challenge = _challenge(obj)
    except Refused as refusal:
        send_json(h, refusal.code, refusal.body)
        return

    def step(db):
        record = begin_step(h, db, media, nonce_value)
        state = db.execute("SELECT * FROM employee_sessions WHERE media_id = ?", (media,)).fetchone()
        if state is None or not state["session_id"] or state["session_id"] != obj.get("session") \
                or record["counter"] != state["media_counter"]:
            raise Refused(403, FORBIDDEN)
        now = int(time.time())
        if now >= state["mfa_until"] or (state["lease_until"] is not None and now >= state["lease_until"]):
            _end_mfa(h, db, media, 401, "session_expired")
        status = json.loads(state["status"])
        if status.get("virt") not in ("none", "", None) and not Store.effective(db, record["group_id"], "allow_vm"):
            _end_mfa(h, db, media, 403, "virtualization")
        _, minimum = _release_info(db, record)
        if minimum and (type(status.get("serial")) is not int or status["serial"] < minimum):
            _end_mfa(h, db, media, 426, "update_required")

        settings = _vpn_settings(db)
        entries, profiles, bundle = _work_catalog(h, db, media, settings)
        by_id = {entry["id"]: entry for entry in entries}
        active = by_id.get(state["target_id"])
        if state["target_id"] and (not active or active["revision"] != state["revision"]):
            _end_mfa(h, db, media, 409, "assignment_changed")
        common = {"purpose": action, "media": media, "session": state["session_id"], "nonce": challenge,
                  **_catalog_grant(entries, bundle)}
        if action == "catalog":
            return 200, signed_grant(h, {**common, "not_after": state["mfa_until"]})
        generation = obj.get("generation")
        if type(generation) is not int or not 1 <= generation <= 2**31 - 1:
            raise Refused(400, {"error": "bad_generation"})
        if action != "select" and (not active or generation != state["generation"]):
            raise Refused(409, {"error": "selection_changed"})
        common["generation"] = generation
        if action == "release":
            common["released"] = state["target_id"]
            Store.close_session(db, media, keep_login=True)
            return 200, common
        chosen_id = obj.get("target_id")
        entry = by_id.get(chosen_id) if isinstance(chosen_id, str) else None
        if entry is None or obj.get("revision") != entry["revision"]:
            raise Refused(409, {"error": "assignment_changed"})
        if action == "select":
            if active or generation <= state["generation"]:
                raise Refused(409, {"error": "selection_changed"})
            if "transport" not in entry:
                common["vpn"] = _openvpn_for_stand(h, db, media, obj.get("vpn"), settings)
            if bundle is None:
                common["target"] = profiles[chosen_id]
            else:
                common["packet"] = bundle["packets"][chosen_id]
        elif state["target_id"] != chosen_id:
            raise Refused(409, {"error": "selection_changed"})
        expires = min(now + LEASE_SECONDS, state["mfa_until"])
        db.execute("UPDATE employee_sessions SET target_id = ?, revision = ?, lease_until = ?, generation = ?"
                   " WHERE media_id = ?", (chosen_id, entry["revision"], expires, generation, media))
        common.update(target_id=chosen_id, revision=entry["revision"], not_after=expires)
        Store.log(db, "lease_" + action, media, resource=chosen_id, generation=generation,
                  employee=h.employee, version=entry["version"],
                  connection=event_fields.connection_id(state["session_id"], generation))
        return 200, signed_grant(h, common)

    def protect(grant):
        from . import resource_lock
        fields = dict(employee=h.employee, resource=grant["released"], generation=grant["generation"])
        result = resource_lock.request(h.state_dir, media=media, **fields)
        try:
            with h.store.tx() as db:
                Store.log(db, "resource_lock", media, result=result,
                          connection=event_fields.connection_id(grant["session"], grant["generation"]), **fields)
        except Exception:
            print("Не записано подтверждение блокировки", flush=True)
        return signed_grant(h, {**grant, "lock": result})

    run_step(h, step, after_commit=protect if action == "release" else None)


def logout(h):
    try:
        media, nonce_value, obj = authenticate(h, "/v3/session/logout")
        challenge = _challenge(obj)
        session_id = obj.get("session")
        if not isinstance(session_id, str) or not re.fullmatch("[a-f0-9]{32}", session_id):
            raise Refused(400, FORBIDDEN)
    except Refused as refusal:
        send_json(h, refusal.code, refusal.body)
        return

    def step(db):
        begin_step(h, db, media, nonce_value)
        deleted = db.execute("DELETE FROM employee_sessions WHERE media_id=? AND session_id=?",
                             (media, session_id)).rowcount
        if deleted:
            Store.revoke_certs_of(db, media)
        return 200, signed_grant(h, dict(purpose="logout", media=media, session=session_id,
                                          nonce=challenge, closed=bool(deleted)))

    def audit(answer):
        if answer["grant"]["closed"]:
            _audit(h, "logout", media, employee=h.employee)
        return answer

    run_step(h, step, after_commit=audit)


def select_target(h):
    _selection(h, "select")


def renew(h):
    _selection(h, "renew")


def release_selection(h):
    _selection(h, "release")


def current_catalog(h):
    _selection(h, "catalog")


def _event_content(h, db, media, item):
    params = event_fields.safe_fields(item.get("p"))
    params.pop("employee", None)
    if h.employee != media:
        params["employee"] = h.employee
    if item["code"] == "L05":
        slot = params.get("n")
        matched = type(slot) is int and 1 <= slot <= 31 and db.execute(
            "SELECT 1 FROM recovery_use WHERE media_id=? AND slot=?", (media, slot)).fetchone()
        params = dict(n=slot, result="confirmed" if matched else "unconfirmed")
        if h.employee != media:
            params["employee"] = h.employee
    when = item.get("t")
    return (item["code"], when if type(when) is int and 0 <= when < 2**63 else None,
            event_fields.verified_boot(item.get("boot")), json.dumps(params, ensure_ascii=False, sort_keys=True))


def events(h) -> None:
    try:
        media, nonce_value, obj = authenticate(h, "/v3/events", limit=EVENTS_LIMIT)
        challenge = _challenge(obj) if "nonce" in obj else None
    except Refused as refusal:
        send_json(h, refusal.code, refusal.body)
        return
    batch = obj.get("events") if isinstance(obj.get("events"), list) else []

    def step(db):
        begin_step(h, db, media, nonce_value)
        access = Store.access(db, media)
        acked = access["events_acked"] or 0
        now = int(time.time())
        if challenge:
            previous = 0
            for event in batch:
                if (not isinstance(event, dict) or type(event.get("seq")) is not int
                        or not previous < event["seq"] < 2**63 or not isinstance(event.get("code"), str)
                        or not re.fullmatch(r"[A-Z][0-9]{2}", event["code"])):
                    raise Refused(400, {"error": "bad_events"})
                previous = event["seq"]
                if previous <= acked:
                    stored = db.execute("SELECT code,t,boot,params FROM device_events"
                                        " WHERE media_id=? AND seq=?", (media, previous)).fetchone()
                    if not stored or tuple(stored[k] for k in ("code", "t", "boot", "params")) != _event_content(h, db, media, event):
                        raise Refused(409, {"error": "event_conflict"})
        good = []
        for item in batch:
            if not isinstance(item, dict):
                continue
            seq, code = item.get("seq"), item.get("code")
            if type(seq) is not int or not acked < seq < 2**63 or not isinstance(code, str) \
                    or not re.fullmatch(r"[A-Z][0-9]{2}", code):
                continue
            good.append(item)
        good.sort(key=lambda e: e["seq"])
        for item in good:
            if item["seq"] <= acked:
                continue
            if item["seq"] > acked + 1:
                Store.log(db, "events_gap", media, first=acked + 1, last=item["seq"] - 1)
            db.execute("INSERT INTO device_events (media_id, seq, code, t, boot, params,"
                       " received) VALUES (?, ?, ?, ?, ?, ?, ?)",
                       (media, item["seq"], *_event_content(h, db, media, item), now))
            acked = item["seq"]
        db.execute("UPDATE access SET events_acked = ? WHERE media_id = ?", (acked, media))
        if challenge:
            return 200, signed_grant(h, dict(purpose="events", nonce=challenge, media=media,
                                              digest=hashlib.sha256(canon.canonical(batch)).hexdigest(),
                                              acked=acked))
        return 200, {"acked": acked}

    run_step(h, step)


# ---------------------------------------------------------------------------
# для шлюза и для всех
# ---------------------------------------------------------------------------
# Повторно используем подпись только для того же списка отозванных
# сертификатов. Отзыв может поступить через другой процесс или реестр.
_crl_cache: dict = {}


def crl(h) -> None:
    if not h.secrets.lab_vpn_ready:
        h._send(503, b"not configured\n")
        return
    key = str(h.store.path)
    cached = _crl_cache.get(key)
    revoked = sorted(h.store.revoked_certs())
    identity = (h.secrets.ca_cert_pem, revoked)
    if cached is None or cached[2] != identity or time.monotonic() - cached[0] > 10:
        cached = (time.monotonic(), ca.crl(h.secrets.ca_key, h.secrets.ca_cert_pem, revoked), identity)
        _crl_cache[key] = cached
    h._send(200, cached[1], content_type="application/x-pem-file", no_store=True)


def descriptor(h) -> None:
    with h.store.tx() as db:
        document = _setting(db, "descriptor")
    if not document:
        h.send_error(404, "no descriptor")
        return
    h._send(200, canon.canonical(document), content_type="application/json", no_store=True)


def release_file(h, rest: str) -> None:
    parts = rest.split("/")
    if len(parts) != 3 or not NAME_RE.match(parts[0]) or not parts[1].isdigit() \
            or not NAME_RE.match(parts[2]):
        h.send_error(404, "no such file")
        return
    distribution, serial, name = parts
    with h.store.tx() as db:
        published = db.execute(
            "SELECT r.files FROM releases r JOIN distributions d ON d.id = r.distribution"
            " WHERE r.distribution = ? AND CAST(r.serial AS TEXT) = ? AND d.family = ?",
            (distribution, serial, PORTABLE_FAMILY),
        ).fetchone()
    if published is None or name not in json.loads(published["files"]):
        h.send_error(404, "no such file")
        return
    path = h.state_dir / "releases" / distribution / serial / name
    if not path.is_file():
        h.send_error(404, "no such file")
        return
    size = path.stat().st_size
    start, end = 0, size - 1
    ranged = (h.headers.get("Range") or "").strip()
    match = re.fullmatch(r"bytes=(\d+)-(\d*)", ranged)
    if match:
        start = int(match.group(1))
        end = int(match.group(2)) if match.group(2) else size - 1
        if start >= size or end < start:
            h.send_response(416)
            h.send_header("Content-Range", f"bytes */{size}")
            h.end_headers()
            return
        end = min(end, size - 1)
    h.send_response(206 if match else 200)
    h.send_header("Content-Type", "application/octet-stream")
    h.send_header("Accept-Ranges", "bytes")
    h.send_header("Content-Length", str(end - start + 1))
    if match:
        h.send_header("Content-Range", f"bytes {start}-{end}/{size}")
    h.end_headers()
    with path.open("rb") as handle:
        handle.seek(start)
        remaining = end - start + 1
        while remaining:
            chunk = handle.read(min(1 << 20, remaining))
            if not chunk:
                break
            h.wfile.write(chunk)
            remaining -= len(chunk)


# ---------------------------------------------------------------------------
# администратор
# ---------------------------------------------------------------------------
def _valid_host(host):
    if not isinstance(host, str) or not host or len(host) > 253 or "%" in host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        label = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
        return all(re.fullmatch(label, part) for part in host.removesuffix(".").split("."))


def _valid_target(spec) -> dict:
    if not isinstance(spec, dict) or "transport" in spec or "openvpn" in spec:
        raise Refused(400, {"error": "bad_target"})
    out = {}
    for key in ("id", "name", "type", "host", "user", "domain", "pin"):
        value = spec.get(key, "")
        if not isinstance(value, str) or len(value) > 4096:
            raise Refused(400, {"error": "bad_target", "field": key})
        out[key] = value
    port = spec.get("port")
    smartcard = spec.get("smartcard", False)
    # Уровень безопасности RDP: NLA по умолчанию; TLS -- для серверов без
    # CredSSP (xrdp на Linux-местах). Учётные данные и тогда идут только
    # внутри TLS с закреплённым сертификатом.
    security = spec.get("security", "nla")
    if security not in ("nla", "tls"):
        raise Refused(400, {"error": "bad_target", "field": "security"})
    out["security"] = security
    if not NAME_RE.match(out["id"]) or out["type"] not in TARGET_TYPES or not _valid_host(out["host"]) \
            or type(port) is not int or not 0 < port < 65536 or not isinstance(smartcard, bool) \
            or not out["pin"] or (out["type"] == "rdp" and not re.fullmatch(r"sha256:[a-f0-9]{64}", out["pin"])):
        raise Refused(400, {"error": "bad_target", "id": out.get("id")})
    out["port"], out["smartcard"] = port, smartcard
    return out


def _require_media(db, media) -> None:
    if not isinstance(media, str) or not MEDIA_RE.match(media) or Store.media(db, media) is None:
        raise Refused(404, {"error": "unknown_media"})


def _require_group(db, group) -> None:
    if not isinstance(group, str) or db.execute("SELECT 1 FROM groups WHERE id = ?",
                                                (group,)).fetchone() is None:
        raise Refused(404, {"error": "unknown_group"})


def _cmd_activation(h, db, obj):
    _require_media(db, obj.get("media"))
    code_hash, expires = obj.get("code_hash"), obj.get("expires")
    if not isinstance(code_hash, str) or not HEX64_RE.match(code_hash) \
            or not isinstance(expires, int) or expires <= time.time():
        raise Refused(400, {"error": "bad_activation"})
    media = obj["media"]
    record = Store.media(db, media)
    if record["state"] != "ok" or record["blocked"]:
        raise Refused(403, FORBIDDEN)
    if record["assignment_key"] or not getattr(h, "legacy_lab", False):
        _evidence(h, db, record)
        if obj.get("verified") is not True:
            raise Refused(403, FORBIDDEN)
    if bool(Store.access(db, media)["activated"]) != (obj["cmd"] == "replace_factor"):
        raise Refused(409, {"error": "factor_state"})
    if db.execute("SELECT 1 FROM activations WHERE code_hash=?", (code_hash,)).fetchone():
        raise Refused(409, {"error": "code_reused"})
    db.execute("UPDATE activations SET expires=0 WHERE media_id=? AND used_by IS NULL", (media,))
    db.execute("INSERT INTO activations (code_hash,media_id,expires,issued_at) VALUES (?,?,?,?)",
               (code_hash, media, expires, int(time.time())))
    db.execute("DELETE FROM pending_factor WHERE media_id=?", (media,))
    db.execute("UPDATE access SET activated=0,totp=NULL,link_c=NULL,link_p=NULL WHERE media_id=?", (media,))
    Store.close_session(db, media)
    return {"expires": expires}


def _pending_hash(db, media):
    row = db.execute("SELECT a.code_hash FROM activations a JOIN pending_factor p"
                     " ON a.code_hash=p.code_hash AND a.media_id=p.media_id"
                     " WHERE a.media_id=? AND a.expires>? AND a.used_by IS NULL",
                     (media, int(time.time()))).fetchone()
    return row[0] if row else None


def _pending(db, media):
    code = _pending_hash(db, media)
    if not code:
        raise Refused(403, FORBIDDEN)
    return code


def _verify_issue(h, record, evidence, signature):
    try:
        if not record["assignment_key"] or record["state"] != "ok" or record["blocked"]:
            raise ValueError
        expected = dict(media=record["media_id"], device=record["device_key"],
                        recipient=record["assignment_key"], employee=evidence["employee"])
        if "release" in evidence and HEX64_RE.fullmatch(evidence["release"]):
            expected["release"] = evidence["release"]
        if evidence != expected or not authority.OBJECT.fullmatch(evidence["employee"]):
            raise ValueError
        h.admins[record["owner"]].verify(canon.unb64(signature), b"issue " + canon.canonical(evidence))
    except Exception:
        raise Refused(403, {"error": "issuance_required"}) from None


def _evidence(h, db, record):
    row = db.execute("SELECT * FROM issuance WHERE media_id=?", (record["media_id"],)).fetchone()
    if not row:
        raise Refused(403, {"error": "issuance_required"})
    data = json.loads(row["evidence"])
    _verify_issue(h, record, data, row["signature"])
    if data["employee"] != row["employee"]:
        raise Refused(403, FORBIDDEN)
    return data


def _cmd_recovery(h, db, obj):
    media, slot, digest = obj["media"], obj.get("slot"), obj.get("request_hash")
    if "pin_action" in obj:
        # Разрешение только на местную операцию с чипом. Слоты LUKS не расходуются.
        if (obj["pin_action"] not in ("unblock", "reset-pin")
                or set(obj) != {"cmd", "counter", "media", "pin_action", "employee", "device"}):
            raise Refused(400, FORBIDDEN)
        evidence = _evidence(h, db, Store.media(db, media))
        if obj["employee"] != evidence["employee"] or obj["device"] != evidence["device"]:
            raise Refused(403, FORBIDDEN)
        return {"authorized": True}
    if type(slot) is not int or not 1 <= slot <= 31 or not isinstance(digest, str) or not HEX64_RE.fullmatch(digest):
        raise Refused(400, FORBIDDEN)
    _evidence(h, db, Store.media(db, media))
    if not db.execute("INSERT INTO recovery_use VALUES (?,?,?) ON CONFLICT DO NOTHING",
                      (media, slot, digest)).rowcount:
        raise Refused(409, {"error": "slot_used"})
    return {}


def _register_missing(h, db, media, obj):
    """Первая регистрация после обрыва между сохранением контейнера и отправкой."""
    if not isinstance(media, str) or not MEDIA_RE.fullmatch(media) or not obj.get("proof"):
        raise Refused(400, FORBIDDEN)
    if Store.media(db, media):
        return
    try:
        evidence = obj["evidence"]
        device, recipient = evidence["device"], evidence["recipient"]
        if assignment.decode(device, 32) == assignment.decode(recipient, 32):
            raise ValueError
    except (ValueError, KeyError, TypeError, assignment.AssignmentError):
        raise Refused(400, FORBIDDEN) from None
    if h.db.put_in_transaction(db, media, h.command_key, "ok", 1, device, recipient) != 201:
        raise Refused(403, FORBIDDEN)


def _cmd_issue(h, db, obj):
    media, data = obj["media"], obj.get("evidence")
    _verify_issue(h, Store.media(db, media), data, obj.get("signature"))
    if not getattr(h, "legacy_lab", False) or obj.get("proof"):
        proof = obj.get("proof")
        if data.get("release") != hashlib.sha256(canon.canonical(proof)).hexdigest():
            raise Refused(403, {"error": "build_not_approved"})
        _approved_release(db, proof, owner=h.command_key)
    old = db.execute("SELECT employee,evidence FROM issuance WHERE media_id=?", (media,)).fetchone()
    if old and (old[0] != data["employee"] or json.loads(old[1]) != data):
        raise Refused(409, {"error": "reissue_required"})
    db.execute("INSERT INTO issuance VALUES (?,?,?,?) ON CONFLICT DO NOTHING",
               (media, data["employee"], json.dumps(data), obj["signature"]))
    return {"registry_counter": Store.media(db, media)["counter"]}


def _pair(h, db, obj):
    employee = _evidence(h, db, Store.media(db, obj["media"]))["employee"]
    resource = obj.get("resource")
    if employee != obj.get("employee") or not isinstance(resource, str) or not assignment.ID.fullmatch(resource):
        raise Refused(403, FORBIDDEN)
    return employee, resource


def _decision_scope(h, db, obj):
    employee, resource = _pair(h, db, obj)
    if type(obj.get("allowed")) is not bool:
        raise Refused(400, FORBIDDEN)
    scope = authority.policy(db, h.command_key)["objects"]
    if "*" not in scope and any(r[0] not in scope for r in db.execute(
            "SELECT media_id FROM issuance WHERE employee=?", (employee,))):
        raise Refused(403, FORBIDDEN)
    return employee, resource


def reserve_denial(h, db, obj):
    """Только временный запрет. Снятие и окончательное решение остаются у decision."""
    media, key = obj["media"], h.command_key
    if not authority.allows(db, key, "decision", media):
        raise Refused(403, FORBIDDEN)
    _require_media(db, media)
    if Store.media(db, media)["owner"] != key:
        raise Refused(403, FORBIDDEN)
    last = db.execute("SELECT counter FROM admin_counters WHERE key_id=?", (key,)).fetchone()
    if last and last[0] >= obj["counter"]:
        raise Refused(409, {"error": "stale_counter"})
    pair = _decision_scope(h, db, obj)
    db.execute("INSERT INTO decision_holds VALUES (?,?) ON CONFLICT DO NOTHING", pair)


def _reserve_before_decision(h, obj):
    for name, pattern in (("media", MEDIA_RE), ("employee", authority.OBJECT), ("resource", assignment.ID)):
        if not isinstance(obj.get(name), str) or not pattern.fullmatch(obj[name]):
            raise Refused(400, FORBIDDEN)
    database = h.store.database
    transaction = h.store.tx()
    if database.history is not None:
        # Подпись команды уже проверена. Сохраняем только типизированные
        # поля запрета и открытый ключ для сверки выдачи после отказа.
        denial = {k: obj[k] for k in ("media", "employee", "resource", "counter")}
        denial["public"] = canon.b64(assignment.raw_public(h.admins[h.command_key]))
        transaction = database.history.transaction(database, denial=denial)
    try:
        with transaction as db:
            reserve_denial(h, db, obj)
    except Refused:
        raise
    except Exception:
        raise Refused(503, {"error": "decision_unknown"}) from None


def _cmd_decision(h, db, obj):
    employee, resource = _decision_scope(h, db, obj)
    if obj["allowed"] and db.execute("SELECT 1 FROM decision_holds WHERE employee=? AND resource=?",
                                    (employee, resource)).fetchone():
        raise Refused(409, {"error": "revocation_pending"})
    db.execute("INSERT INTO decisions VALUES (?,?,?,1) ON CONFLICT(employee,resource) DO UPDATE"
               " SET allowed=excluded.allowed,revision=decisions.revision+1 WHERE decisions.allowed<>excluded.allowed",
               (employee, resource, int(obj["allowed"])))
    if not obj["allowed"]:
        db.execute("DELETE FROM decision_holds WHERE employee=? AND resource=?", (employee, resource))
        rows = db.execute("SELECT media_id FROM employee_sessions WHERE target_id=? AND media_id IN"
                          " (SELECT media_id FROM issuance WHERE employee=?)", (resource, employee))
        for row in rows:
            h.impacts[row[0]] = Store.close_session(db, row[0])
    row = db.execute("SELECT revision FROM decisions WHERE employee=? AND resource=?", (employee, resource)).fetchone()
    return {"revision": row[0]}


def _cmd_approve(h, db, obj):
    employee, resource = _pair(h, db, obj)
    bundle = _assignment_bundle(db, obj["media"])
    decision = db.execute("SELECT revision FROM decisions WHERE employee=? AND resource=? AND allowed=1",
                          (employee, resource)).fetchone()
    if not decision or decision[0] != obj.get("decision") or not bundle or not any(
            e["id"] == resource and e["version"] == obj.get("version")
            for e in bundle["document"]["manifest"]["entries"]):
        raise Refused(409, {"error": "assignment_changed"})
    db.execute("INSERT INTO approvals VALUES (?,?,?,?) ON CONFLICT(media_id,resource) DO UPDATE SET"
               " version=excluded.version,decision=excluded.decision",
               (obj["media"], resource, obj["version"], decision[0]))
    return {}


def _approved(db, media, employee, entry):
    if db.execute("SELECT 1 FROM decision_holds WHERE employee=? AND resource=?",
                  (employee, entry["id"])).fetchone():
        return False
    return db.execute("SELECT 1 FROM approvals a JOIN decisions d ON d.resource=a.resource"
                      " AND d.revision=a.decision WHERE a.media_id=? AND d.employee=? AND a.resource=?"
                      " AND a.version=? AND d.allowed=1", (media, employee, entry["id"], entry["version"])).fetchone()


def _assignment_bundle(db, media):
    row = db.execute("SELECT bundle FROM work_assignments WHERE media_id = ?", (media,)).fetchone()
    return json.loads(row["bundle"]) if row else None


def _set_assignment(h, db, obj, record):
    media = obj["media"]
    previous, bundle = obj.get("previous"), obj.get("assignment")
    if "targets" in obj or type(previous) is not int:
        raise Refused(400, {"error": "bad_assignment"})
    try:
        manifest = assignment.verify_bundle(bundle, h.admins[record["owner"]], media, record["assignment_key"])
    except assignment.AssignmentError as exc:
        raise Refused(400, {"error": "bad_assignment"}) from exc
    _evidence(h, db, record)
    if any("admin" in packet for packet in bundle["packets"].values()):
        raise Refused(400, {"error": "bad_assignment"})
    stored = _assignment_bundle(db, media)
    old_manifest = stored["document"]["manifest"] if stored else {"version": 0, "entries": []}
    if previous != old_manifest["version"] or manifest["version"] != previous + 1:
        raise Refused(409, {"error": "assignment_changed"})
    old_entries = {entry["id"]: entry for entry in old_manifest["entries"]}
    if any(entry["version"] != manifest["version"] and entry != old_entries.get(entry["id"])
           for entry in manifest["entries"]):
        raise Refused(409, {"error": "assignment_changed"})
    db.execute("INSERT INTO work_assignments (media_id, version, bundle) VALUES (?, ?, ?)"
               " ON CONFLICT(media_id) DO UPDATE SET version = excluded.version, bundle = excluded.bundle",
               (media, manifest["version"], canon.canonical(bundle).decode("utf-8")))
    db.execute("DELETE FROM targets WHERE media_id = ?", (media,))
    return {"count": len(manifest["entries"])}


def _cmd_targets(h, db, obj):
    record = Store.media(db, obj["media"])
    if record["assignment_key"]:
        return _set_assignment(h, db, obj, record)
    if not getattr(h, "legacy_lab", False) or "assignment" in obj:
        raise Refused(400, {"error": "bad_assignment"})
    targets = obj.get("targets")
    if not isinstance(targets, list) or len(targets) > 64:
        raise Refused(400, {"error": "bad_targets"})
    specs = [_valid_target(t) for t in targets]
    old = {t["id"]: t for t in _targets(db, obj["media"])}
    new = {t["id"]: t for t in specs}
    if len(new) != len(specs):
        raise Refused(400, {"error": "duplicate_target"})
    for target_id in old.keys() | new.keys():
        if old.get(target_id) == new.get(target_id):
            continue
        db.execute("INSERT INTO target_versions (media_id, target_id, version) VALUES (?, ?, ?)"
                   " ON CONFLICT(media_id, target_id) DO UPDATE SET version = target_versions.version + 1",
                   (obj["media"], target_id, 2 if target_id in old else 1))
    db.execute("DELETE FROM targets WHERE media_id = ?", (obj["media"],))
    for spec in specs:
        db.execute("INSERT INTO targets (media_id, target_id, spec) VALUES (?, ?, ?)",
                   (obj["media"], spec["id"], json.dumps(spec, ensure_ascii=False, sort_keys=True)))
    return {"count": len(specs)}


def _cmd_get_targets(h, db, obj):
    if Store.media(db, obj["media"])["assignment_key"]:
        evidence = _evidence(h, db, Store.media(db, obj["media"]))
        signature = db.execute("SELECT signature FROM issuance WHERE media_id=?", (obj["media"],)).fetchone()[0]
        return {"assignment": _assignment_bundle(db, obj["media"]), "evidence": evidence, "signature": signature}
    if not getattr(h, "legacy_lab", False):
        raise Refused(403, {"error": "reissue_required"})
    return {"targets": [target for target in _targets(db, obj["media"]) if target.get("type") in TARGET_TYPES]}


def _cmd_unblock(h, db, obj):
    _require_media(db, obj.get("media"))
    db.execute("UPDATE media SET blocked = 0 WHERE media_id = ?", (obj["media"],))
    db.execute("UPDATE access SET fails = 0 WHERE media_id = ?", (obj["media"],))
    Store.close_session(db, obj["media"])
    return {}


def _cmd_group(h, db, obj):
    group, parent = obj.get("id"), obj.get("parent", ROOT_GROUP)
    if not isinstance(group, str) or not NAME_RE.match(group) or group == ROOT_GROUP:
        raise Refused(400, {"error": "bad_group"})
    _require_group(db, parent)
    ancestor, seen = parent, set()
    while ancestor and ancestor not in seen:
        if ancestor == group:
            raise Refused(409, {"error": "cycle"})
        seen.add(ancestor)
        row = db.execute("SELECT parent FROM groups WHERE id = ?", (ancestor,)).fetchone()
        ancestor = row["parent"] if row else None
    db.execute("INSERT INTO groups (id, parent) VALUES (?, ?)"
               " ON CONFLICT(id) DO UPDATE SET parent = excluded.parent", (group, parent))
    return {}


def _cmd_media_group(h, db, obj):
    _require_media(db, obj.get("media"))
    _require_group(db, obj.get("group"))
    db.execute("UPDATE media SET group_id = ? WHERE media_id = ?", (obj["group"], obj["media"]))
    return {}


def _require_portable_distribution(db, distribution):
    if not isinstance(distribution, str) or not NAME_RE.match(distribution):
        raise Refused(404, {"error": "unknown_distribution"})
    row = db.execute("SELECT family FROM distributions WHERE id = ?", (distribution,)).fetchone()
    if row is None:
        raise Refused(404, {"error": "unknown_distribution"})
    if row["family"] != PORTABLE_FAMILY:
        raise Refused(409, {"error": "unsupported_distribution"})


def _cmd_assign(h, db, obj):
    _require_group(db, obj.get("group"))
    distribution = obj.get("distribution")
    if distribution is not None:
        _require_portable_distribution(db, distribution)
    db.execute("UPDATE groups SET distribution = ? WHERE id = ?", (distribution, obj["group"]))
    return {}


def _cmd_policy(h, db, obj):
    _require_group(db, obj.get("group"))
    allow_vm = obj.get("allow_vm")
    if allow_vm not in (True, False, None):
        raise Refused(400, {"error": "bad_policy"})
    db.execute("UPDATE groups SET allow_vm = ? WHERE id = ?",
               (None if allow_vm is None else int(allow_vm), obj["group"]))
    return {}


def _cmd_distribution(h, db, obj):
    dist = obj.get("id")
    family, arch, layout = obj.get("family"), obj.get("arch"), obj.get("layout")
    min_serial = obj.get("min_serial", 0)
    if not isinstance(dist, str) or not NAME_RE.match(dist) or family != PORTABLE_FAMILY \
            or not isinstance(arch, str) or not NAME_RE.match(arch) or not isinstance(layout, int) \
            or not isinstance(min_serial, int) or min_serial < 0:
        raise Refused(400, {"error": "bad_distribution"})
    updated = db.execute("INSERT INTO distributions (id, family, arch, layout, min_serial) VALUES (?, ?, ?, ?, ?)"
                         " ON CONFLICT(id) DO UPDATE SET arch = excluded.arch, layout = excluded.layout,"
                         " min_serial = excluded.min_serial WHERE distributions.family = excluded.family",
                         (dist, family, arch, layout, min_serial))
    # Старые файлы нельзя снова опубликовать переименованием семейства линейки.
    if updated.rowcount == 0:
        raise Refused(409, {"error": "unsupported_distribution"})
    return {}


def _cmd_release(h, db, obj):
    dist, serial, files = obj.get("distribution"), obj.get("serial"), obj.get("files")
    _require_portable_distribution(db, dist)
    if not isinstance(serial, int) or serial <= 0 or not isinstance(files, dict) or not files:
        raise Refused(400, {"error": "bad_release"})
    directory = h.state_dir / "releases" / dist / str(serial)
    for name, digest in files.items():
        if not NAME_RE.match(name) or not isinstance(digest, str) or not HEX64_RE.match(digest):
            raise Refused(400, {"error": "bad_release"})
        path = directory / name
        if not path.is_file() or _file_sha256(path) != digest:
            raise Refused(409, {"error": "file_missing_or_differs", "file": name})
    if not getattr(h, "legacy_lab", False):
        proof = _published_proof(directory, files.get("release.json"))
        _approved_release(db, proof, owner=h.command_key, serial=serial)
        for part in ("image", "verity", "kernel", "initrd"):
            entry = proof["release"].get(part)
            if (not isinstance(entry, dict) or not isinstance(entry.get("file"), str)
                    or not entry.get("sha256") or files.get(entry["file"]) != entry["sha256"]):
                raise Refused(403, {"error": "build_not_approved"})
    latest = Store.latest_release(db, dist)
    if latest is not None and serial <= latest["serial"]:
        raise Refused(409, {"error": "stale_serial"})
    db.execute("INSERT INTO releases (distribution, serial, files, published_at) VALUES (?, ?, ?, ?)",
               (dist, serial, json.dumps(files, sort_keys=True), int(time.time())))
    return {}


def _cmd_vpn(h, db, obj):
    remotes = obj.get("remotes")
    if not isinstance(remotes, list) or not remotes or len(remotes) > 16:
        raise Refused(400, {"error": "bad_vpn"})
    clean = []
    for r in remotes:
        if not isinstance(r, dict) or not _valid_host(r.get("host")) or type(r.get("port")) is not int \
                or not 0 < r["port"] < 65536 or r.get("proto") not in ("udp", "tcp"):
            raise Refused(400, {"error": "bad_vpn"})
        clean.append({"host": r["host"], "port": r["port"], "proto": r["proto"]})
    name = obj.get("gateway_name", "")
    if not isinstance(name, str) or (name and not _valid_host(name)):
        raise Refused(400, {"error": "bad_vpn"})
    previous = _vpn_settings(db)
    if previous.get("remotes") == clean and previous.get("gateway_name") == name:
        return {}
    settings = {"remotes": clean, "gateway_name": name, "version": secrets.token_hex(16)}
    _save_setting(db, "vpn", settings)
    return {}


def _cmd_dst(h, db, obj):
    _require_media(db, obj.get("media"))
    if not h.secrets.v3_ready:
        raise Refused(503, {"error": "not_configured"})
    password = obj.get("password")
    if not isinstance(password, str) or not password or len(password) > 256:
        raise Refused(400, {"error": "bad_password"})
    Store.access(db, obj["media"])
    db.execute("UPDATE access SET dst = ? WHERE media_id = ?",
               (h.secrets.seal("dst", obj["media"], password.encode("utf-8")), obj["media"]))
    return {}


def _cmd_descriptor(h, db, obj):
    """Публикует описатель. Сервер его не проверяет -- корня организации он не
    знает; проверяет носитель. Сервер лишь раздаёт."""
    document = obj.get("document")
    if not isinstance(document, dict) or not isinstance(document.get("descriptor"), dict):
        raise Refused(400, {"error": "bad_descriptor"})
    serial = document["descriptor"].get("serial")
    if type(serial) is not int or not 0 < serial < 2**63:
        raise Refused(400, {"error": "bad_descriptor"})
    current = _setting(db, "descriptor")
    if current and current["descriptor"]["serial"] >= serial and current != document:
        raise Refused(409, {"error": "stale_serial"})
    _save_setting(db, "descriptor", document)
    return {"serial": serial}


def _cmd_vault(h, db, obj):
    # Адресат определяется только проверенной подписью запроса.
    fields = {"cmd", "counter"} if obj["cmd"] == "vault_read" else {"cmd", "counter", "previous", "envelope"}
    if set(obj) != fields:
        raise Refused(400, FORBIDDEN)
    row = db.execute("SELECT * FROM vaults WHERE key_id=?", (h.command_key,)).fetchone()
    version = row["version"] if row else 0
    if obj["cmd"] == "vault_read":
        return {"version": version, "envelope": row["envelope"] if row else ""}
    text = obj.get("envelope")
    try:
        envelope = json.loads(text)
        if set(envelope) != {"format", "version", "cipher", "kdf", "nonce", "ciphertext"} or (
                envelope["cipher"] != "AES-256-GCM" or len(canon.unb64(envelope["nonce"])) != 12
                or len(canon.unb64(envelope["ciphertext"])) < 16):
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise Refused(400, {"error": "bad_envelope"}) from None
    digest = hashlib.sha256(text.encode()).hexdigest()
    if type(obj.get("previous")) is not int:
        raise Refused(400, FORBIDDEN)
    if obj.get("previous") != version:
        if row and row["digest"] == digest and obj.get("previous") == version-1:
            return {"version": version}
        raise Refused(409, {"error": "concurrent_change"})
    saved = db.execute("INSERT INTO vaults VALUES (?,?,?,?) ON CONFLICT(key_id) DO UPDATE SET"
                       " version=excluded.version,envelope=excluded.envelope,digest=excluded.digest"
                       " WHERE vaults.version=?",
                       (h.command_key, version+1, text, digest, version))
    if not saved.rowcount:
        raise Refused(409, {"error": "concurrent_change"})
    return {"version": version+1}


def _check_update(h, db, record, obj, *, addressed):
    if record["state"] != "ok" or record["blocked"]:
        raise Refused(403, FORBIDDEN)
    info, minimum = _release_info(db, record)
    if (not info or info["serial"] < minimum or type(obj.get("serial")) is not int
            or info["serial"] != obj["serial"] or not info["digest"]
            or info["digest"] != obj.get("digest")
            or (addressed and info["distribution"] != obj.get("distribution"))):
        raise Refused(403, {"error": "release_not_assigned"})
    if not getattr(h, "legacy_lab", False):
        directory = h.state_dir / "releases" / info["distribution"] / str(info["serial"])
        _approved_release(db, _published_proof(directory, info["digest"]), serial=info["serial"])
    return info


def _cmd_update_allowed(h, db, obj):
    info = _check_update(h, db, Store.media(db, obj["media"]), obj, addressed=False)
    return {"serial": info["serial"]}


def authorize_update(h):
    """Проверка действует и при обязательном обновлении до входа сотрудника."""
    try:
        media, nonce, obj = authenticate(h, "/v3/update/authorize")
        challenge = _challenge(obj)
    except Refused as refusal:
        send_json(h, refusal.code, refusal.body)
        return

    def step(db):
        record = begin_step(h, db, media, nonce)
        info = _check_update(h, db, record, obj, addressed=True)
        return 200, signed_grant(h, dict(purpose="update", nonce=challenge, media=media,
                                         distribution=info["distribution"], serial=info["serial"],
                                         digest=info["digest"]))

    run_step(h, step)


def _cmd_retire(h, db, obj):
    signers = obj.get("signers")
    if not isinstance(signers, list) or not signers or len(signers) > 256:
        raise Refused(400, FORBIDDEN)
    affected = set()
    for signer in signers:
        if not isinstance(signer, str) or not re.fullmatch(r"[A-Za-z0-9+/]{43}=", signer):
            raise Refused(400, FORBIDDEN)
        db.execute("INSERT INTO retired_signers VALUES (?) ON CONFLICT DO NOTHING", (signer,))
        for row in db.execute("SELECT key_id FROM release_keys WHERE signer=?", (signer,)):
            if authority.policy(db, row[0]):
                h.impacts.update(authority.configure(db, row[0], [], [], [], True))
            affected.add(row[0])
    return {"affected": sorted(affected)}


def _cmd_get_permissions(h, db, obj):
    key = obj.get("key")
    if not isinstance(key, str) or not authority.KEY.fullmatch(key):
        raise Refused(404, {"error":"unknown_key"})
    row = db.execute("SELECT revoked,policy FROM permissions WHERE key_id=?", (key,)).fetchone()
    if key not in h.admins and not (row and json.loads(row["policy"]).get("login_public")):
        raise Refused(404, {"error":"unknown_key"})
    signers = [r[0] for r in db.execute("SELECT signer FROM release_keys WHERE key_id=?", (key,))]
    revoked = bool(row and row["revoked"])
    old = json.loads(row["policy"]) if revoked else {}
    previous = {k: old[k] for k in ("roles", "objects", "read", "builds") if k in old}
    return dict(rights=authority.policy(db, key), revoked=revoked, previous=previous, signers=signers)


def _release_authority(db, owner, signer, checksum):
    if (not isinstance(signer, str) or not db.execute(
            "SELECT 1 FROM release_keys WHERE key_id=? AND signer=?"
            " AND NOT EXISTS (SELECT 1 FROM retired_signers WHERE signer=?)",
            (owner, signer, signer)).fetchone()):
        raise Refused(403, {"error": "release_key_not_authorized"})
    if checksum not in authority.policy(db, owner).get("builds", []):
        raise Refused(403, {"error": "build_not_approved"})


def _cmd_prepare_release(h, db, obj):
    checksum = obj.get("build")
    _release_authority(db, h.command_key, obj.get("signer"), checksum)
    return {"authorized": True, "build": checksum}


def _approved_release(db, proof, *, owner=None, serial=None):
    try:
        # Публичный ключ закреплён главным администратором независимо от
        # сертификата. Цепочку корня дополнительно проверяют обе стороны.
        payload = proof["release"]
        signer = proof["signer"]["cert"]["key"]
        ed25519.Ed25519PublicKey.from_public_bytes(canon.unb64(signer)).verify(
            canon.unb64(proof["signature"]), canon.canonical(payload))
        if (payload["kind"] != "poa-release" or payload["family"] != PORTABLE_FAMILY
                or type(payload["serial"]) is not int or (serial is not None and payload["serial"] != serial)
                or not isinstance(payload["inputs"], dict) or payload["inputs"]["format"] != 1
                or not isinstance(signer, str) or not re.fullmatch(r"[A-Za-z0-9+/]{43}=", signer)):
            raise ValueError
        checksum = hashlib.sha256(canon.canonical(payload["inputs"])).hexdigest()
    except Exception:
        raise Refused(403, {"error": "build_not_approved"}) from None
    if owner is not None:
        _release_authority(db, owner, signer, checksum)
        return
    for row in db.execute("SELECT key_id FROM release_keys WHERE signer=?", (signer,)):
        if authority.allows(db, row[0], "release") and checksum in authority.policy(db, row[0]).get("builds", []):
            _release_authority(db, row[0], signer, checksum)
            return
    raise Refused(403, {"error": "build_not_approved"})


def _published_proof(directory, digest):
    try:
        with (directory / "release.json").open("rb") as stream:
            raw = stream.read(BODY_LIMIT + 1)
        if len(raw) > BODY_LIMIT or hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError
        return json.loads(raw)
    except (OSError, ValueError):
        raise Refused(403, {"error": "build_not_approved"}) from None


def _cmd_registry_result(h, db, obj):
    media, number, digest = obj["media"], obj.get("number"), obj.get("digest")
    if (type(number) is not int or not 0 <= number < 10**18 or not isinstance(digest, str)
            or not HEX64_RE.fullmatch(digest)):
        raise Refused(400, FORBIDDEN)
    row = db.execute("SELECT digest,result FROM receipts WHERE key_id=? AND counter=?",
                     (authority.registry_receipt_key(h.command_key, media), number)).fetchone()
    if (not row or row["digest"] != digest or row["result"] not in ("201", "204")
            or Store.media(db, media)["counter"] != number):
        raise Refused(409, {"error": "unknown_result"})
    return {"status": int(row["result"]), "digest": digest, "number": number}


def _cmd_read_device(h, db, obj):
    _require_media(db, obj.get("media"))
    return {"authorized": True}


def _cmd_decision_status(h, db, obj):
    pair = _pair(h, db, obj)
    result = db.execute("SELECT revision FROM decisions WHERE employee=? AND resource=? AND allowed=1"
                        " AND NOT EXISTS (SELECT 1 FROM decision_holds WHERE employee=? AND resource=?)",
                        (*pair, *pair)).fetchone()
    if not result:
        raise Refused(409, {"error":"no_decision"})
    return {"revision": result[0]}


def _cmd_permissions(h, db, obj):
    try:
        if "login_public" in obj:
            key = obj.get("key")
            if (not isinstance(key, str) or key in h.admins
                    or set(obj) != {"cmd", "counter", "key", "login_public"}):
                raise ValueError
            authority.register_login(db, key, obj["login_public"])
            return {"key": key}
        signer = obj.get("signer")
        if signer is not None:
            if (not isinstance(signer, str) or not re.fullmatch(r"[A-Za-z0-9+/]{43}=", signer)
                    or db.execute("SELECT 1 FROM retired_signers WHERE signer=?", (signer,)).fetchone()):
                raise ValueError
            db.execute("INSERT INTO release_keys VALUES (?,?) ON CONFLICT DO NOTHING", (signer, obj.get("key")))
        h.impacts.update(authority.configure(
            db, obj.get("key"), obj.get("roles", []), obj.get("objects", []),
            obj.get("read", []), obj.get("revoke", False), builds=obj.get("builds")))
    except ValueError:
        raise Refused(400, {"error": "bad_policy"}) from None
    return {}


def _cmd_log(h, db, obj):
    since, events_since = obj.get("since", 0), obj.get("events_since", 0)
    if any(type(n) is not int or not 0 <= n < 2**63 for n in (since, events_since)):
        raise Refused(400, {"error": "bad_since"})
    scope = authority.policy(db, h.command_key)["read"]
    media = obj.get("media")
    if media is not None:
        scope = [media]
    condition = "media_id IN (SELECT media_id FROM media)"
    params = ()
    if "*" not in scope:
        condition += " AND media_id IN (" + ",".join("?" for _ in scope) + ")"
        params = tuple(scope)
    rows = db.execute(f"SELECT * FROM server_log WHERE id > ? AND {condition} ORDER BY id LIMIT 500",
                      (since, *params)).fetchall()
    events_rows = db.execute("SELECT * FROM device_events WHERE id > ?"
                             f" AND {condition} ORDER BY id LIMIT 2000", (events_since, *params)).fetchall()
    device = []
    for row in events_rows:
        record = dict(row)
        try:
            params = event_fields.safe_fields(json.loads(record["params"] or "{}"))
        except ValueError:
            params = {}
        record["params"] = json.dumps(params, sort_keys=True)
        record["boot"] = event_fields.verified_boot(record["boot"])
        record["source"] = "device"
        record["timing"] = ("unknown" if not record["t"] or record["t"] > record["received"] else
                            "delayed" if record["received"] - record["t"] > 60 else "received")
        record["text"] = catalog.describe(record["media_id"], record["code"], params)
        device.append(record)
    server = []
    for row in rows:
        item = dict(row)
        if item["kind"] == "activation_foreign_code":
            item["detail"] = None
        item.update(source="service", received=item["t"])
        server.append(item)
    return {"server": server, "device": device}


def _cmd_overview(h, db, obj):
    """Всё, что окно «Выпуски и группы» показывает, -- одним ответом: группы с
    действующим (унаследованным) назначением, дистрибутивы с выпусками и то,
    в какой группе каждый носитель."""
    groups = []
    for row in db.execute("SELECT * FROM groups ORDER BY id").fetchall():
        groups.append({"id": row["id"], "parent": row["parent"],
                       "distribution": row["distribution"],
                       "allow_vm": None if row["allow_vm"] is None else bool(row["allow_vm"]),
                       "effective": Store.effective(db, row["id"], "distribution"),
                       "effective_vm": bool(Store.effective(db, row["id"], "allow_vm") or 0)})
    distributions = []
    for row in db.execute("SELECT * FROM distributions ORDER BY id").fetchall():
        releases = [r["serial"] for r in db.execute(
            "SELECT serial FROM releases WHERE distribution = ? ORDER BY serial DESC LIMIT 20",
            (row["id"],)).fetchall()]
        distributions.append({**dict(row), "releases": releases})
    media = [{"media_id": r["media_id"], "group": r["group_id"] or ROOT_GROUP}
             for r in db.execute("SELECT media_id, group_id FROM media ORDER BY media_id").fetchall()]
    scope = authority.policy(db, h.command_key)["objects"]
    if "*" not in scope:
        media = [row for row in media if row["media_id"] in scope]
        groups, distributions = [], []
    return {"groups": groups, "distributions": distributions, "media": media}


COMMANDS = {
    "registry_result": _cmd_registry_result,
    "get_permissions": _cmd_get_permissions, "prepare_release": _cmd_prepare_release,
    "decision_status": _cmd_decision_status, "read_device": _cmd_read_device,
    "update_allowed": _cmd_update_allowed, "retire_signers": _cmd_retire,
    "vault_read": _cmd_vault, "vault_save": _cmd_vault,
    "recovery": _cmd_recovery, "permissions": _cmd_permissions, "issue": _cmd_issue, "decision": _cmd_decision,
    "approve": _cmd_approve, "replace_factor": _cmd_activation,
    "overview": _cmd_overview,
    "activation": _cmd_activation, "targets": _cmd_targets, "unblock": _cmd_unblock,
    "group": _cmd_group, "media_group": _cmd_media_group, "assign": _cmd_assign,
    "policy": _cmd_policy, "distribution": _cmd_distribution, "release": _cmd_release,
    "vpn": _cmd_vpn, "dst": _cmd_dst, "log": _cmd_log, "get_targets": _cmd_get_targets,
    "descriptor": _cmd_descriptor,
}
#: Команды, которые только читают: им не нужен счётчик (повтор безвреден).
MEDIA_ACTIONS = {"registry_result", "decision_status", "update_allowed", "recovery", "issue", "decision", "approve", "replace_factor", "activation", "targets", "get_targets", "unblock", "media_group", "dst"}
READ_ONLY = {"registry_result", "prepare_release", "decision_status", "read_device", "get_permissions", "update_allowed", "log", "get_targets", "overview"}


def _audit(h, kind, media, **fields):
    # Сбой учёта не отменяет уже подтверждённое решение.
    try:
        with h.store.tx() as db:
            if media and not fields.get("employee"):
                row = db.execute("SELECT employee FROM issuance WHERE media_id=?", (media,)).fetchone()
                if row:
                    fields["employee"] = row[0]
            Store.log(db, kind, media, **fields)
    except Exception:
        print("Не удалось записать событие службы", flush=True)


def _audit_impacts(h, actor):
    """Каждая запись доступна только в области соответствующего носителя."""
    try:
        with h.store.tx() as db:
            for media, detail in h.impacts.items():
                identity = db.execute("SELECT employee FROM issuance WHERE media_id=?", (media,)).fetchone()
                if identity:
                    detail["employee"] = identity[0]
                kind = "admin_lease_revoked"
                if "permanent" in detail:
                    kind = "admin_key_revoked" if detail.pop("permanent") else "admin_scope_removed"
                Store.log(db, kind, media, admin=actor, **detail)
    except Exception:
        print("Не удалось записать область отзыва", flush=True)


def admin_command(h, name: str) -> None:
    command = COMMANDS.get(name) if name != "result" else True
    if command is None:
        h.send_error(404, "unknown command")
        return
    try:
        body = read_body(h, ASSIGNMENT_LIMIT if name in ("targets", "vault_save", "result") else BODY_LIMIT)
    except Refused as refusal:
        send_json(h, refusal.code, refusal.body)
        return
    key_id = h._admin_signed(body)
    if key_id is None:
        send_json(h, 403, FORBIDDEN)
        return
    try:
        obj = parse_json(body)
        h.command_key = key_id
        h.impacts = {}
        lookup = name == "result"
        if lookup:
            obj = obj.get("request")
            if not isinstance(obj, dict) or not isinstance(obj.get("cmd"), str):
                raise Refused(400, {"error": "bad_command"})
            name = obj["cmd"]
        if obj.get("cmd") != name or type(obj.get("counter")) is not int or not 0 < obj["counter"] < 2**63:
            raise Refused(400, {"error": "bad_command"})
        if not lookup and name == "decision" and obj.get("allowed") is False:
            _reserve_before_decision(h, obj)
        with h.store.tx() as db:
            media = obj.get("media")
            if name not in COMMANDS or (media is not None and not isinstance(media, str)):
                raise Refused(400, {"error": "bad_command"})
            if not authority.allows(db, key_id, name, media if name in MEDIA_ACTIONS or name in ("log", "read_device") else None):
                raise Refused(403, FORBIDDEN)
            if name in MEDIA_ACTIONS:
                if name == "issue" and not lookup and obj.get("register") is True:
                    _register_missing(h, db, media, obj)
                media = obj.get("media")
                _require_media(db, media)
                if Store.media(db, media)["owner"] != key_id:
                    raise Refused(403, FORBIDDEN)
            if name in ("decision_status", "activation", "replace_factor", "issue", "recovery", "targets", "get_targets",
                        "approve", "decision") and Store.media(db, media)["state"] != "ok":
                raise Refused(403, FORBIDDEN)
            digest = hashlib.sha256(canon.canonical(obj)).hexdigest()
            if lookup:
                row = db.execute("SELECT digest,result FROM receipts WHERE key_id=? AND counter=?",
                                 (key_id, obj["counter"])).fetchone()
                if not row or row["digest"] != digest:
                    raise Refused(409, {"error": "unknown_result"})
                result = json.loads(row["result"])
            elif name not in READ_ONLY and not Store.advance_counter(db, key_id, obj["counter"]):
                raise Refused(409, {"error": "stale_counter"})
            else:
                result = command(h, db, obj)
            if not lookup and name not in READ_ONLY and name != "vault_read":
                db.execute("INSERT INTO receipts(key_id,counter,digest,result) VALUES (?,?,?,?)",
                           (key_id, obj["counter"], digest, json.dumps(result)))
        if not lookup and name not in READ_ONLY:
            fields = {"admin": key_id}
            if name in ("decision", "approve"):
                fields["resource"] = obj["resource"]
                fields["employee"] = obj["employee"]
            if name == "decision":
                fields["allowed"] = obj["allowed"]
            if name == "recovery" and "slot" in obj:
                fields["slot"] = obj["slot"]
            if name == "recovery" and "pin_action" in obj:
                fields["pin_action"] = obj["pin_action"]
            if h.impacts:
                _audit_impacts(h, key_id)
            _audit(h, f"admin_{name}", media if name in MEDIA_ACTIONS else None, **fields)
        send_json(h, 200, {"ok": True, **result})
    except Refused as refusal:
        send_json(h, refusal.code, refusal.body)


def _file_sha256(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


#: Предел файла выпуска. Образ системы -- около 1,6 ГиБ, с запасом.
UPLOAD_LIMIT = 8 << 30


def admin_upload(h, rest: str) -> None:
    """PUT /admin/v3/upload/<дистрибутив>/<номер>/<файл>.

    Подписывается строка `poa-upload <дистрибутив> <номер> <файл> <sha256> <размер>`.
    Сначала администратор регистрирует линейку РЕД ОС. Сервер считает хеш на
    лету и кладёт файл на место, только если он сошёлся.
    Счётчик не нужен: содержимое адресовано хешем, повтор кладёт то же самое.
    """
    parts = rest.split("/")
    if (len(parts) != 3 or not NAME_RE.fullmatch(parts[0])
            or not re.fullmatch(r"[1-9][0-9]{0,17}", parts[1]) or not NAME_RE.fullmatch(parts[2])):
        send_json(h, 400, {"error": "bad_path"})
        return
    raw_len = (h.headers.get("Content-Length") or "").strip()
    digest = (h.headers.get("X-POA-SHA256") or "").strip()
    if not raw_len.isascii() or not raw_len.isdigit() or not 0 < int(raw_len) <= UPLOAD_LIMIT \
            or not HEX64_RE.match(digest):
        send_json(h, 400, {"error": "bad_upload"})
        return
    size = int(raw_len)
    message = f"poa-upload {parts[0]} {parts[1]} {parts[2]} {digest} {size}".encode("ascii")
    key_id = h._admin_signed(message)
    if key_id is None:
        send_json(h, 403, FORBIDDEN)
        return
    try:
        with h.store.tx() as db:
            if not authority.allows(db, key_id, "upload"):
                raise Refused(403, FORBIDDEN)
            _require_portable_distribution(db, parts[0])
    except Refused as refusal:
        send_json(h, refusal.code, refusal.body)
        return
    directory = h.state_dir / "releases" / parts[0] / parts[1]
    directory.mkdir(parents=True, exist_ok=True)
    # Отдельный файл на каждый запрос. Две одновременные передачи
    # не могут дописать чужой уже проверенный файл через открытый дескриптор.
    handle = tempfile.NamedTemporaryFile(dir=directory, delete=False)
    tmp = pathlib.Path(handle.name)
    try:
        hasher = hashlib.sha256()
        remaining = size
        with handle as out:
            while remaining:
                chunk = h.rfile.read(min(1 << 20, remaining))
                if not chunk:
                    break
                hasher.update(chunk)
                out.write(chunk)
                remaining -= len(chunk)
            out.flush()
            os.fsync(out.fileno())
        if remaining or hasher.hexdigest() != digest:
            raise Refused(409, {"error": "digest_mismatch"})
        with h.store.tx() as db:
            if not authority.allows(db, key_id, "upload"):
                raise Refused(403, FORBIDDEN)
            _require_portable_distribution(db, parts[0])
            published = db.execute("SELECT files FROM releases WHERE distribution=? AND serial=?",
                                   (parts[0], int(parts[1]))).fetchone()
            if published and json.loads(published[0]).get(parts[2]) != digest:
                raise Refused(409, {"error": "published_release"})
            os.replace(tmp, directory / parts[2])
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    except Refused as refusal:
        send_json(h, refusal.code, refusal.body)
        return
    finally:
        tmp.unlink(missing_ok=True)
    send_json(h, 200, {"ok": True})
