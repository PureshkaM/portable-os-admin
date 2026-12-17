#!/usr/bin/env python3
"""Ресурс отзыва: отвечает носителям и принимает команды администраторов.

Протокол описан в `docs/REVOCATION-SERVER.md` (договор -- раздел «Протокол
отзыва v2» в `docs/RELEASE-1.1.md`); здесь его исполнение, короткое настолько,
чтобы его можно было прочитать целиком.

Три стороны, и все подписаны:

**Носитель спрашивает.** `GET /v3/media-state`, всё в заголовках: идентификатор,
случайное число, сведения о себе и подпись строки `poa-ask-v3 <id> <nonce> <info>`
ключом носителя. В ответ -- `poa-state-v3 <id> <nonce> <состояние>` и подпись
ключом отзыва. Случайное число подписывается вместе с ответом, поэтому
вчерашний ответ сегодня не подойдёт; а подпись запроса не даёт постороннему
узнать состояние носителя и отметить его живым. Всё, что не прошло проверку,
получает 403 с одним и тем же телом.

**Администратор распоряжается.** `POST /admin/media/<id>` -- тело
`poa-media <id> <номер> <состояние> [<Ed25519> [<X25519>]]`, подпись ключом
полномочий, который не покидает контейнера администратора. Сервер знает только
открытую часть: он может проверить команду, но не выдать себя за
администратора.

**Администратор спрашивает.** `GET /admin/media/<id>` -- подписанная строка
`poa-query <id> <время>`, в ответ состояние и последняя связь носителя.

Почему база, а не общий список. Администраторов может быть несколько, и
публикация списка целиком означала бы, что любой из них переписывает чужие
носители -- в том числе снимает отзыв, поставленный другим. Здесь у каждого
носителя своя запись и свой владелец: **менять запись может только тот ключ,
которым носитель был создан**. Неизвестный идентификатор -- это выпуск нового
носителя, запись заводится, и владельцем становится предъявивший ключ.

Следствие, которое надо знать заранее: администратор, потерявший свой
контейнер, теряет и управление своими носителями. Правит их тогда владелец
сервера -- руками в базе, у него для этого есть машина.

Счётчик у каждой записи свой и строго возрастает: однажды подписанную команду
про этот носитель нельзя прислать повторно, чтобы «оживить» отозванный.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import datetime
import hashlib
import http.server
import pathlib
import re
import secrets
import sys
import threading
import time
import urllib.parse

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

# Пакет сервера доступа v3 лежит рядом со скриптом (`poa_access/`).
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from poa_access import assignment, secrets_store, v3  # noqa: E402
from poa_access.db import Database as SharedDatabase  # noqa: E402
from poa_access.store import Store  # noqa: E402

#: Идентификатор носителя: восемь шестнадцатеричных знаков, как их выдаёт
#: программа. Проверяется до всего остального -- в подписанное сообщение
#: попадает то, что прислали, и мусор туда попадать не должен.
# ID носителя: «приставка администратора-носитель» с 1.1.0, но носители,
# выпущенные до приставки, остаются в базе и должны опрашивать сервер как
# прежде, поэтому вторая часть необязательна.
MEDIA_RE = re.compile(r"\A[0-9a-f]{8}(?:-[0-9a-f]{8})?\Z")
#: Случайное число запроса носителя: 16 байт в шестнадцатеричном виде.
NONCE_RE = re.compile(r"\A[0-9a-f]{32}\Z")
#: Сведения носителя о себе. Узкий алфавит не ради красоты: строка ложится в
#: базу и в ответ администратору, где пробел сломал бы разбор полей.
INFO_RE = re.compile(r"\Aversion=([0-9A-Za-z.+~-]{1,32});machine=([0-9a-f]{8})\Z")
#: Номер команды. Регулярное выражение, а не `str.isdigit`: та пропускает
#: «²» и прочие юникодные цифры, на которых `int()` падает -- то есть 500.
COUNTER_RE = re.compile(r"\A[0-9]{1,18}\Z")
#: Unix-время в запросе администратора.
TIME_RE = re.compile(r"\A[0-9]{1,12}\Z")
#: Длина тела запроса -- только цифры, иначе `int()` на мусоре даёт 500.
LENGTH_RE = re.compile(r"\A[0-9]{1,9}\Z")
#: Состояния, которые вообще бывают. Всё прочее -- отказ, а не «ну ладно».
STATES = ("ok", "revoked")

#: Сколько помнить случайные числа носителей. Повтор перехваченного запроса в
#: этот срок получает 403; без памяти переигранный запрос отмечал бы в учёте
#: живым носитель, который давно не включался.
NONCE_TTL_SECONDS = 7 * 24 * 3600
#: Окно времени для запроса администратора. Часам его машины доверять можно, в
#: отличие от переносного носителя, поэтому хватает времени, без памяти чисел.
QUERY_WINDOW_SECONDS = 300

#: Единственный ответ на любой отказ носителю. Одинаковый намеренно: перебирающий
#: не должен узнать, на каком шаге споткнулся -- нет такого носителя, нет
#: ключа или подпись не та.
FORBIDDEN_BODY = b"forbidden\n"


def fingerprint(public_key) -> str:
    """Короткое имя ключа администратора: по нему запись знает своего владельца.

    Полный ключ в базе не нужен -- он и так есть у сервера в списке допущенных,
    -- а отпечаток читаем глазами и одинаков у обеих сторон.
    """
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw).hexdigest()[:16]


def device_key_from_b64(text: str):
    """Открытый ключ носителя из base64 сырых 32 байт; None, если это не он."""
    try:
        raw = base64.b64decode(text, validate=True)
        if len(raw) != 32:
            return None
        return ed25519.Ed25519PublicKey.from_public_bytes(raw)
    except (binascii.Error, ValueError):
        return None


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def load_admins(directory: pathlib.Path) -> dict[str, object]:
    """Допущенные администраторы: их открытые ключи кладёт владелец сервера.

    Список, а не «кто угодно с ключом»: иначе посторонний мог бы заранее занять
    чужие идентификаторы носителей и не дать выпустить их по-настоящему.
    """
    admins: dict[str, object] = {}
    if directory is None:
        return admins
    for path in sorted(directory.glob("*.pem")):
        try:
            key = serialization.load_pem_public_key(path.read_bytes())
        except Exception as exc:  # noqa: BLE001 - причина в журнал, файл пропускаем
            print(f"ключ {path.name} не читается: {exc}", file=sys.stderr, flush=True)
            continue
        admins[fingerprint(key)] = key
        print(f"допущен администратор {fingerprint(key)} ({path.name})", flush=True)
    return admins


from poa_access import authority


class Database:
    """Записи о носителях и память случайных чисел их запросов."""

    #: Дополнительные столбцы записи носителя. Живые серверы 1.0.0 уже держат
    #: базу без них, и терять их записи нельзя: в них владельцы и номера
    #: команд, восстановить которые нечем. Поэтому столбцы дописываются
    #: `ALTER TABLE`, а не пересозданием таблицы.
    MEDIA_COLUMNS = (
        ("device_key", "TEXT"),   # открытый ключ носителя, base64 сырых байт
        ("last_seen", "TEXT"),    # последняя успешная связь, UTC ISO
        ("version", "TEXT"),      # версия носителя из последнего запроса
        ("machine", "TEXT"),      # отпечаток машины из последнего запроса
        ("assignment_key", "TEXT"),  # открытый X25519 для шифрования назначений
    )

    def __init__(self, path, *, history=None) -> None:
        self.path = path
        # sqlite-файл или postgresql://… (Э17) -- запросы одни и те же.
        self.database = SharedDatabase(path)
        self.database.history = history
        with self.database.tx() as db:
            db.ddl(
                "CREATE TABLE IF NOT EXISTS media ("
                " media_id TEXT PRIMARY KEY,"
                " owner TEXT NOT NULL,"
                " state TEXT NOT NULL,"
                " counter INTEGER NOT NULL,"
                " updated_at TEXT NOT NULL)"
            )
            for statement in authority.SCHEMA:
                db.ddl(statement)
            present = db.columns("media")
            for name, kind in self.MEDIA_COLUMNS:
                if name not in present:
                    db.ddl(f"ALTER TABLE media ADD COLUMN {name} {kind}")
            db.ddl(
                "CREATE TABLE IF NOT EXISTS nonces ("
                " media_id TEXT NOT NULL,"
                " nonce TEXT NOT NULL,"
                " seen_at INTEGER NOT NULL,"
                " PRIMARY KEY (media_id, nonce))"
            )

    def record_of(self, media_id: str) -> dict | None:
        with self.database.tx() as db:
            row = db.execute(
                "SELECT owner, state, counter, device_key, last_seen, version, machine, assignment_key"
                " FROM media WHERE media_id = ?",
                (media_id,),
            ).fetchone()
        return dict(row) if row else None

    def put(self, media_id: str, owner: str, state: str, counter: int,
            device_key: str | None, assignment_key: str | None = None, *, digest=None) -> int:
        """Проверка владельца, номера и запись занимают одну транзакцию на всех узлах."""
        with self.database.tx() as db:
            return self.put_in_transaction(db, media_id, owner, state, counter, device_key,
                                           assignment_key, digest=digest)

    @staticmethod
    def put_in_transaction(db, media_id, owner, state, counter, device_key, assignment_key, *, digest=None):
        if not authority.allows(db, owner, "register", media_id):
            return 403
        current = db.execute(
            "SELECT owner, counter, state, device_key, assignment_key FROM media WHERE media_id = ?",
            (media_id,),
        ).fetchone()
        if device_key is None and (current is None or assignment_key is not None):
            return 400
        if current is not None:
            if current["owner"] != owner:
                return 403
            if current["counter"] >= counter:
                return 409
            if current["state"] == "revoked" and state == "ok":
                return 410
            registered_key = current["assignment_key"]
            if assignment_key not in (None, registered_key):
                return 422
            if registered_key and device_key not in (None, current["device_key"]):
                return 422
        db.execute(
            "INSERT INTO media (media_id, owner, state, counter, updated_at, device_key, assignment_key)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)"
            " ON CONFLICT(media_id) DO UPDATE SET"
            " state = excluded.state, counter = excluded.counter,"
            " updated_at = excluded.updated_at,"
            " device_key = COALESCE(excluded.device_key, media.device_key),"
            " assignment_key = COALESCE(excluded.assignment_key, media.assignment_key)",
            (media_id, owner, state, counter, utc_now_iso(), device_key, assignment_key),
        )
        if state == "revoked" and db.columns("employee_sessions"):
            Store.suspend_assignments(db, media_id, permanent=True)
        status = 201 if current is None else 204
        if digest is not None:
            db.execute("INSERT INTO receipts(key_id,counter,digest,result) VALUES (?,?,?,?)",
                       (authority.registry_receipt_key(owner, media_id), counter, digest, str(status)))
        return status

    def remember_contact(self, media_id: str, nonce: str, version: str,
                         machine: str, verified_key: str) -> str | None:
        """Фиксирует контакт и выдаёт состояние из одной транзакции.

        Подпись уже проверена вне транзакции. Сверяем ключ снова, чтобы его
        смена между чтением и фиксацией контакта потребовала нового запроса.
        """
        now = int(time.time())
        with self.database.tx() as db:
            record = db.execute("SELECT state, device_key FROM media WHERE media_id = ?",
                                (media_id,)).fetchone()
            if record is None or record["device_key"] != verified_key or record["state"] not in STATES:
                return None
            db.execute("DELETE FROM nonces WHERE seen_at < ?", (now - NONCE_TTL_SECONDS,))
            inserted = db.execute(
                "INSERT INTO nonces (media_id, nonce, seen_at) VALUES (?, ?, ?)"
                " ON CONFLICT DO NOTHING",
                (media_id, nonce, now),
            ).rowcount
            if inserted != 1:
                return None
            db.execute(
                "UPDATE media SET last_seen = ?, version = ?, machine = ? WHERE media_id = ?",
                (utc_now_iso(), version, machine, media_id),
            )
            return record["state"]


class BadLength(Exception):
    """`Content-Length` не число или вне допустимого."""


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "poa-revocation/2"
    key = None       # ключ подписи ответов носителям
    admins: dict = {}  # допущенные администраторы по отпечатку
    admins_dir = None  # где они лежат; туда же пишется новый при знакомстве
    db = None
    store = None       # хранилище v3 (та же база)
    secrets = None     # ключи сервера доступа
    state_dir = None   # каталог состояния: выпуски, описатель, настройки VPN
    #: «Прочитать код -- сверить -- сжечь» обязано быть одним шагом: сервер
    #: многопоточный, и два одновременных знакомства с одним кодом иначе
    #: прошли бы оба -- оба прочитали код раньше, чем первый его удалил.
    enroll_lock = threading.Lock()
    # -- общее -------------------------------------------------------------
    def _read_body(self, limit: int = 4096) -> bytes:
        """Тело запроса. Кривой `Content-Length` -- BadLength, а не 500."""
        raw = (self.headers.get("Content-Length") or "").strip()
        if not LENGTH_RE.match(raw):
            raise BadLength
        length = int(raw)
        if length <= 0 or length > limit:
            raise BadLength
        return self.rfile.read(length)

    def _send(self, code: int, body: bytes = b"", content_type: str = "text/plain; charset=ascii",
              no_store: bool = False) -> None:
        self.send_response(code)
        if body:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if no_store:
            self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _forbidden(self) -> None:
        self._send(403, FORBIDDEN_BODY, no_store=True)

    def _admin_signed(self, message: bytes) -> str | None:
        """Отпечаток администратора, если подпись `message` его. Иначе None."""
        key_id = (self.headers.get("X-POA-Key-Id") or "").strip()
        if not authority.KEY.fullmatch(key_id):
            return None
        admin = self.admins.get(key_id)
        if admin is None and self.path in ("/admin/v3/vault_read", "/admin/v3/vault_save", "/admin/v3/result"):
            with self.store.tx() as db:
                public = authority.policy(db, key_id).get("login_public")
            if public:
                try:
                    raw = base64.b64decode(public, validate=True)
                    admin = authority.login_public_key(raw)
                except (ValueError, TypeError):
                    return None
                if hashlib.sha256(raw).hexdigest()[:16] != key_id:
                    return None
        if admin is None:
            print(f"отклонено: ключ {key_id or '(нет)'} не допущен", flush=True)
            return None
        try:
            signature = base64.b64decode(self.headers.get("X-POA-Signature") or "",
                                         validate=True)
            if isinstance(admin, ed25519.Ed25519PublicKey):
                admin.verify(signature, message)
            else:
                from cryptography.hazmat.primitives.asymmetric import padding
                from cryptography.hazmat.primitives import hashes
                admin.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
        except Exception:
            # Одинаковый ответ на «подписи нет» и «подпись чужая»: разница
            # ничего не даёт тому, кто имеет право, и подсказывает тому, кто
            # подбирает.
            print(f"отклонено: подпись {key_id} не сходится", flush=True)
            return None
        return key_id

    # -- GET ---------------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802 - имя задано базовым классом
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/pubkey":
            # Открытая часть ключа отзыва. Её забирает приложение при первой
            # настройке и кладёт на носители: сервер разворачивают раньше, чем
            # появляется приложение, поэтому ключ рождается здесь, а не там.
            pem = self.key.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            self._send(200, pem, content_type="application/x-pem-file")
            return
        if parsed.path == "/v2/state":
            # Старый образ исполнял «revoked» как стирание томов.
            self._forbidden()
            return
        if parsed.path == "/v3/media-state":
            self._device_asks()
            return
        if parsed.path == "/state":
            # Протокол 1.0.0: неподписанный запрос по адресу. Носителей 1.0.0 в
            # работе нет, а отвечать на него значило бы снова выдавать
            # состояние любому, кто знает идентификатор.
            self._forbidden()
            return
        prefix = "/admin/media/"
        if parsed.path.startswith(prefix):
            self._admin_asks(parsed.path[len(prefix):])
            return
        if parsed.path == "/v3/probe":
            # Проба портала (Э14): носитель спрашивает по HTTP, без
            # перенаправлений. Чужой ответ -- сеть перехватывает веб, то есть
            # гостиничная или аэропортовая страница входа. Ничего не
            # доказывает и ничего не открывает -- только «есть ли портал».
            self._send(200, v3.PROBE_BODY, no_store=True)
            return
        if parsed.path == "/v3/descriptor":
            v3.descriptor(self)
            return
        if parsed.path == "/v3/crl":
            v3.crl(self)
            return
        if parsed.path.startswith("/v3/release/"):
            v3.release_file(self, parsed.path[len("/v3/release/"):])
            return
        self.send_error(404, "unknown endpoint")

    def _device_asks(self) -> None:
        """Носитель спрашивает о себе. Любая неудача -- одинаковый 403."""
        media = (self.headers.get("X-POA-Media") or "").strip()
        nonce = (self.headers.get("X-POA-Nonce") or "").strip()
        info = (self.headers.get("X-POA-Info") or "").strip()
        signature_b64 = (self.headers.get("X-POA-Signature") or "").strip()
        matched = INFO_RE.match(info)
        if not MEDIA_RE.match(media) or not NONCE_RE.match(nonce) or not matched:
            self._forbidden()
            return

        record = self.db.record_of(media)
        # Неизвестный носитель -- 403, а не «ok», как было в 1.0.0: теперь
        # «ok» открывает сеанс, и выдавать его тому, кого сервер не знает,
        # нельзя. Запись, перенесённая из 1.0.0 без ключа, -- то же самое:
        # проверить подпись нечем.
        device_key = device_key_from_b64(record["device_key"] or "") if record else None
        if device_key is None:
            print(f"отклонено: носитель {media} неизвестен или без ключа", flush=True)
            self._forbidden()
            return
        try:
            signature = base64.b64decode(signature_b64, validate=True)
            device_key.verify(signature, f"poa-ask-v3 {media} {nonce} {info}".encode("ascii"))
        except Exception:
            print(f"отклонено: подпись запроса носителя {media} не сходится", flush=True)
            self._forbidden()
            return

        # Число запоминается только после проверки подписи: иначе посторонний
        # забивал бы таблицу мусором, а то и занимал бы числа настоящего носителя.
        version, machine = matched.group(1), matched.group(2)
        state = self.db.remember_contact(media, nonce, version, machine, record["device_key"])
        if state is None:
            print(f"отклонено: состояние или запрос носителя {media} устарели", flush=True)
            self._forbidden()
            return

        message = f"poa-state-v3 {media} {nonce} {state}"
        signature = base64.b64encode(self.key.sign(message.encode("ascii")))
        # Ответ на конкретное случайное число: кэшировать его нельзя ни на
        # секунду, иначе посредник отдаст носителю чужой ответ.
        self._send(200, message.encode("ascii") + b"\n" + signature + b"\n", no_store=True)

    def _admin_asks(self, media: str) -> None:
        """Администратор спрашивает о своём носителе: состояние и последняя связь."""
        if not MEDIA_RE.match(media):
            self.send_error(400, "bad media id")
            return
        moment = (self.headers.get("X-POA-Time") or "").strip()
        if not TIME_RE.match(moment) or abs(time.time() - int(moment)) > QUERY_WINDOW_SECONDS:
            # Окно времени вместо памяти чисел: запрос только читает, и повтор
            # в пределах пяти минут ничего не даёт, кроме того же ответа.
            print("отклонено: время запроса администратора вне окна", flush=True)
            self.send_error(403, "forbidden")
            return
        key_id = self._admin_signed(f"poa-query {media} {moment}".encode("ascii"))
        if key_id is None:
            self.send_error(403, "forbidden")
            return

        with self.db.database.tx() as db:
            if not authority.allows(db, key_id, "query", media):
                self.send_error(403, "forbidden")
                return
            record = db.execute("SELECT * FROM media WHERE media_id=?", (media,)).fetchone()
        if record is None:
            # 404 допущенному администратору, а не 403: «не опубликован» и «не
            # ваш» -- разные поводы действовать. Существование чужого
            # идентификатора узнаёт только тот, кого владелец сервера допустил.
            self.send_error(404, "unknown media")
            return
        if record["owner"] != key_id:
            print(f"отклонено: {key_id} не владелец носителя {media}", flush=True)
            self.send_error(403, "forbidden")
            return

        fields = [record["last_seen"], record["version"], record["machine"]]
        tail = " ".join(value if value else "-" for value in fields)
        body = f"poa-record {media} {record['state']} {tail}\n".encode("ascii")
        self._send(200, body, no_store=True)

    # -- администратор распоряжается ----------------------------------------
    def do_POST(self) -> None:  # noqa: N802 - имя задано базовым классом
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/admin/enroll":
            self._enroll()
            return
        device_routes = {"/v3/nonce": v3.nonce, "/v3/activate": v3.activate,
                         "/v3/activation/status": v3.activation_status,
                         "/v3/update/authorize": v3.authorize_update,
                         "/v3/session": v3.session, "/v3/session/confirm": v3.confirm,
                         "/v3/session/catalog": v3.current_catalog,
                         "/v3/session/select": v3.select_target, "/v3/session/renew": v3.renew,
                         "/v3/session/logout": v3.logout,
                         "/v3/session/release": v3.release_selection, "/v3/events": v3.events}
        if parsed.path in device_routes:
            device_routes[parsed.path](self)
            return
        if parsed.path.startswith("/admin/v3/"):
            v3.admin_command(self, parsed.path[len("/admin/v3/"):])
            return
        prefix = "/admin/media/"
        if not parsed.path.startswith(prefix):
            self.send_error(404, "unknown endpoint")
            return
        media = parsed.path[len(prefix):]
        if not MEDIA_RE.match(media):
            self.send_error(400, "bad media id")
            return

        try:
            body = self._read_body()
        except BadLength:
            self.send_error(400, "bad body size")
            return

        key_id = self._admin_signed(body)
        if key_id is None:
            self.send_error(403, "forbidden")
            return

        parts = body.decode("utf-8", "replace").strip().split()
        if len(parts) not in (4, 5, 6) or parts[0] != "poa-media" or parts[1] != media:
            self.send_error(400, "bad command")
            return
        if not COUNTER_RE.match(parts[2]) or parts[3] not in STATES:
            self.send_error(400, "bad counter or state")
            return
        counter, state = int(parts[2]), parts[3]
        device_key = assignment_key = None
        if len(parts) >= 5:
            if device_key_from_b64(parts[4]) is None:
                self.send_error(400, "bad device key")
                return
            device_key = parts[4]
        if len(parts) == 6:
            try:
                assignment.decode(parts[5], 32)
            except assignment.AssignmentError:
                self.send_error(400, "bad assignment key")
                return
            assignment_key = parts[5]

        code = self.db.put(media, key_id, state, counter, device_key, assignment_key,
                           digest=hashlib.sha256(body).hexdigest())
        if code in (400, 403, 409, 410, 422):
            reasons = {400: "device key required", 403: "not the owner", 409: "stale counter",
                       410: "revoked identity requires reissue", 422: "registered keys require reissue"}
            self.send_error(code, reasons[code])
            return
        v3._audit(self, "media_revoked" if state == "revoked" else "media_registered",
                  media, admin=key_id, counter=counter)
        print(f"носитель {media}: владелец {key_id}, состояние {state}, номер {counter}", flush=True)
        self._send(code)

    def do_PUT(self) -> None:  # noqa: N802 - имя задано базовым классом
        parsed = urllib.parse.urlparse(self.path)
        prefix = "/admin/v3/upload/"
        if parsed.path.startswith(prefix):
            v3.admin_upload(self, parsed.path[len(prefix):])
            return
        self.send_error(404, "unknown endpoint")

    def _enroll(self) -> None:
        """Первое знакомство с администратором: он присылает свой открытый ключ.

        По одноразовому коду, который печатает сценарий установки. Иначе
        пришлось бы либо доверять любому, кто постучится первым, -- а сервер
        общедоступен, -- либо лезть на машину руками, чего мы и избегаем.

        Код сгорает после первого успешного знакомства. Второй администратор
        заводится новым кодом: его создаёт владелец сервера, у него для этого
        есть машина.
        """
        # Тело разбирается до кода: иначе кривое тело сжигало бы код впустую,
        # и администратору пришлось бы просить новый из-за опечатки.
        try:
            body = self._read_body()
        except BadLength:
            self.send_error(400, "bad body size")
            return
        try:
            key = serialization.load_pem_public_key(body)
            name = fingerprint(key)
        except Exception:
            self.send_error(400, "bad public key")
            return

        code_path = self.admins_dir.parent / "enrollment-code"
        given = (self.headers.get("X-POA-Enrollment") or "").strip()
        with self.enroll_lock:
            try:
                expected = code_path.read_text(encoding="ascii").strip()
            except OSError:
                expected = ""
            if not expected or not given or not secrets.compare_digest(given, expected):
                print("отклонено знакомство: код не сходится", flush=True)
                self.send_error(403, "bad enrollment code")
                return
            # Код сжигается до записи ключа. В обратном порядке сбой между
            # шагами оставил бы допущенного администратора и живой код --
            # второе знакомство по тому же коду.
            try:
                code_path.unlink()
            except OSError:
                print("знакомство отклонено: код не удаётся сжечь", flush=True)
                self.send_error(500, "cannot burn enrollment code")
                return

        self.admins_dir.mkdir(parents=True, exist_ok=True)
        (self.admins_dir / f"{name}.pem").write_bytes(body)
        self.admins[name] = key
        print(f"заведён администратор {name}", flush=True)
        self._send(201, f"{name}\n".encode("ascii"))

    def log_message(self, fmt: str, *args) -> None:
        # В journald, одной строкой на запрос. Учёт парка теперь в базе
        # (последняя связь каждого носителя), журнал -- для разбора отказов.
        print("%s %s" % (self.address_string(), fmt % args), flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Сервер доступа и отзыва разрешений")
    parser.add_argument("--key", required=True, type=pathlib.Path,
                        help="закрытый ключ отзыва в PEM: им подписываются ответы носителям")
    parser.add_argument("--db", required=True,
                        help="база: файл sqlite или postgresql://… (Э17); "
                             "пароль PostgreSQL -- в ~/.pgpass или PGPASSFILE, не в строке")
    parser.add_argument("--admins", type=pathlib.Path, default=None,
                        help="каталог с открытыми ключами допущенных администраторов "
                             "(*.pem); без него приём команд выключен")
    parser.add_argument("--host", default="127.0.0.1",
                        help="адрес; по умолчанию только локальный -- наружу "
                             "смотрит обратный прокси с TLS")
    parser.add_argument("--port", type=int, default=8081)
    parser.add_argument("--credentials", type=pathlib.Path, default=None,
                        help="каталог ключей сервера доступа v3 (учётные данные systemd); "
                             "без него работает только v2")
    parser.add_argument("--state", type=pathlib.Path, default=None,
                        help="каталог состояния v3: выпуски, описатель, настройки VPN "
                             "(по умолчанию -- каталог базы)")
    parser.add_argument("--history", type=pathlib.Path, help="Закрытый каталог независимой истории")
    parser.add_argument("--history-key", type=pathlib.Path, help="Отдельный 32-байтный ключ истории")
    parser.add_argument("--totp-fail-limit", type=int, choices=range(1, v3.TOTP_FAIL_LIMIT+1),
                        default=v3.TOTP_FAIL_LIMIT, help="ошибок TOTP подряд до блокировки носителя")
    args = parser.parse_args()
    Handler.totp_fail_limit = args.totp_fail_limit
    history = None
    if args.history or args.history_key:
        from poa_access.history import History
        if not (args.history and args.history_key) or args.history_key.stat().st_mode & 0o077:
            parser.error("Нужны каталог истории и отдельный закрытый файл ключа")
        history = History(args.history, args.history_key.read_bytes())

    Handler.key = serialization.load_pem_private_key(args.key.read_bytes(), password=None)
    Handler.db = Database(args.db, history=history)
    Handler.store = Store(args.db, history=history)
    if args.state is None and Handler.store.database.postgres:
        parser.error("с PostgreSQL нужен --state: каталог выпусков и ключей сервера")
    Handler.state_dir = args.state or pathlib.Path(args.db).parent
    Handler.secrets = (secrets_store.load(args.credentials, sign_key_path=args.key)
                       if args.credentials else secrets_store.ServerSecrets(sign_key=Handler.key))
    Handler.admins = load_admins(args.admins)
    Handler.admins_dir = args.admins

    if args.admins is not None and not Handler.admins:
        # Никого ещё нет -- значит сервер только что развернули, приложения не
        # существует и положить в него нечего. Заводим одноразовый код: по нему
        # первый администратор пришлёт свой открытый ключ сам.
        code_path = args.admins.parent / "enrollment-code"
        if not code_path.exists():
            code_path.parent.mkdir(parents=True, exist_ok=True)
            code_path.write_text(secrets.token_hex(16) + "\n", encoding="ascii")
            code_path.chmod(0o600)
        print(f"код знакомства: {code_path.read_text(encoding='ascii').strip()}", flush=True)

    server = http.server.ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"ресурс отзыва слушает {args.host}:{args.port}", flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
