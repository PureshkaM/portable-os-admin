"""Автономные полные контрольные копии для восстановления в пустую БД."""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import authority, canon
from .migrate import TABLES
from .store import Store

CONTEXT = b"access checkpoint 1"
VOLATILE = {"nonces", "nonces3", "history_anchor"}


def _encode(value):
    return {"bytes": base64.b64encode(value).decode()}


def _decode(value):
    if set(value) == {"bytes"}:
        return base64.b64decode(value["bytes"], validate=True)
    return value


def _identity(signer):
    from cryptography.hazmat.primitives import serialization
    raw = signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def checkpoint(store, signer, key, destination, previous=""):
    """Возвращает хеш для независимого защищённого реестра организации."""
    actor = _identity(signer)
    with store.tx() as db:
        if not authority.allows(db, actor, "backup"):
            raise PermissionError
        data = {}
        for table in TABLES:
            if table in VOLATILE:
                continue
            order = f" ORDER BY {db.rowid}" if table == "device_events" else ""
            data[table] = [dict(row) for row in db.execute(f"SELECT * FROM {table}" + order)]
        payload = json.dumps(dict(previous=previous, tables=data), default=_encode).encode()
        nonce = secrets.token_bytes(12)
        sealed = nonce + AESGCM(key).encrypt(nonce, payload, CONTEXT)
        raw = canon.canonical(dict(actor=actor, signature=canon.b64(signer.sign(CONTEXT + sealed)),
                                   sealed=canon.b64(sealed)))
        with Path(destination).open("xb") as out:
            import os
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
    return hashlib.sha256(raw).hexdigest()


def verified(files, expected_head, key, trusted):
    """Только для изолированной БД. Источник доверия и последний хеш задаются вне копии."""
    digest = ""
    if not files or not expected_head:
        raise ValueError("Нет независимого подтверждения")
    for path in files:
        raw = Path(path).read_bytes()
        record = json.loads(raw)
        sealed = canon.unb64(record["sealed"])
        trusted[record["actor"]].verify(canon.unb64(record["signature"]), CONTEXT + sealed)
        data = json.loads(AESGCM(key).decrypt(sealed[:12], sealed[12:], CONTEXT), object_hook=_decode)
        # В старых копиях настройки находились вне БД. До повторного
        # утверждения не подставляем файлы с восстанавливаемого узла.
        data["tables"].setdefault("service_settings", [])
        if data["previous"] != digest or set(data["tables"]) != set(TABLES) - VOLATILE:
            raise ValueError("Разрыв истории или несовместимая схема")
        digest = hashlib.sha256(raw).hexdigest()
    if not secrets.compare_digest(expected_head, digest):
        raise ValueError("Не подтверждена актуальность")
    return data["tables"]


def restore(files, expected_head, key, trusted, signer, empty_database):
    tables = verified(files, expected_head, key, trusted)
    return materialize(tables, expected_head, trusted, signer, empty_database)


def materialize(tables, digest, trusted, signer, empty_database):
    if set(tables) != set(TABLES) - VOLATILE:
        raise ValueError("Неполный состав восстановления")
    actor = _identity(signer)
    trusted[actor].verify(signer.sign(CONTEXT + digest.encode()), CONTEXT + digest.encode())
    store = Store(empty_database)
    with store.tx() as db:
        if any(db.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone()
               for table in (*TABLES, "employee_sessions") if table != "groups"):
            raise ValueError("Для восстановления нужна пустая БД")
        if db.execute("SELECT 1 FROM groups WHERE id<>'root'").fetchone():
            raise ValueError("БД уже используется")
        db.execute("DELETE FROM groups")
        for table, rows in tables.items():
            valid = db.columns(table)
            for source in rows:
                row = dict(source)
                if table == "device_events" and not db.postgres:
                    row.pop("id", None)
                if set(row) - set(valid):
                    raise ValueError("Несовместимая схема")
                fields = list(row)
                db.execute(f"INSERT INTO {table} ({','.join(fields)}) VALUES ({','.join('?' for _ in fields)})",
                           tuple(row.values()))
        if not authority.allows(db, actor, "restore"):
            raise PermissionError
        db.execute("UPDATE access SET link_p=NULL")
        # Действующие служебные сеансы не восстанавливаются. Сохраняем
        # номера сертификатов для нового списка отзыва на шлюзе.
        db.execute("UPDATE certs SET revoked_at=? WHERE revoked_at IS NULL", (int(time.time()),))
        if db.postgres:
            for table in ("device_events", "server_log"):
                db.execute(f"SELECT setval(pg_get_serial_sequence('{table}','id'),"
                           f" COALESCE(MAX(id),0)+1,false) FROM {table}")
        Store.log(db, "restore_verified", admin=actor)
    return store
