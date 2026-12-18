"""Хранилище PostgreSQL для реестра, выдачи и сеансов службы доступа."""
from __future__ import annotations

import json
import time

from .db import Database
from . import authority

SCHEMA = (
    # Столбцы v3 у записи носителя v2.
    "ALTER TABLE media ADD COLUMN alg TEXT",
    "ALTER TABLE media ADD COLUMN blocked BIGINT NOT NULL DEFAULT 0",
    "ALTER TABLE media ADD COLUMN group_id TEXT",
    "ALTER TABLE media ADD COLUMN assignment_key TEXT",
)
TABLES = authority.SCHEMA + (
    "CREATE TABLE IF NOT EXISTS history_anchor (id BIGINT PRIMARY KEY,epoch TEXT NOT NULL,"
    " serial BIGINT NOT NULL,digest TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS service_settings (name TEXT PRIMARY KEY, document TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS release_keys (signer TEXT, key_id TEXT, PRIMARY KEY(signer,key_id))",
    "CREATE TABLE IF NOT EXISTS retired_signers (signer TEXT PRIMARY KEY)",
    "CREATE TABLE IF NOT EXISTS decision_holds (employee TEXT,resource TEXT, PRIMARY KEY(employee,resource))",
    "CREATE TABLE IF NOT EXISTS vaults (key_id TEXT PRIMARY KEY, version BIGINT NOT NULL,"
    " envelope TEXT NOT NULL,digest TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS recovery_use (media_id TEXT,slot BIGINT,request_hash TEXT NOT NULL,"
    " PRIMARY KEY(media_id,slot))",
    "CREATE TABLE IF NOT EXISTS issuance (media_id TEXT PRIMARY KEY,employee TEXT NOT NULL,"
    " evidence TEXT NOT NULL,signature TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS decisions (employee TEXT,resource TEXT,allowed BIGINT NOT NULL,"
    " revision BIGINT NOT NULL, PRIMARY KEY(employee,resource))",
    "CREATE TABLE IF NOT EXISTS approvals (media_id TEXT,resource TEXT,version BIGINT NOT NULL,"
    " decision BIGINT NOT NULL,PRIMARY KEY(media_id,resource))",
    "CREATE TABLE IF NOT EXISTS pending_factor (media_id TEXT PRIMARY KEY,code_hash TEXT,link BYTEA)",
    "CREATE TABLE IF NOT EXISTS access ("
    " media_id TEXT PRIMARY KEY, totp BYTEA, last_step BIGINT NOT NULL DEFAULT 0,"
    " link_c TEXT, link_p TEXT, activated BIGINT NOT NULL DEFAULT 0,"
    " fails BIGINT NOT NULL DEFAULT 0, dst BYTEA, events_acked BIGINT NOT NULL DEFAULT 0)",
    "CREATE TABLE IF NOT EXISTS link_history ("
    " media_id TEXT NOT NULL, h TEXT NOT NULL, PRIMARY KEY (media_id, h))",
    "CREATE TABLE IF NOT EXISTS activations ("
    " code_hash TEXT PRIMARY KEY, media_id TEXT NOT NULL, expires BIGINT NOT NULL,"
    " used_by TEXT, issued_at BIGINT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS nonces3 ("
    " nonce TEXT PRIMARY KEY, media_id TEXT NOT NULL, expires BIGINT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS certs ("
    " serial TEXT PRIMARY KEY, media_id TEXT NOT NULL, not_after BIGINT NOT NULL,"
    " revoked_at BIGINT)",
    "CREATE TABLE IF NOT EXISTS targets ("
    " media_id TEXT NOT NULL, target_id TEXT NOT NULL, spec TEXT NOT NULL,"
    " PRIMARY KEY (media_id, target_id))",
    "CREATE TABLE IF NOT EXISTS target_versions ("
    " media_id TEXT NOT NULL, target_id TEXT NOT NULL, version BIGINT NOT NULL,"
    " PRIMARY KEY (media_id, target_id))",
    "CREATE TABLE IF NOT EXISTS work_assignments ("
    " media_id TEXT PRIMARY KEY, version BIGINT NOT NULL, bundle TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS employee_sessions ("
    " media_id TEXT PRIMARY KEY, session_id TEXT, mfa_until BIGINT NOT NULL,"
    " media_counter BIGINT NOT NULL, status TEXT NOT NULL, generation BIGINT NOT NULL DEFAULT 0,"
    " target_id TEXT, revision TEXT, lease_until BIGINT)",
    "CREATE TABLE IF NOT EXISTS groups ("
    " id TEXT PRIMARY KEY, parent TEXT, distribution TEXT, allow_vm BIGINT)",
    "CREATE TABLE IF NOT EXISTS distributions ("
    " id TEXT PRIMARY KEY, family TEXT NOT NULL, arch TEXT NOT NULL,"
    " layout BIGINT NOT NULL, min_serial BIGINT NOT NULL DEFAULT 0)",
    "CREATE TABLE IF NOT EXISTS releases ("
    " distribution TEXT NOT NULL, serial BIGINT NOT NULL, files TEXT NOT NULL,"
    " published_at BIGINT NOT NULL, PRIMARY KEY (distribution, serial))",
    "CREATE TABLE IF NOT EXISTS device_events ("
    " media_id TEXT NOT NULL, seq BIGINT NOT NULL, code TEXT NOT NULL, t BIGINT,"
    " boot TEXT, params TEXT, received BIGINT NOT NULL, PRIMARY KEY (media_id, seq))",
    "CREATE TABLE IF NOT EXISTS server_log ("
    " id BIGSERIAL PRIMARY KEY, t BIGINT NOT NULL, kind TEXT NOT NULL,"
    " media_id TEXT, detail TEXT)",
    "CREATE TABLE IF NOT EXISTS admin_counters ("
    " key_id TEXT PRIMARY KEY, counter BIGINT NOT NULL)",
    # Таблица v2 (числа запросов /v2/state): её заводит и служба v2, а здесь --
    # чтобы схему целиком создавал один класс (перенос в PostgreSQL, Э17).
    "CREATE TABLE IF NOT EXISTS nonces ("
    " media_id TEXT NOT NULL, nonce TEXT NOT NULL, seen_at BIGINT NOT NULL,"
    " PRIMARY KEY (media_id, nonce))",
)
#: Корень дерева групп. Его назначение -- дистрибутив по умолчанию.
ROOT_GROUP = "root"


class Store:
    def __init__(self, path, role: str | None = None, *, history=None) -> None:
        self.path = path
        self.database = Database(path, role)
        self.database.history = history
        with self.tx() as db:
            present = db.columns("media")
            if not present:
                # База без v2 (тесты v3 поднимают сервер с нуля, новая база
                # PostgreSQL): таблица v2 заводится здесь в той же форме, что у v2.
                db.ddl(
                    "CREATE TABLE media (media_id TEXT PRIMARY KEY, owner TEXT NOT NULL,"
                    " state TEXT NOT NULL, counter BIGINT NOT NULL, updated_at TEXT NOT NULL,"
                    " device_key TEXT, last_seen TEXT, version TEXT, machine TEXT)"
                )
                present = db.columns("media")
            for statement in SCHEMA:
                column = statement.split("ADD COLUMN ")[1].split()[0]
                if column not in present:
                    db.ddl(statement)
            for statement in TABLES:
                db.ddl(statement)
            db.execute("ALTER TABLE device_events ADD COLUMN IF NOT EXISTS id BIGSERIAL")
            db.execute("INSERT INTO groups (id, parent) VALUES (?, NULL) ON CONFLICT DO NOTHING",
                       (ROOT_GROUP,))

    def tx(self):
        """Транзакция с блокировкой записи с первой же команды."""
        return self.database.tx()

    # -- журнал сервера ------------------------------------------------------
    @staticmethod
    def log(db, kind: str, media: str | None = None, **detail) -> None:
        db.execute("INSERT INTO server_log (t, kind, media_id, detail) VALUES (?, ?, ?, ?)",
                   (int(time.time()), kind, media,
                    json.dumps(detail, ensure_ascii=False, sort_keys=True) if detail else None))

    def server_log(self, since: int = 0, limit: int = 500) -> list[dict]:
        with self.tx() as db:
            rows = db.execute("SELECT * FROM server_log WHERE id > ? ORDER BY id LIMIT ?",
                              (since, limit)).fetchall()
        return [dict(r) for r in rows]

    # -- носитель -------------------------------------------------------------
    @staticmethod
    def media(db, media: str):
        return db.execute("SELECT * FROM media WHERE media_id = ?", (media,)).fetchone()

    @staticmethod
    def access(db, media: str):
        row = db.execute("SELECT * FROM access WHERE media_id = ?", (media,)).fetchone()
        if row is None:
            db.execute("INSERT INTO access (media_id) VALUES (?)", (media,))
            row = db.execute("SELECT * FROM access WHERE media_id = ?", (media,)).fetchone()
        return row

    # -- nonce ----------------------------------------------------------------
    def issue_nonce(self, media: str, nonce: str, ttl: int) -> None:
        now = int(time.time())
        with self.tx() as db:
            db.execute("DELETE FROM nonces3 WHERE expires < ?", (now,))
            db.execute("INSERT INTO nonces3 (nonce, media_id, expires) VALUES (?, ?, ?)",
                       (nonce, media, now + ttl))

    @staticmethod
    def consume_nonce(db, media: str, nonce: str) -> bool:
        """Гасит nonce внутри транзакции шага. False -- нет такого или чужой/истёк."""
        cur = db.execute("DELETE FROM nonces3 WHERE nonce = ? AND media_id = ? AND expires >= ?",
                         (nonce, media, int(time.time())))
        return cur.rowcount == 1

    # -- группы и выпуски ------------------------------------------------------
    @staticmethod
    def effective(db, group_id: str | None, column: str):
        """Ближайшее непустое значение `column` вверх по дереву групп."""
        seen = set()
        current = group_id or ROOT_GROUP
        while current and current not in seen:
            seen.add(current)
            row = db.execute(f"SELECT parent, {column} FROM groups WHERE id = ?",
                             (current,)).fetchone()
            if row is None:
                current = ROOT_GROUP if current != ROOT_GROUP else None
                continue
            if row[column] is not None:
                return row[column]
            current = row["parent"] or (ROOT_GROUP if current != ROOT_GROUP else None)
        return None

    @staticmethod
    def latest_release(db, distribution: str):
        return db.execute("SELECT * FROM releases WHERE distribution = ? ORDER BY serial DESC"
                          " LIMIT 1", (distribution,)).fetchone()

    # -- сертификаты ------------------------------------------------------------
    @staticmethod
    def close_session(db, media: str, *, keep_login=False) -> dict:
        from . import event_fields
        row = db.execute("SELECT session_id,target_id,generation FROM employee_sessions WHERE media_id=?",
                         (media,)).fetchone()
        if keep_login:
            db.execute("UPDATE employee_sessions SET target_id=NULL, revision=NULL, lease_until=NULL"
                       " WHERE media_id=?", (media,))
        else:
            db.execute("DELETE FROM employee_sessions WHERE media_id=?", (media,))
        revoked = Store.revoke_certs_of(db, media)
        if not row or not row["session_id"] or not row["target_id"]:
            return dict(revoked_certs=revoked)
        return dict(resource=row["target_id"], generation=row["generation"], revoked_certs=revoked,
                    connection=event_fields.connection_id(row["session_id"], row["generation"]))

    @staticmethod
    def suspend_assignments(db, media: str, *, permanent=False) -> dict:
        # При сужении области оставляем версию подписанного пакета для
        # защиты от повтора. Для каждого ресурса нужно новое одобрение.
        impact = Store.close_session(db, media)
        for table in ("approvals", "targets"):
            db.execute(f"DELETE FROM {table} WHERE media_id=?", (media,))
        if permanent:
            db.execute("UPDATE media SET blocked=1,state='revoked' WHERE media_id=?", (media,))
            db.execute("DELETE FROM work_assignments WHERE media_id=?", (media,))
            db.execute("DELETE FROM pending_factor WHERE media_id=?", (media,))
            db.execute("UPDATE activations SET expires=0 WHERE media_id=? AND used_by IS NULL", (media,))

        return impact

    @staticmethod
    def revoke_certs_of(db, media: str) -> int:
        now = int(time.time())
        cur = db.execute("UPDATE certs SET revoked_at = ? WHERE media_id = ? AND revoked_at IS NULL"
                         " AND not_after > ?", (now, media, now))
        return cur.rowcount

    def revoked_certs(self) -> list[tuple[int, int]]:
        now = int(time.time())
        with self.tx() as db:
            rows = db.execute("SELECT serial, revoked_at FROM certs WHERE revoked_at IS NOT NULL"
                              " AND not_after > ?", (now,)).fetchall()
        return [(int(r["serial"]), int(r["revoked_at"])) for r in rows]

    # -- счётчики команд администратора -----------------------------------------
    @staticmethod
    def advance_counter(db, key_id: str, counter: int) -> bool:
        row = db.execute("SELECT counter FROM admin_counters WHERE key_id = ?", (key_id,)).fetchone()
        if row is not None and counter <= row["counter"]:
            return False
        db.execute("INSERT INTO admin_counters (key_id, counter) VALUES (?, ?)"
                   " ON CONFLICT(key_id) DO UPDATE SET counter = excluded.counter",
                   (key_id, counter))
        return True
