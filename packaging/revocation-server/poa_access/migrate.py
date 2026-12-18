"""Перенос базы сервера из sqlite в PostgreSQL (Э17).

    python3 -m poa_access.migrate media.sqlite postgresql:///poa_access?host=/run/postgresql \\
        --role poa-revocation

Схема создаётся тем же `Store`, что и у работающей службы; строки
переносятся по общим столбцам, повторный запуск ничего не дублирует
(`ON CONFLICT DO NOTHING`). Порядок журнала и событий сохраняется: у sqlite
это rowid, у PostgreSQL -- столбец id, и счётчики после переноса
продолжаются с последнего номера. В конце -- сверка числа строк.
"""
from __future__ import annotations

import argparse
from contextlib import closing
from pathlib import Path
import sys

from .store import Store

#: Порядок не важен для ключей (внешних ключей нет), важен для читаемости.
TABLES = ("media", "nonces", "access", "link_history", "activations", "nonces3", "certs",
          "targets", "groups", "distributions", "releases", "device_events", "server_log",
          "history_anchor", "service_settings", "release_keys", "retired_signers", "decision_holds",
          "vaults", "recovery_use", "issuance", "decisions", "approvals", "pending_factor", "permissions", "receipts", "admin_counters", "target_versions", "work_assignments")
# После переноса базы действующие рабочие допуски требуют нового MFA.
#: Таблицы, чей порядок -- номер строки (sqlite rowid → PostgreSQL id).
ORDERED = {"device_events": "rowid", "server_log": "id"}


class MigrationError(Exception):
    pass


def migrate(sqlite_path: str, target: str, role: str | None = None) -> dict[str, int]:
    import sqlite3
    store = Store(target, role)
    with closing(sqlite3.connect(Path(sqlite_path).resolve(strict=True).as_uri()+"?mode=ro", uri=True)) as source:
        source.execute("PRAGMA query_only=ON")
        source.execute("PRAGMA trusted_schema=OFF")
        source.execute("BEGIN")
        source.row_factory = sqlite3.Row
        return _import(source, store)


def _import(source, store):
    present = {r[0] for r in source.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    counts: dict[str, int] = {}
    with store.tx() as db:
        if "history_anchor" in present and source.execute("SELECT 1 FROM history_anchor").fetchone():
            raise MigrationError("Для защищённой базы требуется сверка по независимой истории")
        fresh = not any(db.execute(f"SELECT 1 FROM {t} LIMIT 1").fetchone()
                        for t in TABLES if t != "groups")
        if fresh and "groups" in present and source.execute("SELECT 1 FROM groups WHERE id='root'").fetchone():
            db.execute("DELETE FROM groups WHERE id='root' AND parent IS NULL"
                       " AND distribution IS NULL AND allow_vm IS NULL")
        for table in TABLES:
            if table not in present:
                continue
            wanted = db.columns(table)
            columns = [r[1] for r in source.execute(f"PRAGMA table_info({table})") if r[1] in wanted]
            if not columns:
                raise MigrationError(f"Нет совместимых столбцов в {table}")
            if table in ORDERED:
                columns = ["id"] + [c for c in columns if c != "id"]
            select = ", ".join(f"{ORDERED[table]} AS id" if c == "id" and table in ORDERED else c
                               for c in columns)
            rows = source.execute(f"SELECT {select} FROM {table}").fetchall()
            marks = ", ".join("?" for _ in columns)
            for row in rows:
                written = db.execute(f"INSERT INTO {table} ({', '.join(columns)}) VALUES ({marks})"
                                     " ON CONFLICT DO NOTHING", tuple(row))
                if not written.rowcount:
                    where = " AND ".join(f"{c} IS NOT DISTINCT FROM ?" for c in columns)
                    if not db.execute(f"SELECT 1 FROM {table} WHERE {where}", tuple(row)).fetchone():
                        raise MigrationError(f"Конфликт существующей записи в {table}")
            if table in ORDERED:
                db.execute(f"SELECT setval(pg_get_serial_sequence('{table}', 'id'),"
                           f" COALESCE(MAX(id),0)+1,false) FROM {table}")
            counts[table] = len(rows)
        for table, expected in counts.items():
            got = db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            if got < expected:
                raise MigrationError(f"{table}: перенесено {got} строк из {expected}")
    return counts


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Перенос базы сервера доступа в PostgreSQL")
    parser.add_argument("sqlite")
    parser.add_argument("target")
    parser.add_argument("--role", default=None, help="владелец таблиц (SET ROLE)")
    args = parser.parse_args(argv)
    counts = migrate(args.sqlite, args.target, args.role)
    for table, count in counts.items():
        print(f"{table}: {count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
