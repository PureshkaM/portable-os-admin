"""PostgreSQL из РЕД ОС 8.0c через штатную libpq и ctypes.

Команды службы передают значения отдельно от SQL. Одна транзакция
обрабатывает один шаг с блокировкой pg_advisory_xact_lock.
"""
from __future__ import annotations

import contextlib
import ctypes as c
from functools import lru_cache
import os
import re
from urllib.parse import urlsplit, parse_qsl

LOCK_KEY = 0x504F41
SERVER_VERSION = 160009
LIBPQ_VERSION = 170005


class DatabaseError(RuntimeError):
    """Сообщение без строки подключения, тела запроса и его параметров."""


class IntegrityError(DatabaseError):
    """Нарушение ограничения целостности."""


@lru_cache(maxsize=1)
def _library():
    pq = c.CDLL("/usr/lib64/libpq.so.5")
    ptr, text, num = c.c_void_p, c.c_char_p, c.c_int
    strings = c.POINTER(text)

    def bind(name, result, *args):
        fn = getattr(pq, name)
        fn.restype = result
        fn.argtypes = args

    bind("PQlibVersion", num)
    bind("PQconnectdbParams", ptr, strings, strings, num)
    bind("PQstatus", num, ptr)
    bind("PQserverVersion", num, ptr)
    bind("PQfinish", None, ptr)
    bind("PQexecParams", ptr, ptr, text, num, c.POINTER(c.c_uint), strings,
         c.POINTER(num), c.POINTER(num), num)
    bind("PQresultStatus", num, ptr)
    bind("PQresultErrorField", text, ptr, num)
    bind("PQclear", None, ptr)
    bind("PQcmdTuples", text, ptr)
    bind("PQntuples", num, ptr)
    bind("PQnfields", num, ptr)
    bind("PQfname", text, ptr, num)
    bind("PQftype", c.c_uint, ptr, num)
    bind("PQgetisnull", num, ptr, num, num)
    bind("PQgetvalue", text, ptr, num, num)
    if pq.PQlibVersion() != LIBPQ_VERSION:
        raise DatabaseError("Нужна библиотека libpq из утверждённого ISO РЕД ОС 8.0c")
    return pq


def _param(value):
    if value is None:
        return None
    if isinstance(value, bytes):
        return b"\\x" + value.hex().encode("ascii")
    if type(value) not in (str, int, float) or "\0" in str(value):
        raise ValueError("Недопустимый параметр PostgreSQL")
    return str(value).encode("utf-8")


def _decode(value, oid):
    if oid in (20, 21, 23, 26):
        return int(value)
    if oid == 17:
        if not value.startswith(b"\\x"):
            raise DatabaseError("Требуется шестнадцатеричный формат bytea")
        return bytes.fromhex(value[2:].decode("ascii"))
    if oid == 16:
        return value == b"t"
    return value.decode("utf-8")


class Row(dict):
    def __init__(self, names, values):
        super().__init__(zip(names, values))
        self._values = values

    def __getitem__(self, key):
        return self._values[key] if isinstance(key, int) else super().__getitem__(key)


class Cursor:
    def __init__(self, pq, result):
        size = pq.PQnfields(result)
        names = [pq.PQfname(result, col).decode() for col in range(size)]
        types = [pq.PQftype(result, col) for col in range(size)]
        self.rowcount = int(pq.PQcmdTuples(result) or b"0")
        # Все строки копируются до освобождения PGresult.
        self._rows = iter([Row(names, [
            None if pq.PQgetisnull(result, row, col) else _decode(pq.PQgetvalue(result, row, col), oid)
            for col, oid in enumerate(types)]) for row in range(pq.PQntuples(result))])

    def fetchone(self):
        return next(self._rows, None)

    def fetchall(self):
        return list(self._rows)

    def __iter__(self):
        return self._rows


class Connection:
    def __init__(self, pq, raw):
        self.pq, self.raw = pq, raw

    def execute(self, sql, params=()):
        if not self.raw:
            raise DatabaseError("Соединение закрыто")
        params = tuple(params)
        if sql.count("?") != len(params) or "\0" in sql:
            raise ValueError("Неверное число параметров PostgreSQL")
        ids = iter(range(1, len(params) + 1))
        statement = re.sub(r"\?", lambda _: f"${next(ids)}", sql).encode("utf-8")
        values = (c.c_char_p * len(params))(*map(_param, params))
        pq = self.pq
        result = pq.PQexecParams(self.raw, statement, len(params), None, values, None, None, 0)
        if not result:
            raise DatabaseError("Нет ответа PostgreSQL")
        try:
            if pq.PQresultStatus(result) not in (1, 2):  # PGRES_COMMAND_OK, PGRES_TUPLES_OK
                state = pq.PQresultErrorField(result, ord("C")) or b"unknown"
                error = IntegrityError if state.startswith(b"23") else DatabaseError
                raise error("Ошибка PostgreSQL, SQLSTATE " + state.decode("ascii", "replace"))
            return Cursor(pq, result)
        finally:
            pq.PQclear(result)

    def columns(self, table):
        rows = self.execute("SELECT column_name FROM information_schema.columns"
                            " WHERE table_schema=current_schema() AND table_name=?", (table,))
        return {r[0] for r in rows}

    def ddl(self, statement):
        self.execute(statement)


class Database:
    def __init__(self, target, role: str | None = None):
        target = str(target)
        if not target.startswith(("postgresql://", "postgres://")) or "\0" in target:
            raise ValueError("Укажите postgresql://. Старый файл можно перенести через poa_access.migrate.")
        parts = urlsplit(target)
        if (parts.password is not None or any(k.lower() == "password" for k, _ in parse_qsl(parts.query))
                or parts.fragment or not parts.path.strip("/")):
            raise ValueError("Нужна база PostgreSQL без пароля в адресе")
        if role and not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_-]{0,62}", role):
            raise ValueError("Неверное имя роли PostgreSQL")
        self.target, self.role, self.history = target, role, None

    @contextlib.contextmanager
    def connect(self):
        pq = _library()
        settings = {"dbname": self.target, "client_encoding": "UTF8"}
        path = os.environ.get("POA_DB_PASSWORD_FILE")
        if path:
            with open(path, encoding="utf-8") as handle:
                settings["password"] = handle.read().strip()
        vector = c.c_char_p * (len(settings) + 1)
        raw = pq.PQconnectdbParams(vector(*map(_param, settings)), vector(*map(_param, settings.values())), 1)
        if not raw:
            raise DatabaseError("Не удалось создать подключение PostgreSQL")
        conn = Connection(pq, raw)
        try:
            if pq.PQstatus(raw) != 0:
                raise DatabaseError("Служба PostgreSQL недоступна или вход отклонён")
            if pq.PQserverVersion(raw) != SERVER_VERSION:
                raise DatabaseError("Нужна версия PostgreSQL из утверждённого ISO РЕД ОС 8.0c")
            conn.execute("SET client_min_messages TO warning")
            yield conn
        finally:
            conn.raw = None
            pq.PQfinish(raw)

    @contextlib.contextmanager
    def tx(self):
        if self.history is not None:
            with self.history.transaction(self) as db:
                yield db
            return
        with self._transaction() as db:
            if db.columns("history_anchor") and db.execute("SELECT 1 FROM history_anchor").fetchone():
                raise RuntimeError("Требуется независимая история состояния")
            yield db

    @contextlib.contextmanager
    def _transaction(self):
        with self.connect() as conn:
            conn.execute("BEGIN")
            try:
                if self.role:
                    conn.execute(f'SET LOCAL ROLE "{self.role}"')
                conn.execute("SET LOCAL bytea_output = 'hex'")
                conn.execute("SELECT pg_advisory_xact_lock(?)", (LOCK_KEY,))
                yield conn
                conn.execute("COMMIT")
            except BaseException:
                with contextlib.suppress(DatabaseError):
                    conn.execute("ROLLBACK")
                raise
