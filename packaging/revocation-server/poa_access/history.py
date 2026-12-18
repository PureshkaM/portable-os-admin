"""Независимая история для небольшого реестра. Один каталог блокировок для всех узлов."""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import checkpoint
from .migrate import TABLES

TRACKED = (set(TABLES) - checkpoint.VOLATILE) | {"employee_sessions"}
DOMAIN = b"access-history/1/"


def _json(obj):
    return json.dumps(obj, sort_keys=True, default=checkpoint._encode, separators=(",", ":")).encode()


def _hash(raw):
    return hashlib.sha256(raw).hexdigest()


def _state_digest(tables):
    # Совместимость с подтверждёнными до миграции снимками без настроек.
    if tables.get("service_settings") == []:
        tables = {k: v for k, v in tables.items() if k != "service_settings"}
    return _hash(_json(tables))


def _snapshot(db):
    result = {}
    for table in sorted(TRACKED):
        if table == "service_settings" and not db.columns(table):
            result[table] = []
            continue
        order = f" ORDER BY {db.rowid}" if table == "device_events" else ""
        rows = [dict(r) for r in db.execute(f"SELECT * FROM {table}" + order)]
        if not order:
            rows.sort(key=_json)
        result[table] = rows
    return result


class HistoryError(RuntimeError):
    pass


def _validate_recovery(db, admins, state_dir):
    """Файлы и закреплённые открытые ключи проверяются до снятия запрета."""
    from types import SimpleNamespace
    from . import assignment, authority, canon, v3

    try:
        for record in db.execute("SELECT key_id,policy FROM permissions WHERE revoked=0"):
            policy = json.loads(record["policy"])
            key = record["key_id"]
            if policy.get("login_public"):
                raw = canon.unb64(policy["login_public"])
                authority.login_public_key(raw)
            else:
                raw = assignment.raw_public(admins[key])
            if _hash(raw)[:16] != key:
                raise HistoryError("Не подтверждён ключ администратора")
        handler = SimpleNamespace(admins=admins)
        for record in db.execute("SELECT m.* FROM media m JOIN issuance i ON m.media_id=i.media_id"
                                 " WHERE m.state='ok' AND m.blocked=0"):
            v3._evidence(handler, db, record)
            bundle = v3._assignment_bundle(db, record["media_id"])
            if bundle is not None:
                assignment.verify_bundle(bundle, admins[record["owner"]], record["media_id"],
                                         record["assignment_key"])
        for row in db.execute("SELECT distribution,serial,files FROM releases"):
            if not state_dir or not v3.NAME_RE.fullmatch(row["distribution"]):
                raise HistoryError("Укажите каталог состояния с файлами выпусков")
            root = Path(state_dir).resolve(strict=True)
            folder = root / "releases" / row["distribution"] / str(row["serial"])
            files = json.loads(row["files"])
            if not files or not isinstance(files, dict) or folder.resolve(strict=True) != folder:
                raise HistoryError("Не подтверждён каталог выпуска")
            for name, digest in files.items():
                path = folder / name
                if (not v3.NAME_RE.fullmatch(name) or path.is_symlink() or not path.is_file()
                        or v3._file_sha256(path) != digest):
                    raise HistoryError("Не подтверждена контрольная сумма выпуска")
    except (OSError, KeyError, TypeError, ValueError, v3.Refused, assignment.AssignmentError) as exc:
        raise HistoryError("Не подтверждены ключи, назначения или файлы выпуска") from exc


class History:
    def __init__(self, path, key):
        self.path = Path(path)
        self.cipher = AESGCM(key)
        if len(key) != 32 or self.path.stat().st_mode & 0o077:
            raise PermissionError("Требуются ключ AES-256 и закрытый каталог истории")
        self.checked = {}
        self.pending = self.path / "pending"
        self.head = self.path / "head"

    @contextlib.contextmanager
    def _lock(self):
        with (self.path/"lock").open("rb") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            yield

    def _sync(self):
        fd = os.open(self.path, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _write(self, path, kind, value):
        nonce = secrets.token_bytes(12)
        raw = nonce + self.cipher.encrypt(nonce, _json(value), DOMAIN + kind)
        with path.open("xb") as file:
            file.write(raw)
            file.flush()
            os.fsync(file.fileno())
        self._sync()
        return _hash(raw)

    def _read(self, path, kind):
        raw = path.read_bytes()
        data = self.cipher.decrypt(raw[:12], raw[12:], DOMAIN + kind)
        return json.loads(data, object_hook=checkpoint._decode), _hash(raw)

    def _entry(self, n):
        return self.path / f"{n:016d}.sealed"

    def _status(self):
        if self.pending.exists():
            raise HistoryError("Обнаружена незавершённая фиксация. Требуется сверка")
        return self._read(self.head, b"head")[0]

    def _verify_chain(self, head):
        previous = head["base"]
        for serial in range(1, head["serial"] + 1):
            path = self._entry(serial)
            stat = path.stat()
            identity = (stat.st_ino, stat.st_ctime_ns, stat.st_size, previous)
            cached = self.checked.get(serial)
            if not cached or cached[0] != identity:
                record, digest = self._read(path, b"delta")
                if record["serial"] != serial or record["previous"] != previous:
                    raise HistoryError("Разрыв истории подтверждений")
                cached = self.checked[serial] = (identity, digest)
            previous = cached[1]
        if previous != head["digest"]:
            raise HistoryError("Не подтверждена актуальность истории")

    def _prepare(self, db, prev, old, current, *, rotate=False):
        delta = {k: v for k, v in current.items() if old.get(k) != v}
        number = prev["serial"] + 1
        epoch = secrets.token_hex(16) if rotate else prev["epoch"]
        record = dict(previous=prev["digest"], changes=delta, serial=number, epoch=epoch)
        digest = self._write(self._entry(number), b"delta", record)
        from . import authority
        operators = [r["key_id"] for r in current["permissions"] if authority.allows(db, r["key_id"], "restore")]
        values = dict(digest=digest, epoch=epoch, serial=number, state=_state_digest(current),
                      base=prev["base"], operators=operators)
        self._write(self.pending, b"head", values)
        db.execute("INSERT INTO history_anchor VALUES (1,?,?,?) ON CONFLICT(id) DO UPDATE SET"
                   " epoch=excluded.epoch,serial=excluded.serial,digest=excluded.digest",
                   (epoch, number, digest))

    def _publish(self):
        os.replace(self.pending, self.head)
        self._sync()

    def initialize(self, store, files, base, backup_key, trusted):
        """Первичная привязка сразу после снятия проверенной копии под остановленной службой."""
        tables = checkpoint.verified(files, base, backup_key, trusted)
        (self.path/"lock").touch(mode=0o600, exist_ok=False)
        with self._lock():
            with store.tx() as db:
                current = _snapshot(db)
                if any(sorted(current[t],key=_json) != sorted(rows,key=_json) for t,rows in tables.items()):
                    raise HistoryError("Состояние уже отличается от снимка")
                self._prepare(db, dict(serial=0, digest=base, base=base), tables, current, rotate=True)
            self._publish()
        store.database.history = self

    @staticmethod
    def _token(head):
        if not head.get("denials"):
            return head["digest"]
        return _hash(_json([head["digest"], head["denials"]]))

    @staticmethod
    def _apply_denials(db, denials):
        # При недоступной БД полномочия не предполагались. Сначала
        # проверяем их на последнем согласованном состоянии, затем
        # применяем ровно тот же временный запрет, что при штатном приёме.
        from types import SimpleNamespace
        from cryptography.hazmat.primitives.asymmetric import ed25519
        from . import canon, v3

        for denial in denials:
            raw = canon.unb64(denial["public"])
            key = _hash(raw)[:16]
            owner = ed25519.Ed25519PublicKey.from_public_bytes(raw)
            handler = SimpleNamespace(command_key=key, admins={key: owner})
            try:
                v3.reserve_denial(handler, db, dict(denial, allowed=False))
            except v3.Refused as exc:
                # Чужая область, неподтверждённая выдача и устаревший
                # запрос не имеют права менять доступ после восстановления.
                if exc.code not in (403, 404, 409):
                    raise

    @contextlib.contextmanager
    def transaction(self, database, *, denial=None):
        with self._lock():
            head = self._status()
            if (self.path/"paused").exists():
                raise HistoryError("Обслуживание остановлено до сверки")
            self._verify_chain(head)
            queued = head.get("denials", [])
            if denial is not None and denial not in queued:
                # Обновляем зашифрованный указатель под общей блокировкой
                # до первого обращения к БД. Сбой оставляет запрет на сверку.
                head = dict(head, denials=queued + [denial])
                self._write(self.pending, b"head", head)
                self._publish()
            with database._transaction() as db:
                marker = db.execute("SELECT * FROM history_anchor WHERE id=1").fetchone()
                if not marker or any(marker[k] != head[k] for k in ("epoch", "serial", "digest")):
                    raise HistoryError("Копия устарела или узел выведен из обслуживания")
                old = _snapshot(db)
                if _state_digest(old) != head["state"]:
                    raise HistoryError("Реестр или журнал изменены вне службы")
                if queued:
                    self._apply_denials(db, queued)
                try:
                    yield db
                except Exception as exc:
                    from .v3 import Refused
                    if denial is not None and isinstance(exc, Refused) and exc.code < 500:
                        # Окончательный отказ уже известен. Откат не должен
                        # превращать его в отложенную команду.
                        self._write(self.pending, b"head", dict(head, denials=queued))
                        self._publish()
                    raise
                current = _snapshot(db)
                changed = current != old or bool(head.get("denials"))
                if changed:
                    self._prepare(db, head, old, current)
            if changed:
                self._publish()

    def token(self):
        """Маркер последнего подтверждённого состояния для независимого хранения."""
        with self._lock():
            return self._token(self._status())

    def reconcile(self, files, base, backup_key, trusted, signer, empty_database, expected):
        with self._lock():
            head = self._status()
            if not expected or expected != self._token(head) or base != head["base"]:
                raise HistoryError("Не подтверждена последняя версия")
            actor = checkpoint._identity(signer)
            trusted[actor].verify(signer.sign(DOMAIN + expected.encode()), DOMAIN + expected.encode())
            if actor not in head["operators"]:
                raise PermissionError
            # При потере части архива повтор допускается после возврата подлинных файлов.
            (self.path/"paused").touch(mode=0o600, exist_ok=True)
            self._sync()
            data = checkpoint.verified(files, base, backup_key, trusted)
            previous = base
            for i in range(1, head["serial"]+1):
                record, digest = self._read(self._entry(i), b"delta")
                if record["serial"] != i or record["previous"] != previous or set(record["changes"]) - TRACKED:
                    raise HistoryError("Нарушена последовательность изменений")
                data.update(record["changes"])
                previous = digest
            if previous != head["digest"] or _state_digest(data) != head["state"]:
                raise HistoryError("Не совпадает итог сверки")
            tables = {k:v for k,v in data.items() if k != "employee_sessions"}
            store = checkpoint.materialize(tables, expected, trusted, signer, empty_database)
            with store.tx() as db:
                self._apply_denials(db, head.get("denials", ()))
                self._prepare(db, head, data, _snapshot(db), rotate=True)
            self._publish()
            store.database.history = self
            paused = self.path / "paused"
            paused.write_text(self._status()["digest"], encoding="ascii")
            self._sync()
            return store

    def resume(self, database, trusted, signer, *, state_dir=None, admins=None):
        """Явное решение после проверки файлов и внешних зависимостей всего кластера."""
        from . import authority
        from .store import Store
        with self._lock():
            head = self._status()
            actor = checkpoint._identity(signer)
            trusted[actor].verify(signer.sign(DOMAIN + head["digest"].encode()), DOMAIN + head["digest"].encode())
            self._verify_chain(head)
            with database._transaction() as db:
                row = db.execute("SELECT * FROM history_anchor WHERE id=1").fetchone()
                if (not row or row["digest"] != head["digest"] or (self.path/"paused").read_text() != head["digest"]
                        or _state_digest(_snapshot(db)) != head["state"] or not authority.allows(db,actor,"restore")):
                    raise HistoryError("Нет проверенного восстановления")
                _validate_recovery(db, trusted if admins is None else admins, state_dir)
                old = _snapshot(db)
                Store.log(db, "service_resumed", admin=actor)
                self._prepare(db,head,old,_snapshot(db))
            self._publish()
            (self.path/"paused").unlink()
            self._sync()


def main():
    """Операторский инструмент. Все секреты читаются только из закрытых файлов."""
    import argparse
    from cryptography.hazmat.primitives import serialization
    from .db import Database
    from .store import Store

    parser = argparse.ArgumentParser(description="Снимок, сверка и возобновление работы службы")
    parser.add_argument("action", choices=("init", "head", "restore", "resume"))
    parser.add_argument("--history", required=True, type=Path)
    parser.add_argument("--history-key", required=True, type=Path)
    parser.add_argument("--db")
    parser.add_argument("--state", type=Path, help="Каталог состояния службы с подкаталогом releases")
    parser.add_argument("--admins", type=Path, help="Каталог открытых командных ключей службы")
    parser.add_argument("--snapshot", type=Path)
    parser.add_argument("--snapshot-key", type=Path)
    parser.add_argument("--operator", type=Path, help="Закрытый ключ системного администратора в PEM")
    parser.add_argument("--trusted", type=Path, help="Независимый каталог доверенных публичных ключей")
    parser.add_argument("--base")
    parser.add_argument("--expected")
    args = parser.parse_args()
    os.umask(0o077)

    def private(path):
        if not path or path.is_symlink() or path.stat().st_mode & 0o077:
            parser.error("Нужен закрытый файл ключа без группового и общего доступа")
        return path.read_bytes()

    journal = History(args.history, private(args.history_key))
    if args.action == "head":
        print(journal.token())
        return
    if not args.db or not args.trusted:
        parser.error("Укажите БД и каталог доверенных ключей операторов")
    signer = serialization.load_pem_private_key(private(args.operator), password=None)
    trusted = {}
    for path in args.trusted.glob("*.pem"):
        public = serialization.load_pem_public_key(path.read_bytes())
        raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        trusted[_hash(raw)[:16]] = public
    if checkpoint._identity(signer) not in trusted:
        parser.error("Ключ оператора не подтверждён")
    if args.action == "resume":
        if not args.admins or not args.admins.is_dir():
            parser.error("Нужен каталог командных ключей службы --admins")
        admins = {}
        for path in args.admins.glob("*.pem"):
            if path.is_symlink() or not path.is_file():
                parser.error("Недопустимый файл командного ключа")
            public = serialization.load_pem_public_key(path.read_bytes())
            raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            admins[_hash(raw)[:16]] = public
        journal.resume(Database(args.db), trusted, signer, state_dir=args.state, admins=admins)
    else:
        if not args.snapshot:
            parser.error("Укажите путь к снимку")
        key = private(args.snapshot_key)
        if key == private(args.history_key) or len(key) != 32:
            parser.error("Для копии нужен отдельный ключ длиной 32 байта")
        if args.action == "init":
            store = Store(args.db)
            base = checkpoint.checkpoint(store, signer, key, args.snapshot)
            journal.initialize(store, [args.snapshot], base, key, trusted)
            print("base", base)
        else:
            journal.reconcile([args.snapshot], args.base, key, trusted, signer, args.db, args.expected)
            print("Сверка завершена. Обслуживание остановлено до проверки файлов и команды resume.")
    print("head", journal.token())


if __name__ == "__main__":
    main()
