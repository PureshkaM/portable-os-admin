#!/usr/bin/env python3
"""Очередь событий ИБ на носителе (LIVE-2.0, этап Э20).

Правила (`docs/THREAT-MODEL.md`, приложение В):

* очередь лежит в разделе журналов (`/var/log/poa-events`, только root): до
  разблокировки LUKS ничего не пишется;
* событие -- код каталога, номер `seq`, время, `boot_id`, короткие параметры;
* очередь **не перезаписывается**, пока сервер не подтвердил приём: удаляется
  только подтверждённое (`ack`);
* при заполнении информационные события («И») перестают записываться, важные
  пишутся в резерв (`RESERVE`).

Командная строка для служб и скриптов носителя::

    poa-event E01 slot=A fails=0
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import re
import ipaddress
import os
import sys
import time

QUEUE_DIR = os.environ.get("POA_EVENTS_DIR", "/var/log/poa-events")
QUEUE = "queue.jsonl"
SEQ = "seq"
#: Предел очереди. Выгрузка идёт при каждом входе, так что очередь копится
#: только между сеансами -- предел нужен против лавины (сценарий F3).
LIMIT_BYTES = 4 << 20
#: Резерв сверх предела для важных событий.
RESERVE = 1 << 20
#: Информационные коды -- первыми перестают писаться при заполнении.
INFO_CODES = {"E01", "E02", "E05", "B01", "L02", "N01", "N02", "N03", "N06", "N09",
              "C02", "C06", "V01", "V02", "T01", "T05", "T06", "T10", "D04", "U01",
              "U02", "U03", "U07"}


def connection_id(session, generation):
    """Идентификатор для сопоставления журналов без вывода реквизитов сеанса."""
    return hashlib.sha256(f"work/{session}/{generation}".encode("ascii")).hexdigest()[:16]


def safe_fields(raw):
    """Только поля схемы. Свободный вывод программ, секреты и коды отбрасываются."""
    if not isinstance(raw, dict):
        return {}
    clean = {}
    choices = {
        "reason": {"idle", "logout", "denied", "disconnect", "session_expired", "blocked",
                   "assignment_changed", "selection_changed", "selection_failed", "tunnel_lost",
                   "rudesktop_stopped", "forbidden", "program_failed", "program_missing", "untrusted_boot"},
        "result": {"confirmed", "unconfirmed", "unsupported", "success", "failure"},
        "provider": {"rdp", "vnc", "rudesktop", "openvpn", "external-openvpn"},
        "slot": {"A", "B", "a", "b"},
    }
    formats = {
        "connection": "[a-f0-9]{16}",
        "vid": "[a-fA-F0-9]{4}", "pid": "[a-fA-F0-9]{4}", "machine": "[a-f0-9]{16}",
        "virt": "[a-z][a-z0-9_-]{0,20}", "version": "[0-9]{1,5}(?:[.][0-9]{1,5}){1,3}",
        "resource": "[a-zA-Z0-9_.-]{1,64}", "employee": "[a-zA-Z0-9_.-]{1,128}",
    }
    for key, value in raw.items():
        if type(value) not in (str, int):
            continue
        if key in choices and value in choices[key]:
            clean[key] = value
        elif key in formats and re.fullmatch(formats[key], str(value)):
            clean[key] = value
        elif key in {"n", "generation", "count", "delta", "fails", "serial"} and re.fullmatch(
                r"-?[0-9]{1,12}", str(value)):
            clean[key] = value
        elif key == "addr":
            try:
                clean[key] = str(ipaddress.ip_address(value))
            except ValueError:
                pass
    return clean


def verified_boot(value):
    return value if isinstance(value, str) and re.fullmatch(
        "[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", value) else None


def _boot_id() -> str:
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as handle:
            return handle.read().strip()
    except OSError:
        return ""


class Queue:
    def __init__(self, directory: str = QUEUE_DIR) -> None:
        self.directory = directory
        os.makedirs(directory, mode=0o700, exist_ok=True)
        self.path = os.path.join(directory, QUEUE)
        self.lock_path = os.path.join(directory, ".lock")

    def _locked(self):
        handle = open(self.lock_path, "a")
        fcntl.flock(handle, fcntl.LOCK_EX)
        return handle

    def _next_seq(self, floor=0) -> int:
        path = os.path.join(self.directory, SEQ)
        try:
            with open(path, encoding="ascii") as handle:
                value = int(handle.read().strip()) + 1
        except FileNotFoundError:
            value = max((row["seq"] for row in self._scan()[0]), default=0) + 1
        value = max(floor + 1, value)
        if not 0 < value < 2**63:
            raise ValueError("Недопустимый номер события")
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="ascii") as handle:
            handle.write(str(value))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        return value

    def append(self, code: str, params: dict | None = None, *, occurred_at: int | None = None) -> int | None:
        """Номер записанного события или None, если очередь полна для этого уровня."""
        stamp = int(time.time()) if occurred_at is None else occurred_at
        if type(stamp) is not int or not 0 < stamp < 2**63:
            raise ValueError("Недопустимое время события")
        with self._locked():
            size = os.path.getsize(self.path) if os.path.exists(self.path) else 0
            limit = LIMIT_BYTES if code in INFO_CODES else LIMIT_BYTES + RESERVE
            if size >= limit:
                self._note_overflow()
                return None
            seq = self._next_seq()
            record = {"seq": seq, "code": code, "t": stamp, "boot": _boot_id(),
                      "p": safe_fields(params)}
            with open(self.path, "ab+") as handle:
                # После внезапного обрыва оборванная строка не поглощает
                # первую исправную запись следующей загрузки.
                if size:
                    handle.seek(-1, os.SEEK_END)
                    if handle.read(1) != b"\n":
                        handle.write(b"\n")
                handle.write((json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n").encode())
                handle.flush()
                os.fsync(handle.fileno())
            return seq

    def recoveries(self, state, media):
        """Перенос несекретного результата из зашифрованного состояния в очередь."""
        import stat
        directory = os.path.dirname(state)
        for slot in range(1, 32):
            path = os.path.join(directory, f"recovery-{slot}")
            try:
                info = os.lstat(path)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                        or info.st_mode & 0o077 or info.st_size > 128):
                    continue
                with open(path, encoding="ascii") as stream:
                    fields = stream.read(129).split()
                if len(fields) != 4 or fields[:2] != [media, str(slot)] or not verified_boot(fields[3]):
                    continue
                when = int(fields[2])
                if not 0 < when < 2**63:
                    continue
                with self._locked():
                    rows = self._read()
                    if not any(r["code"] == "L05" and r["p"].get("n") == slot for r in rows):
                        if os.path.exists(self.path) and os.path.getsize(self.path) >= LIMIT_BYTES + RESERVE:
                            return
                        rows.append(dict(seq=self._next_seq(rows[-1]["seq"] if rows else 0), code="L05",
                                         t=when, boot=fields[3], p={"n": slot}))
                        self._replace(rows)
                    os.unlink(path)
            except (OSError, ValueError):
                continue

    def _overflow_count(self) -> int:
        try:
            with open(os.path.join(self.directory, "overflow"), encoding="ascii") as handle:
                first = handle.readline()
                # Старые маркеры содержали по строке «время размер» на каждый отказ.
                if first.startswith("count="):
                    return int(first[6:])
                return int(bool(first)) + sum(1 for _ in handle)
        except FileNotFoundError:
            return 0

    def _note_overflow(self) -> None:
        marker = os.path.join(self.directory, "overflow")
        count = min(self._overflow_count() + 1, 999_999_999_999)
        with open(marker + ".tmp", "w", encoding="ascii") as handle:
            handle.write(f"count={count}\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(marker + ".tmp", marker)

    def pending(self) -> list[dict]:
        with self._locked():
            return self._read()

    def _scan(self):
        rows, damaged = [], 0
        if not os.path.exists(self.path):
            return rows, damaged
        with open(self.path, "rb") as handle:
            for line in handle:
                if not line.strip():
                    continue
                try:
                    if len(line) > 8192:
                        raise ValueError
                    row = json.loads(line.decode("utf-8"))
                    if (not isinstance(row, dict) or type(row.get("seq")) is not int
                            or not 0 < row["seq"] < 2**63 or rows and row["seq"] <= rows[-1]["seq"]
                            or not isinstance(row.get("code"), str)
                            or not re.fullmatch(r"[A-Z][0-9]{2}", row["code"])
                            or type(row.get("t")) is not int or not 0 <= row["t"] < 2**63):
                        raise ValueError
                    rows.append(dict(seq=row["seq"], code=row["code"], t=row["t"],
                                     boot=verified_boot(row.get("boot")), p=safe_fields(row.get("p"))))
                except (ValueError, RecursionError):
                    damaged += 1
        return rows, damaged

    def _replace(self, rows):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            for event in rows:
                handle.write(json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, self.path)
        directory = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

    def _read(self) -> list[dict]:
        rows, damaged = self._scan()
        if damaged:
            # При невозможности записи оставляем исходную очередь на месте.
            rows.append(dict(seq=self._next_seq(rows[-1]["seq"] if rows else 0),
                             code="E07", t=int(time.time()), boot=verified_boot(_boot_id()),
                             p={"count": damaged}))
            self._replace(rows)
        return rows

    def ack(self, acked: int) -> None:
        """Удаляет подтверждённое сервером (seq <= acked). Остальное не трогается."""
        with self._locked():
            keep = [e for e in self._read() if e["seq"] > acked]
            omitted = self._overflow_count()
            if omitted:
                keep.append({"seq": self._next_seq(), "code": "E03", "t": int(time.time()),
                             "boot": _boot_id(), "p": {"count": omitted}})
            self._replace(keep)
            if omitted:
                os.unlink(os.path.join(self.directory, "overflow"))


def main(argv: list[str]) -> int:
    if not argv or len(argv[0]) != 3:
        print("использование: poa-event КОД [ключ=значение ...]", file=sys.stderr)
        return 2
    params = dict(arg.split("=", 1) for arg in argv[1:] if "=" in arg)
    Queue().append(argv[0], params)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
