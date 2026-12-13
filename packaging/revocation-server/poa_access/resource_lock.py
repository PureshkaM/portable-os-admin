"""Подтверждение штатной блокировки через доверенный локальный адаптер ресурса."""
from __future__ import annotations

import os
import secrets
import socket
import stat
import struct
import time

from . import canon


def request(directory, *, employee, media, resource, generation):
    path = directory / "lock.sock"
    request = dict(employee=employee, media=media, resource=resource, generation=generation,
                   challenge=secrets.token_hex(16))
    try:
        try:
            endpoint = path.lstat()
        except FileNotFoundError:
            return "unsupported"
        if not stat.S_ISSOCK(endpoint.st_mode) or endpoint.st_uid not in (0, os.geteuid()):
            return "unconfirmed"
        with socket.socket(socket.AF_UNIX) as channel:
            end = time.monotonic() + 4
            channel.settimeout(4)
            channel.connect(str(path))
            if hasattr(socket, "SO_PEERCRED"):
                peer = channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                if struct.unpack("3i", peer)[1] not in (0, os.geteuid()):
                    return "unconfirmed"
            channel.sendall(canon.canonical(request) + b"\n")
            raw = b""
            while len(raw) < 2048 and b"\n" not in raw:
                channel.settimeout(max(.001, end - time.monotonic()))
                data = channel.recv(2048 - len(raw))
                if not data or time.monotonic() >= end:
                    return "unconfirmed"
                raw += data
            if raw == canon.canonical({**request, "locked": True}) + b"\n":
                return "confirmed"
    except (OSError, ValueError):
        pass
    return "unconfirmed"
