"""Адаптер Linux для выделенного графического сеанса на узле службы доступа."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import time

from . import canon


def properties(session):
    output = subprocess.check_output(["/usr/bin/loginctl", "show-session", session, "-p", "User",
                                      "-p", "Type", "-p", "Service", "-p", "LockedHint"],
                                     timeout=.5, text=True)
    return dict(line.split("=", 1) for line in output.splitlines() if "=" in line)


def lock_session(session, uid):
    if not re.fullmatch(r"[a-zA-Z0-9_]{1,48}", session) or type(uid) is not int or uid <= 0:
        return False

    def matches(data):
        return data.get("User") == str(uid) and data.get("Type") in ("x11", "wayland") and (
            data.get("Service") == "xrdp-sesman")

    if not matches(properties(session)):
        return False
    subprocess.run(["/usr/bin/loginctl", "lock-session", session], timeout=.5, check=True)
    until = time.monotonic() + 2
    while time.monotonic() < until:
        result = properties(session)
        if not matches(result):
            return False
        if result.get("LockedHint") == "yes":
            return True
        time.sleep(.1)
    return False


def serve(path, bindings, server_uid):
    def check(message):
        mapping = bindings[message["employee"]][message["resource"]]
        return lock_session(mapping["session"], mapping["uid"])

    serve_requests(path, check, server_uid)


def serve_requests(path, check, server_uid, *, once=False, timeout=None):
    if os.geteuid() != 0:
        raise PermissionError("Требуется системная служба на узле ресурса")
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(path))
        try:
            os.chmod(path, 0o600)
            if server_uid:
                os.chown(path, server_uid, -1)
            listener.listen(4)
            listener.settimeout(timeout)
            while True:
                with listener.accept()[0] as peer:
                    peer.settimeout(1)
                    uid = struct.unpack("3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                                            struct.calcsize("3i")))[1]
                    if uid != server_uid:
                        continue
                    try:
                        with peer.makefile("rb") as stream:
                            message = json.loads(stream.readline(2048))
                        if not isinstance(message, dict) or set(message) != {
                                "employee", "media", "resource", "generation", "challenge"}:
                            continue
                        if (not isinstance(message["challenge"], str) or not re.fullmatch(
                                "[0-9a-f]{32}", message["challenge"]) or type(message["generation"]) is not int):
                            continue
                        verified = check(message) is True
                        peer.sendall(canon.canonical({**message, "locked": verified}) + b"\n")
                        if once:
                            return
                    except (KeyError, ValueError, TypeError, OSError, subprocess.SubprocessError):
                        continue
        finally:
            path.unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("socket", type=Path)
    parser.add_argument("bindings", type=Path)
    parser.add_argument("--server-uid", type=int, required=True)
    args = parser.parse_args()
    if args.bindings.stat().st_uid or args.bindings.stat().st_mode & 0o022:
        parser.error("Нужен проверенный root-файл привязок без посторонней записи")
    serve(args.socket, json.loads(args.bindings.read_text()), args.server_uid)
