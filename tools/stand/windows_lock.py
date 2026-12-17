"""Доверенная проверка штатной защиты одного сеанса Windows в UTM."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time
import uuid

UTM = "/Applications/UTM.app/Contents/MacOS/utmctl"
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


def observe(vm):
    vm = str(uuid.UUID(vm)).upper()
    challenge = secrets.token_hex(16)
    result = rf"C:\Windows\System32\config\systemprofile\poa-{challenge}.json"
    code = Path(__file__).with_name("windows_wts.ps1").read_text(encoding="utf-8")
    code = code.replace("@CHALLENGE@", challenge).replace("@RESULT@", result)
    until = time.monotonic() + 3.4
    subprocess.run([UTM, "exec", vm, "--cmd", POWERSHELL, "-NoProfile", "-NonInteractive",
                    "-Command", code], check=True, timeout=3, stdout=subprocess.DEVNULL)
    try:
        while time.monotonic() < until:
            reply = subprocess.run([UTM, "file", "pull", vm, result], capture_output=True, timeout=1)
            if not reply.returncode and reply.stdout:
                try:
                    record = json.loads(reply.stdout.decode("utf-8-sig"))
                except (UnicodeError, ValueError):
                    record = {}
                if record.get("challenge") == challenge:
                    return record["sessions"]
            time.sleep(.1)
        raise TimeoutError("Нет свежего ответа Windows")
    finally:
        subprocess.Popen([UTM, "exec", vm, "--cmd", POWERSHELL, "-NoProfile", "-NonInteractive",
                          "-Command", f"Remove-Item -LiteralPath '{result}' -ErrorAction SilentlyContinue"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def active(rows, account):
    matches = [r for r in rows if r["account"].casefold() == account.casefold()]
    if len(matches) != 1:
        return None
    row = matches[0]
    if (row["state"] == 0 and row["flags"] == 1 and int(row["logon"]) > 0
            and int(row["connected"]) > 0 and re.fullmatch("RDP-Tcp#[0-9]+", row["station"], re.I)):
        return row
    return None


def protected(before, rows):
    matches = [r for r in rows if r["account"].casefold() == before["account"].casefold()]
    if len(matches) != 1:
        return False
    row = matches[0]
    return (all(before[k] == row[k] for k in ("session", "logon", "connected"))
            and row["state"] == 4 and row["flags"] == 0
            and int(row["disconnected"]) >= int(before["connected"])
            and int(row["disconnected"]) > int(before["disconnected"]))


def relay(path, uid):
    """На хосте службы. Обмен идёт по стандартным потокам сеанса SSH."""
    import select
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packaging/revocation-server"))
    from poa_access.logind_lock import serve_requests

    def check(message):
        print(json.dumps(message), flush=True)
        if not select.select([sys.stdin], [], [], 3.7)[0]:
            return False
        return sys.stdin.readline(128) == message["challenge"] + "\n"

    serve_requests(path, check, uid, once=True, timeout=120)


def matches(message, binding):
    return (set(message) == set(binding) | {"challenge"}
            and all(type(message[k]) is type(v) and message[k] == v for k, v in binding.items())
            and isinstance(message["challenge"], str)
            and re.fullmatch("[a-f0-9]{32}", message["challenge"]) is not None)


def run(args):
    import shlex
    before = active(observe(args.vm), args.account)
    if not before:
        raise SystemExit("Не найден единственный активный сеанс RDP указанного сотрудника.")
    binding = dict(employee=args.employee, resource=args.resource, media=args.media, generation=args.generation)
    command = shlex.join(["python3", args.script, "relay", str(args.socket), str(args.uid)])
    with subprocess.Popen(["ssh", "-T", "-o", "BatchMode=yes", "--", args.host, command],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as channel:
        print("Проверка включена для одного отключения в течение 120 с.", flush=True)
        raw = channel.stdout.readline(2048)
        if not raw:
            raise SystemExit("Нет запроса блокировки.")
        request = json.loads(raw)
        confirmed = False
        if matches(request, binding):
            confirmed = protected(before, observe(args.vm))
        channel.stdin.write((request["challenge"] if confirmed else "unconfirmed") + "\n")
        channel.stdin.flush()
        if channel.wait(timeout=5) or not confirmed:
            raise SystemExit("Нет подтверждения Windows.")
        print("Windows подтвердила отключение и блокировку того же сеанса.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    for name in ("relay", "watch"):
        cmd = modes.add_parser(name)
        cmd.add_argument("socket", type=Path)
        cmd.add_argument("uid", type=int)
    for field in ("host", "script", "vm", "account", "employee", "media", "resource", "generation"):
        cmd.add_argument("--"+field, required=True, type=int if field == "generation" else str)
    args = parser.parse_args()
    if args.mode == "relay":
        relay(args.socket, args.uid)
    else:
        run(args)
