"""Утверждаемые с образом сценарии. Из сети поступает только ссылка на версию."""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import subprocess
from pathlib import Path

PROFILES = Path("/usr/lib/poa-access/programs.json")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,62}")
STAGES = ("prepare", "ready", "cleanup")


def validate(profiles, packages):
    if not isinstance(profiles, list) or len(profiles) > 16:
        raise ValueError("Нужен список до 16 программ.")
    known = set()
    for profile in profiles:
        if not isinstance(profile, dict) or set(profile) != {"name", "package", "binary", "version", "actions"}:
            raise ValueError("Нужны имя, пакет, команда, версия и действия.")
        if any(not isinstance(profile[k], str) or not NAME.fullmatch(profile[k])
               for k in ("name", "version", "package", "binary")):
            raise ValueError("Неверное имя программы, файла или версии.")
        if profile["name"] in known or profile["package"] not in packages:
            raise ValueError("Проверьте уникальность имени и наличие выбранного пакета.")
        known.add(profile["name"])
        actions = profile["actions"]
        if not isinstance(actions, list) or len(actions) > 12:
            raise ValueError("Для одной программы допускается до 12 действий.")
        for action in actions:
            if (not isinstance(action, dict) or set(action) != {
                    "event", "version", "enabled", "timeout", "python", "sha256"}
                    or action["event"] not in STAGES or type(action["enabled"]) is not bool
                    or type(action["timeout"]) is not int or not 1 <= action["timeout"] <= 30
                    or not isinstance(action["version"], str) or not NAME.fullmatch(action["version"])
                    or not isinstance(action["python"], str) or not 0 < len(action["python"].encode()) <= 32768
                    or action["sha256"] != hashlib.sha256(action["python"].encode()).hexdigest()):
                raise ValueError("Проверьте событие, версию, тайм-аут и SHA-256 скрипта.")
    return profiles


def reference(profile):
    raw = json.dumps(profile, sort_keys=True, separators=(",", ":")).encode()
    return profile["name"] + "@" + profile["version"] + "#" + hashlib.sha256(raw).hexdigest()


def resolve(target, path=PROFILES):
    profiles = json.loads(path.read_text())
    validate(profiles, [p["package"] for p in profiles])
    for profile in profiles:
        if reference(profile) == target.get("program"):
            binary = "/usr/bin/" + profile["binary"]
            if os.access(binary, os.X_OK) and not os.path.islink(binary):
                return profile
    raise ValueError("Неизвестный профиль или отсутствует клиент.")


def context(target):
    return json.dumps({k: target[k] for k in ("host", "port", "pin")}, separators=(",", ":"))


def execute(profile, stage, target, active, debug, run=subprocess.run):
    for action in profile["actions"]:
        if action["event"] != stage or not action["enabled"]:
            continue
        if not active():
            raise ValueError("Допуск прекращён.")
        unit = "poa-action-" + secrets.token_hex(10)
        props = ["DynamicUser=yes", "SystemCallErrorNumber=EPERM", "LimitCORE=0", "PrivateNetwork=yes", "PrivateDevices=yes", "PrivateTmp=yes",
                 "ProtectHome=yes", "ProtectSystem=strict", "ProtectProc=invisible", "ProcSubset=pid",
                 "NoNewPrivileges=yes", "CapabilityBoundingSet=", "RestrictNamespaces=yes",
                 "RestrictAddressFamilies=AF_UNIX", "SystemCallFilter=@system-service", "SystemCallFilter=~@network-io", "MemoryMax=128M",
                 "TasksMax=8", "CPUQuota=50%", "KillMode=control-group", "TimeoutStopSec=1s",
                 "TemporaryFileSystem=/etc:ro /var:ro /run:ro", "WorkingDirectory=/tmp",
                 "UMask=0077",
                 f"RuntimeMaxSec={action['timeout']}s"]
        argv = ["systemd-run", "--quiet", "--collect", "--wait", "--pipe", "--unit=" + unit,
                "--setenv=POA_TARGET_JSON=" + context(target)]
        for prop in props:
            argv += ["-p", prop]
        debug(stage)
        try:
            result = run([*argv, "--", "/usr/bin/python3", "-I", "-"], input=action["python"].encode(),
                         timeout=action["timeout"] + 3, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            debug("timeout")
            raise ValueError("Истекло время действия.") from None
        if not active() or result.returncode:
            debug("failure")
            raise ValueError("Не удалось выполнить действие программы.")
