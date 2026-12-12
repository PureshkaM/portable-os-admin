"""Настройка клиента RuDesktop 3 для одного подписанного назначения."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from poa_assignment import rudesktop_server

BINARY = "/usr/bin/rudesktop"
SLICE = "poarudesktop.slice"
DISPATCHER = "rudesktop.service"
GRANT_MARKER = "/run/poa/rudesktop-grant"
PROFILES = Path("/var/lib/poa/rudesktop-operator")
GUI_HOME = "/run/poa-rudesktop-home"


def profile_path(server):
    return PROFILES / hashlib.sha256(rudesktop_server(server).encode("ascii")).hexdigest()


def command(home, *args):
    result = subprocess.run([BINARY, *args], env={"HOME": str(home), "PATH": "/usr/bin:/bin"},
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True,
                            timeout=12, text=True)
    return result.stdout.strip()


def configure(home, server):
    if rudesktop_server(command(home, "--get-server")) != server:
        command(home, "--rz", server)
    if rudesktop_server(command(home, "--get-server")) != server:
        raise ValueError("Сервер RuDesktop не применён")


def set_option(home, name, value):
    import tomllib  # Python 3.11 в образе РЕД ОС 8

    command(home, "--set-option", name, value)
    with (Path(home) / ".config/rudesktop/RuDesktop2.toml").open("rb") as handle:
        options = tomllib.load(handle).get("options", {})
    default = "N" if name == "allow-always-relay" else "Y"
    if options.get(name, default) != value:
        raise ValueError("Опция RuDesktop не применилась")


def prepare(server, uid, relay):
    server = rudesktop_server(server)
    if uid <= 0 or not os.path.ismount("/root/.config/rudesktop") or not os.path.ismount("/var/lib/poa"):
        raise ValueError("Не подключено постоянное состояние носителя")
    configure("/root", server)
    set_option("/root", "enable-incoming-connections", "N")
    set_option("/root", "allow-always-relay", relay)

    # Отдельный профиль оператора. Привилегированная команда --rz работает
    # только с новым, закрытым от оператора временным каталогом.
    dest = profile_path(server)
    PROFILES.mkdir(mode=0o700, exist_ok=True)
    if not dest.exists():
        with tempfile.TemporaryDirectory(dir=PROFILES) as tmp:
            configure(tmp, server)
            config = Path(tmp) / ".config/rudesktop"
            for path in config.rglob("*"):
                os.chown(path, uid, -1, follow_symlinks=False)
            os.chown(config, uid, -1)
            config.rename(dest)


def wait_dispatcher():
    # Type=exec подтверждает только execve. GUI 3.0.1563 запрашивает
    # разрешения у диспетчера через /tmp/RuDesktop/ipcv2.
    until = time.monotonic() + 25
    while time.monotonic() < until:
        with socket.socket(socket.AF_UNIX) as ipc:
            if ipc.connect_ex("/tmp/RuDesktop/ipcv2") == 0:
                return
        time.sleep(0.1)
    raise TimeoutError("Не готов IPC RuDesktop")


def operator(server, relay, peer):
    home = os.environ["HOME"]
    if os.geteuid() == 0 or not re.fullmatch(r"[0-9]{0,20}", peer):
        raise ValueError("Некорректный запуск окна оператора")
    if rudesktop_server(command(home, "--get-server")) != rudesktop_server(server):
        raise ValueError("Сервер в профиле оператора отличается от назначения")
    set_option(home, "allow-always-relay", relay)
    os.execv(BINARY, [BINARY, "--connect", peer] if peer else [BINARY])


def work_options(server, uid):
    return [f"--slice={SLICE}", "-p", "KillMode=control-group", "-p", "ExitType=cgroup",
            "-p", "TimeoutStopSec=3", "-p", "PrivateTmp=yes",
            "-p", f"JoinsNamespaceOf={DISPATCHER}", "-p", f"BindsTo={DISPATCHER}",
            "-p", f"After={DISPATCHER}", "-p", "ProtectControlGroups=yes",
            "-p", f"TemporaryFileSystem={GUI_HOME}:uid={uid},mode=0700",
            "-p", f"BindPaths={profile_path(server)}:{GUI_HOME}/.config/rudesktop",
            f"--setenv=HOME={GUI_HOME}", f"--setenv=XDG_CONFIG_HOME={GUI_HOME}/.config"]


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--wait-ipc"]:
            wait_dispatcher()
        elif sys.argv[1] == "--operator" and len(sys.argv) == 5 and sys.argv[3] in ("Y", "N"):
            operator(*sys.argv[2:])
        elif len(sys.argv) == 4 and sys.argv[3] in ("Y", "N"):
            prepare(sys.argv[1], int(sys.argv[2]), sys.argv[3])
        else:
            raise ValueError("Некорректный режим RuDesktop")
    except (OSError, ValueError, subprocess.SubprocessError):
        sys.exit("Не удалось применить конфигурацию RuDesktop")
