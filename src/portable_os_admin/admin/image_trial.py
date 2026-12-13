"""Локальная ручная проверка подписанного выпуска. ВМ не получает сеть хоста."""
from __future__ import annotations

import json
import os
import pwd
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from ..config.schema import InstallConfig
from ..container import ContainerManager
from ..errors import InstallError
from ..install import distribution
from ..install.devices import DeviceLister
from ..install.installer import MIN_IMAGES_PARTITION_MB
from ..session import AdminSession
from .media_release import MediaReleaseService

EVENTS = {
    "light": "Включена светлая тема", "dark": "Включена тёмная тема",
    "page_wait": "Ожидание сети или сервера", "page_wifi": "Выбор сети",
    "page_activate": "Активация", "page_totp": "Запрос одноразового кода",
    "page_targets": "Выбор рабочего места", "page_again": "Возврат к подключению",
    "wifi": "Поиск беспроводных сетей", "join_wifi": "Запрошено подключение к Wi-Fi",
    "denied": "Получен отказ в продлении", "ready": "Служба запущена", "window": "Окно подключения готово",
    "offline": "Нет сети", "portal": "Нужен вход в сеть", "open": "Сеть доступна",
    "login": "Запрошен вход", "select": "Запрошен допуск", "granted": "Получен допуск",
    "closed": "Доступ закрыт", "started": "Запущен клиент", "failure": "Операция отклонена",
    "prepare": "Подготовка программы", "cleanup": "Очистка", "timeout": "Истекло время действия",
}


def decode_event(raw):
    if not raw or len(raw) > 256:
        return None
    try:
        item = json.loads(raw)
        if not isinstance(item, dict) or set(item) != {"event"}:
            return None
        return EVENTS.get(item["event"])
    except (ValueError, TypeError, RecursionError):
        return None


def firmware():
    for directory in ("/usr/share/edk2/ovmf", "/usr/share/OVMF", "/usr/share/edk2/x64"):
        for suffix in ("", "_4M"):
            paths = [Path(directory) / f"OVMF_{part}{suffix}.fd" for part in ("CODE", "VARS")]
            if all(p.is_file() for p in paths):
                return paths
    raise InstallError("Установите edk2-ovmf с установочного ISO.")


def command(code, variables, image, channel=None):
    args = ["/usr/bin/qemu-system-x86_64", "-no-user-config", "-nodefaults",
            "-machine", "q35,accel=kvm:tcg", "-m", "3072", "-smp", "2",
            "-display", "gtk", "-device", "virtio-vga", "-nic", "none",
            "-monitor", "none", "-serial", "none", "-no-reboot",
            "-drive", f"if=pflash,format=raw,readonly=on,file={code}",
            "-drive", f"if=pflash,format=raw,file={variables}",
            "-device", "qemu-xhci", "-device", "usb-tablet", "-device", "usb-kbd",
            "-drive", f"if=none,id=stick,format=raw,file={image}",
            "-device", "usb-storage,drive=stick,bootindex=1"]
    if channel is not None:
        args += ["-device", "virtio-serial-pci", "-chardev", f"socket,id=events,fd={channel}",
                 "-device", "virtserialport,chardev=events,name=org.access.events"]
    return args


def check_loop(device, identity):
    if not device or device.kind != "loop" or device.loop_file != identity or not identity:
        raise InstallError("Устройство не принадлежит текущей проверке.")


class Trial:
    def __init__(self, origin, directory, emit=None):
        self.origin = origin
        self.directory = directory
        self.emit = emit
        self.stop = threading.Event()
        self.writer = None
        self.phrase = "Aa1!" + secrets.token_hex(8)

    def abort(self):
        self.stop.set()
        if self.writer:
            self.writer.abort()

    def verify(self, metadata):
        self.origin.require_open()
        verdict = distribution.verify_distribution(self.directory, self.origin.container.admin_secret,
                                                   expected=metadata)
        if verdict.status != distribution.SIGNED_BY_THIS_CONTAINER:
            raise InstallError("Подпись выпуска не подтверждена.")
        return verdict

    def run(self):
        metadata = distribution.read_metadata(self.directory)
        self.verify(metadata)
        if metadata.arch not in ("x86_64", "amd64"):
            raise InstallError("Для этой проверки нужен выпуск x86_64.")
        if not Path("/usr/bin/qemu-system-x86_64").is_file():
            raise InstallError("Установите qemu-system-x86 и qemu-ui-gtk с ISO.")
        code, template = firmware()
        uid = int(os.getenv("PKEXEC_UID") or os.getenv("SUDO_UID") or os.getuid())
        if uid <= 0 or os.geteuid() != 0:
            raise InstallError("Откройте приложение из сеанса обычного пользователя через polkit.")
        account = pwd.getpwuid(uid)
        disk = InstallConfig.from_dict(metadata.config).disk
        mib = sum((disk.esp_partition_mb, disk.boot_partition_mb, disk.state_partition_mb,
                   disk.log_partition_mb, MIN_IMAGES_PARTITION_MB, 1024))
        available = next(int(line.split()[1]) for line in Path("/proc/meminfo").read_text().splitlines()
                         if line.startswith("MemAvailable:"))
        if available < 3584 * 1024 or shutil.disk_usage("/var/tmp").free < (mib << 20):
            raise InstallError(f"Нужно 3,5 ГиБ доступной памяти и {mib} МиБ в /var/tmp.")
        with tempfile.TemporaryDirectory(prefix="access-trial-", dir="/var/tmp") as tmp:
            root = Path(tmp)
            image, variables = root / "usb.raw", root / "vars.fd"
            with image.open("xb") as out:
                out.truncate(mib << 20)
            identity = (image.stat().st_dev, image.stat().st_ino)
            session = AdminSession(ContainerManager().create(root / "test.container", "Aa1!" + secrets.token_hex(24)))
            try:
                for attr in ("org_roots_json", "revocation_public_key_pem", "revoked_keys_json"):
                    setattr(session.container.data, attr, getattr(self.origin.container.data, attr))
                self.writer = MediaReleaseService(session)
                if self.stop.is_set():
                    return
                loop = subprocess.check_output(["/usr/sbin/losetup", "--find", "--show", "--partscan",
                                                str(image)], text=True).strip()
                try:
                    device = DeviceLister().describe(loop)
                    check_loop(device, identity)
                    self.writer.deploy_distribution(device, self.directory, self.phrase.encode(), dry_run=False,
                        confirm_device=loop, media_owner="Испытание", media_name="Виртуальный USB",
                        trial=(identity, self.verify, bool(self.emit)))
                    if self.writer.installer.unreleased_resources:
                        raise InstallError("Остались открытые тома проверки.")
                finally:
                    check_loop(DeviceLister().describe(loop), identity)
                    subprocess.run(["/usr/sbin/losetup", "-d", loop], check=True)
                    if subprocess.check_output(["/usr/sbin/losetup", "-j", str(image)]):
                        raise InstallError("Не удалось отключить тестовый диск.")
            finally:
                session.close()
            if self.stop.is_set():
                return
            shutil.copyfile(template, variables)
            for path in (variables, image):
                path.chmod(0o600)
                os.chown(path, uid, account.pw_gid)
            root.chmod(0o711)
            self.launch(code, variables, image, account)

    def launch(self, code, variables, image, account):
        receiver, sender = socket.socketpair() if self.emit else (None, None)
        fd = sender.fileno() if sender else None
        process = None
        try:
            env = {k: os.environ[k] for k in ("DISPLAY", "XAUTHORITY", "LANG", "WAYLAND_DISPLAY",
                                              "XDG_RUNTIME_DIR") if k in os.environ}
            env.update(HOME=account.pw_dir, USER=account.pw_name, PATH="/usr/bin:/bin")
            process = subprocess.Popen(["/usr/bin/setpriv", "--pdeathsig", "TERM", "--no-new-privs",
                                       *command(code, variables, image, fd)], env=env, cwd="/",
                                       user=account.pw_uid, group=account.pw_gid, extra_groups=[],
                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, pass_fds=(fd,) if sender else ())
            if sender:
                sender.close()
                receiver.settimeout(.1)
                self.emit("Хост", "QEMU запущен. Ожидание событий из образа")
            deadline = time.monotonic() + 3600
            buf = b""
            while process.poll() is None and not self.stop.is_set() and time.monotonic() < deadline:
                if receiver is None:
                    self.stop.wait(.2)
                    continue
                try:
                    data = receiver.recv(4096)
                except socket.timeout:
                    continue
                except OSError:
                    data = b""
                if not data:
                    self.emit("Хост", "Канал событий закрыт")
                    receiver.close()
                    receiver = None
                    continue
                *lines, buf = (buf + data).split(b"\n")
                if len(buf) > 256:
                    buf = b"x" * 257
                for line in lines:
                    message = decode_event(line)
                    if message:
                        self.emit("Гость · доступ", message)
            if process.poll() and not self.stop.is_set():
                raise InstallError("QEMU завершился с ошибкой. Проверьте прошивку и qemu-ui-gtk.")
        finally:
            if process and process.poll() is None:
                process.terminate()
                try:
                    process.wait(5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            for sock in (receiver, sender):
                if sock:
                    sock.close()
            if self.emit:
                self.emit("Хост", "QEMU остановлен")
