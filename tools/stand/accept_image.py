"""Изолированная сборка через GTK. Отдельный каталог стенда, без внешнего репозитория."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import secrets
import sys
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from portable_os_admin.admin import org_root
from portable_os_admin.config import ConfigManager
from portable_os_admin.config.schema import InstallConfig
from portable_os_admin.container import ContainerManager
from portable_os_admin.install import distribution

ISO = "ea8e89863a893845b8934916bb5ab5820dd811dd26e763b2e6215d588d9ff1b0"
FILES = {"lshw-B.02.20-1.red80.x86_64.rpm": "c7dfc028b3f8e2f7fbd3948c8ae66c31fd9f947cf24b1aef1f5918e0d643ac2c",
         "rudesktop-3.0.1563-x86_64.rpm": "a175bae0d285ecd296c299a23b73b10a00456910877abba4079669639967b55a"}
URL = "https://10.0.2.2:14443"


def digest(path):
    result = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def lab():
    os.umask(0o077)
    root = Path.cwd()
    if root.stat().st_mode & 0o077:
        raise RuntimeError("Нужен отдельный каталог с режимом 0700")
    os.environ["XDG_CONFIG_HOME"] = str(root / "settings")
    secure = root / "lab"
    secure.mkdir(exist_ok=True, mode=0o700)
    manager = ContainerManager()
    path = secure / "test.container"
    password = secure / "container.pass"
    if path.exists():
        # Старые тестовые контейнеры лениво создавали первый ключ команд
        # в процессе сервера, и при повторном открытии ключ оказывался другим.
        active = secure / "operator.container"
        if active.exists():
            return manager.open(active, password.read_text())
        opened = manager.open(path, password.read_text())
        if not opened.data.admin_authority_secret_b64:
            opened.path = active
            _ = opened.admin_authority_secret
            manager.save(opened)
        return opened
    with password.open("x") as f:
        f.write("L9!" + secrets.token_hex(24))
    container = manager.create(path, password.read_text())
    phrase, anchor = org_root.create_reserve_root(secure / "root.poaroot")
    (secure / "root.pass").write_text(phrase)
    org_root.set_anchors(container, [anchor])
    org_root.certify_container(org_root.open_reserve_root(secure / "root.poaroot", phrase), container, "Стенд")
    key = ed25519.Ed25519PrivateKey.generate()
    (secure / "server.key").write_bytes(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    container.data.revocation_public_key_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    container.data.revocation_server_url = URL
    _ = container.admin_authority_secret
    manager.save(container)
    return container


def build(iso, *, organization=False, headless=False):
    from accept_roles import operator
    packages = FILES if organization else {}
    if digest(iso) != ISO or any(digest(k) != v for k, v in packages.items()):
        raise RuntimeError("Состав источников отличается от стендового")
    container = lab()
    config = InstallConfig.create_baseline("acceptance", "redos")
    config.arch = "x86_64"
    config.release = "8.0c"
    config.network_packages = False
    config.machine_binding.token_boot = organization
    config.account.username = "kiosk"
    config.account.full_name = "Kiosk"
    config.revocation.enabled = True
    config.revocation.url = URL
    from portable_os_admin.install.image_source import MountedImage
    from portable_os_admin.config.validator import NativeToolValidator
    with MountedImage(str(iso)) as mounted:
        manager = ConfigManager(native_validator=NativeToolValidator(mounted.mountpoint, "redos", "8.0c"))
        manager.validate(config)
    if config.validation_status != "valid":
        raise RuntimeError(config.validation_errors)
    print("Проверка конфигурации", manager.native_validation_note or "OK", flush=True)
    manager.save(container, config)
    if os.stat("/proc/self/ns/net").st_ino != os.stat("/proc/1/ns/net").st_ino:
        # Только изолированная служба на loopback, опись из эталонов стенда.
        from portable_os_admin.admin import access_actions
        from portable_os_admin.install import approval, token_boot
        if set(os.listdir("/sys/class/net")) != {"lo"}:
            raise RuntimeError("Для тестового утверждения разрешён только loopback")
        items = dict(format=1, config=approval.settings(config.to_dict()), arch="x86_64", iso=ISO,
                     packages=[dict(name=k, sha256=v) for k, v in packages.items()],
                     repository_key=None, token_driver=token_boot.DIGEST if organization else None)
        checksum = approval.digest(items)
        api = access_actions.client(container)
        operator("chief").command("permissions", key=api.identity(), roles=["media"],
                                  objects=["*"], read=[], signer=org_root.admin_request(container, "Стенд")["key"],
                                  builds=[checksum])
        Path("lab/approved-build").write_text(checksum)
        print("Только стенд, утверждён состав", checksum, flush=True)
    else:
        raise RuntimeError("Нужна изолированная служба")
    out = Path.cwd() / "release"
    out.mkdir(exist_ok=True)
    paths = [str(Path(p).resolve()) for p in packages]
    if headless:
        from portable_os_admin.session import AdminSession
        from portable_os_admin.install import OSInstaller
        session = AdminSession(container)
        ContainerManager().save(container)
        try:
            result = OSInstaller(session).build_distribution(config, str(out), image_path=str(iso),
                extra_packages=paths, dry_run=False, on_step=lambda i, n, t: print(time.strftime("%T"), i, t, flush=True))
            distribution.sign_distribution(str(out), container.admin_secret)
            verify(out, container)
        finally:
            session.close()
        return
    from portable_os_admin.gui.ui import select_gtk
    select_gtk()
    from portable_os_admin.gui.app import PortableOSAdminGUI
    from portable_os_admin.gui.screens.release_wizard import ReleaseWizardFrame, SOURCE_IMAGE, TARGET_DISTRIBUTION
    app = PortableOSAdminGUI()
    app.open_session(container, container.path)
    app.save_container()
    app.show_frame(ReleaseWizardFrame, config_name=config.name)
    wizard = app._current_frame
    wizard.source_kind, wizard.target = SOURCE_IMAGE, TARGET_DISTRIBUTION
    wizard.image_path = str(iso)
    wizard.destination = str(out)
    wizard.extra_packages = paths
    wizard.selected_config_name = config.name
    wizard._apply_step_plan()
    wizard.step_index = wizard.step_keys.index("run")
    wizard._render_step()
    wizard.start_btn.invoke()
    last = ""
    while wizard._running:
        app.update()
        step = wizard.stage_var.get()
        if step and last != step:
            print(time.strftime("%H:%M:%S"), step, flush=True)
            last = step
        time.sleep(.15)
    app.update()
    if not hasattr(wizard, "trial_btn"):
        raise RuntimeError(wizard.message_bar.var.get())
    assert wizard.trial_btn.cget("text") == "Проверить образ"
    verify(out, container)
    app.end_session()
    app.destroy()


def verify(out, container):
    meta = distribution.read_metadata(str(out))
    assert distribution.verify_distribution(str(out), container.admin_secret,
        expected=meta).status == distribution.SIGNED_BY_THIS_CONTAINER
    distribution.verify_archive(str(out), meta)
    print("Подписано", meta.release_serial, meta.sha256, meta.installed_clients, flush=True)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("iso", type=Path)
    parser.add_argument("--organization", action="store_true", help="Профиль стенда с внешними RPM и Рутокеном")
    parser.add_argument("--headless", action="store_true", help="Испытание установщика без графического сеанса")
    args = parser.parse_args()
    build(args.iso.resolve(), organization=args.organization, headless=args.headless)
