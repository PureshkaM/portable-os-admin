"""Э8: что из доступа уходит в образ и что -- на носитель."""
from __future__ import annotations

import base64
import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from portable_os_admin.config.schema import InstallConfig
from portable_os_admin.install.access import files as access_files
from portable_os_admin.install.backends import get_backend


def _config(enabled: bool) -> InstallConfig:
    config = InstallConfig.create_baseline("stick")
    config.revocation.enabled = enabled
    config.revocation.url = "https://access.example.org/"
    return config


def test_nothing_without_a_server():
    config = _config(False)
    backend = get_backend(config.target_os)
    assert access_files.image_files(config) == {}
    assert not set(backend.ACCESS_PACKAGES) & set(backend.desktop_packages(config))


def test_image_carries_the_client_units_and_autostart():
    files = access_files.image_files(_config(True))
    for name in access_files.RUNTIME_FILES:
        content, mode = files[f"{access_files.RUNTIME_DIR}/{name}"]
        assert content and mode == 0o755
    assert "poa_accessd.py" in files[access_files.SERVICE_PATH][0]
    assert "/run/openvpn/poa/%i/client.conf" in files[access_files.VPN_UNIT_PATH][0]
    assert access_files.AUTOSTART_PATH not in files
    session = files["usr/lib/poa-access/session"][0]
    assert session.count("poa_connect.py") == 1 and "marco" in session
    assert "mate-panel" not in session and "caja" not in session


def test_client_files_reach_the_image_through_the_backend():
    files = get_backend("redos").scripted_files(_config(True))
    assert f"{access_files.RUNTIME_DIR}/poa_accessd.py" in files


def test_access_packages_are_added_to_the_desktop():
    config = _config(True)
    backend = get_backend(config.target_os)
    packages = backend.desktop_packages(config)
    assert "openvpn" in packages and set(backend.ACCESS_PACKAGES) <= set(packages)


def test_medium_config_names_the_server_and_its_keys():
    key = ed25519.Ed25519PrivateKey.generate()
    pem = key.public_key().public_bytes(serialization.Encoding.PEM,
                                        serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    data = json.loads(access_files.medium_config(_config(True), "0a1b2c3d-11223344", pem, ("ab" * 32,)))
    assert data["endpoint"] == "https://access.example.org"
    assert data["tls_spki"] == ["ab" * 32]
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    assert data["server_sign_keys"] == [base64.b64encode(raw).decode()]
    assert data["device_key"] == "/etc/poa/device.key" and data["state"] == access_files.STATE_PATH


def test_a_kiosk_with_access_needs_no_other_application():
    from portable_os_admin.config.validator import BuiltinConfigValidator as ConfigValidator
    config = _config(True)
    config.packages = []
    assert not [e for e in ConfigValidator().validate(config).errors if "хотя бы один пакет" in e]
    config.revocation.enabled = False
    assert [e for e in ConfigValidator().validate(config).errors if "хотя бы один пакет" in e]


def test_runtime_is_a_package_so_setuptools_ships_it():
    """Без __init__.py setuptools не кладёт каталог в собранную программу, и
    сборка образа на машине администратора не нашла бы код клиента."""
    # Проверяется то, на что смотрит find_packages: каталог -- пакет, если в нём
    # есть __init__.py (setuptools на стенде не установлен).
    assert (access_files.RUNTIME_SOURCE / "__init__.py").is_file()
    assert (access_files.RUNTIME_SOURCE.parent / "__init__.py").is_file()


def test_bundled_rudesktop_cannot_register_at_vendor_autostart():
    files = access_files.image_files(_config(True))
    dispatcher = files["etc/systemd/system/rudesktop.service.d/poa.conf"][0]
    for setting in ("ConditionPathExists=/run/poa/rudesktop-grant", "Slice=poarudesktop.slice",
                    "KillMode=control-group", "ExecStart=/usr/bin/rudesktop --dispatcher",
                    "ExecStopPost=/usr/bin/rm -f /run/poa/rudesktop-grant"):
        assert setting in dispatcher
    for scope, unit in (("user", "rudesktop-tray"), ("user", "rudesktop-user")):
        dropin, _ = files[f"etc/systemd/{scope}/{unit}.service.d/poa.conf"]
        assert f"ConditionPathExists=!/{access_files.RUNTIME_DIR}/poa_accessd.py" in dropin
    assert "0700 root root" in files["usr/lib/tmpfiles.d/poa-rudesktop.conf"][0]


def test_access_session_excludes_ordinary_desktop_and_old_autostart():
    from portable_os_admin.install import kiosk
    config = _config(True)
    config.kiosk.enabled = True
    config.profile = "kiosk"
    config.kiosk.autostart_app = "mate-calc"
    files = kiosk.config_files(config)
    name, desktop = kiosk.session_entry(config)
    assert "Exec=/usr/lib/poa-access/session" in files[name][0]
    assert "mate-session" not in desktop
    assert kiosk.AUTOSTART_PATH not in files
