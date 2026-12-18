"""Клиент программы администратора к серверу доступа v3 -- против живого сервера."""
from __future__ import annotations

import hashlib
import importlib.util
import pathlib
import secrets

import pytest

from portable_os_admin.admin import access_actions, access_client, revocation_client

_spec = importlib.util.spec_from_file_location(
    "access_server_harness", pathlib.Path(__file__).with_name("test_access_server.py"))
harness = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(harness)


@pytest.fixture
def setup(tmp_path, monkeypatch):
    clock = harness.Clock()
    monkeypatch.setattr(harness.totp, "time", clock)
    server = harness._Server(tmp_path, clock)
    seed = secrets.token_bytes(32)
    key = revocation_client.signing_key(seed)
    server.admin, server.admin_id = key, revocation_client.key_id(seed)
    with server.handler.store.tx() as db:
        harness.v3.authority.configure(db, server.admin_id, list(harness.v3.authority.ROLES), ["*"], ["*"])
    server.handler.admins = {server.admin_id: key.public_key()}
    client = access_client.AccessClient(f"http://127.0.0.1:{server.port}", seed)
    yield server, client
    server.close()


def test_activation_code_reaches_the_server_only_as_a_hash(setup):
    server, client = setup
    device = harness.Device(server)
    server.register(device.media, device.key)
    code = client.issue_activation(device.media)
    assert len(code) == 11 and code[5] == "-"
    with server.handler.store.tx() as db:
        stored = [r["code_hash"] for r in db.execute("SELECT code_hash FROM activations")]
    assert stored == [hashlib.sha256(code.replace("-", "").encode()).hexdigest()]
    status, _ = device.activate(code)
    assert status == 200


def test_commands_in_quick_succession_get_increasing_numbers(setup):
    server, client = setup
    for name in ("a", "b", "c"):
        client.group(name)
    client.distribution("d1", "redos", "x86_64", 2)
    client.assign("a", "d1")
    client.allow_vm("b", True)


def test_release_is_uploaded_and_published(setup, tmp_path):
    server, client = setup
    client.distribution("d1", "redos", "x86_64", 2)
    files = []
    for name, data in (("release.json", b"{}"), ("system.squashfs", secrets.token_bytes(3000))):
        path = tmp_path / name
        path.write_bytes(data)
        files.append(str(path))
    client.publish_release("d1", 7, files)
    status, raw, _ = server.request("GET", "/v3/release/d1/7/release.json")
    assert (status, raw) == (200, b"{}")


def test_refusal_is_explained(setup):
    server, client = setup
    with pytest.raises(access_client.AccessServerError, match="нет"):
        client.unblock("0a1b2c3d-99999999")
    stranger = access_client.AccessClient(client.url, secrets.token_bytes(32))
    with pytest.raises(access_client.AccessServerError, match="не допустил"):
        stranger.group("x")


def test_protected_media_refuses_legacy_targets_without_sending_plaintext(monkeypatch):
    client = access_client.AccessClient("https://access.example", secrets.token_bytes(32))
    media = "0a1b2c3d-99999999"
    targets = [{"type": "rdp", "host": "private.example"}]

    def command(name, **params):
        assert name == "get_targets" and params == {"media": media}
        return {"targets": targets}

    monkeypatch.setattr(client, "command", command)
    with pytest.raises(access_client.AccessServerError, match="зашифрованные назначения"):
        client.get_targets(media, recipient_b64="protected")
    with pytest.raises(access_client.AccessServerError, match="зашифрованные назначения"):
        client.set_targets(media, targets, recipient_b64="protected")
    assert client.get_targets(media) == targets


def test_legacy_media_cannot_send_openvpn_credentials_in_plaintext():
    def unexpected_request(*args, **kwargs):
        pytest.fail("an OpenVPN assignment must never use the plaintext API")

    client = access_client.AccessClient("https://access.example", secrets.token_bytes(32),
                                        opener=unexpected_request)
    with pytest.raises(access_client.AccessServerError, match="зашифрованные назначения"):
        client.set_targets(harness.MEDIA, [{"type": "rdp", "openvpn": {"key": "test-key"}}])


def test_protected_media_refuses_assignment_signed_by_wrong_owner(monkeypatch):
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    from portable_os_admin.install.access.runtime import poa_assignment

    client = access_client.AccessClient("https://access.example", secrets.token_bytes(32))
    media = "0a1b2c3d-99999999"
    recipient = X25519PrivateKey.generate().public_key()
    recipient_b64 = poa_assignment.encode(poa_assignment.raw_public(recipient))
    wrong_owner = revocation_client.signing_key(secrets.token_bytes(32))
    forged = poa_assignment.create_bundle(wrong_owner, media, recipient_b64, version=1, targets=[])

    def command(name, **params):
        assert name == "get_targets" and params == {"media": media}
        return {"assignment": forged}

    monkeypatch.setattr(client, "command", command)
    with pytest.raises(access_client.AccessServerError, match="assignment_signature"):
        client.get_targets(media, recipient_b64=recipient_b64)
    with pytest.raises(access_client.AccessServerError, match="assignment_signature"):
        client.set_targets(media, [], recipient_b64=recipient_b64)


# -- выпуски и группы через access_actions (Э7) -----------------------------------------
def _container(client):
    from types import SimpleNamespace

    events = []
    return SimpleNamespace(
        data=SimpleNamespace(revocation_server_url=client.url),
        find_media=lambda _media_id: None,
        admin_authority_secret=client.seed,
        record_event=lambda *args: events.append(args), events=events)


def _dist(tmp_path, serial, family="redos", signed=True, arch="x86_64"):
    import json

    directory = tmp_path / f"dist-{serial}-{family}-{arch}-{'s' if signed else 'u'}"
    directory.mkdir()
    for name in ("rootfs.squashfs", "rootfs.verity", "vmlinuz", "initrd.img"):
        (directory / name).write_bytes(name.encode() * 10)
    release = {"employee_profile": "graphical-v1", "serial": serial, "family": family, "arch": arch, "layout": 3}
    document = {"release": release, **({"signer": {"cert": {}}} if signed else {})}
    (directory / "release.json").write_text(json.dumps(document))
    return str(directory)


def test_a_distribution_is_published_as_a_release_line(setup, tmp_path):
    _server, client = setup
    container = _container(client)
    with pytest.raises(access_actions.AccessActionError, match="не подписан"):
        access_actions.publish_distribution(container, _dist(tmp_path, 5, signed=False), "kiosk")
    steps = []
    assert access_actions.publish_distribution(
        container, _dist(tmp_path, 5), "kiosk", lambda i, n, f: steps.append((i, n))) == 5
    assert steps[-1] == (4, 5)
    access_actions.set_min_serial(container, "kiosk", 5)
    line = access_actions.overview(container)["distributions"][0]
    assert (line["id"], line["family"], line["releases"], line["min_serial"]) == \
        ("kiosk", "redos", [5], 5)
    with pytest.raises(access_actions.AccessActionError, match="не новее"):
        access_actions.publish_distribution(container, _dist(tmp_path, 4), "kiosk")
    with pytest.raises(access_actions.AccessActionError, match="не подходит"):
        access_actions.publish_distribution(container, _dist(tmp_path, 6, arch="aarch64"), "kiosk")
    # Публикация следующего выпуска не сбрасывает требование «не ниже».
    access_actions.publish_distribution(container, _dist(tmp_path, 6), "kiosk")
    line = access_actions.overview(container)["distributions"][0]
    assert line["releases"] == [6, 5] and line["min_serial"] == 5


def test_groups_assignment_and_vm_policy_round_trip(setup):
    server, client = setup
    device = harness.Device(server)
    server.register(device.media, device.key)
    container = _container(client)
    client.distribution("kiosk", "redos", "x86_64", 3)
    access_actions.create_group(container, "dept", "root")
    access_actions.assign(container, "root", "kiosk")
    access_actions.set_vm_policy(container, "dept", True)
    access_actions.move_media(container, device.media, "dept")
    data = access_actions.overview(container)
    dept = next(g for g in data["groups"] if g["id"] == "dept")
    assert (dept["effective"], dept["allow_vm"]) == ("kiosk", True)
    assert {"media_id": device.media, "group": "dept"} in data["media"]
    access_actions.set_vm_policy(container, "dept", None)
    assert next(g for g in access_actions.overview(container)["groups"]
                if g["id"] == "dept")["allow_vm"] is None
    assert len(container.events) == 5


@pytest.mark.parametrize("action,args", [
    (access_actions.issue_activation, ()),
    (access_actions.set_targets, ([],)),
    (access_actions.unblock, ()),
    (access_actions.move_media, ("root",)),
])
def test_debian_media_access_cannot_be_changed(action, args, monkeypatch):
    from types import SimpleNamespace

    container = SimpleNamespace(find_media=lambda _: SimpleNamespace(target_os="debian"))
    monkeypatch.setattr(access_actions, "client", lambda _: pytest.fail("отправлен запрос серверу"))

    with pytest.raises(access_actions.AccessActionError, match="только.*РЕД ОС"):
        action(container, "a1b2c3d4-00000001", *args)


def test_legacy_debian_release_cannot_be_published_locally(tmp_path, monkeypatch):
    monkeypatch.setattr(access_actions, "client", lambda _: pytest.fail("отправлен запрос серверу"))

    with pytest.raises(access_actions.AccessActionError, match="только.*РЕД ОС"):
        access_actions.publish_distribution(None, _dist(tmp_path, 5, family="debian"), "legacy")


def test_target_pins_are_normalized_or_refused(tmp_path):
    """Отпечаток в том виде, в каком его ждёт носитель: PEM, вставленный в
    однострочное поле, собирается заново; .pub теряет комментарий."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from portable_os_admin.admin import access_actions

    hexa = "37b00521e24d56161219debeca8e4c7b481af979951090c67834319ceafa4204"
    colon = ":".join(hexa[i:i + 2] for i in range(0, 64, 2)).upper()
    assert access_actions.normalize_pin("rdp", colon) == f"sha256:{hexa}"
    with pytest.raises(access_actions.AccessActionError):
        access_actions.normalize_pin("rdp", "sha256:abc")

    with pytest.raises(access_actions.AccessActionError):
        access_actions.normalize_pin("ssh", "ssh-ed25519 AAAA")

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "10.99.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    flattened = pem.replace("\n", " ")
    restored = access_actions.normalize_pin("vnc", flattened)
    assert x509.load_pem_x509_certificate(restored.encode()) == cert
    with pytest.raises(access_actions.AccessActionError, match="не разбирается"):
        access_actions.normalize_pin("vnc", pem.replace(pem.splitlines()[2], "A" * 64))


def test_command_numbers_grow_across_client_objects(monkeypatch):
    """Два клиента в одну миллисекунду -- разные номера: access_actions
    создаёт клиента на каждое действие."""
    monkeypatch.setattr(access_client.time, "time_ns", lambda: 5_000_000_000_000)
    first = access_client.AccessClient("http://x", b"s" * 32)._counter()
    second = access_client.AccessClient("http://x", b"s" * 32)._counter()
    assert second > first


def test_server_events_read_as_words_with_local_time(monkeypatch):
    """Э20: журнал носителя в окне -- словами и местным временем, без сырых
    секунд и JSON; идентификатор носителя в его же окне не повторяется."""
    import datetime
    from types import SimpleNamespace

    from portable_os_admin.admin import access_actions

    media = "f8f99575-1328a79e"
    log = {"device": [{"media_id": media, "t": 1791018622, "received": 1791018700,
                       "text": f"{media}: [И] Вход в систему (virt=qemu)"}],
           "server": [{"media_id": media, "t": 1791021279, "kind": "session_granted",
                       "detail": '{"provider": "openvpn"}'},
                      {"media_id": media, "t": 1791018430, "kind": "admin_targets",
                       "detail": '{"admin": "9ff459de5c285ac9"}'},
                      {"media_id": "other", "t": 1, "kind": "activation", "detail": None}]}
    monkeypatch.setattr(access_actions, "client", lambda c: SimpleNamespace(log=lambda *a, **kw: log))
    lines = access_actions.media_events(None, media)
    stamp = datetime.datetime.fromtimestamp(1791021279).strftime("%d.%m.%Y %H:%M:%S")
    assert lines[0] == f"{stamp}  Выдан доступ к VPN (openvpn)"
    assert lines[1].endswith("  [И] Вход в систему (virt=qemu)")
    assert lines[2].endswith("  Администратор 9ff459de изменил рабочие места")
    assert len(lines) == 3
    assert access_actions.server_event_text("totp_failed", None) == "Неверный код TOTP (подряд: ?)"
    assert access_actions.server_event_text("new_kind", '{"x": 1}') == 'new_kind {"x": 1}'


def test_lost_reply_is_resolved_without_reapplying(setup):
    server, client = setup
    send = client.opener
    paths = []

    def lost(request, *args, **kwargs):
        paths.append(request.full_url.split("/")[-1])
        reply = send(request, *args, **kwargs)
        if len(paths) == 1:
            reply.close()
            raise OSError("reply lost")
        return reply
    client.opener = lost
    client.allow_vm("root", True)
    assert paths == ["policy", "result"]


def test_old_graphical_assignments_never_leave_without_encryption():
    requests = []
    client = access_client.AccessClient("https://access.example", secrets.token_bytes(32))
    client.command = lambda *a, **k: requests.append(k) or {}
    with pytest.raises(access_client.AccessServerError):
        client.set_targets(harness.MEDIA, [dict(type="rdp", host="private.example")])
    assert not requests


def test_vault_open_with_separate_encrypted_login_and_protected_version(setup, tmp_path, monkeypatch):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from portable_os_admin.container import ContainerManager
    server, _ = setup
    key = ed25519.Ed25519PrivateKey.generate()
    path = tmp_path / "operator.pem"
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.BestAvailableEncryption(b"qa-password")))
    with pytest.raises(access_client.AccessServerError):
        access_client.vault_login("http://server", path, "qa-password")
    with pytest.raises(access_client.AccessServerError):
        access_client.vault_login("https://server", path, "bad")
    login = access_client.vault_login("https://server", path, "qa-password")
    # Только in-process сервер теста, контроль подписи штатный.
    login.url = f"http://127.0.0.1:{server.port}"
    server.handler.admins[login.identity()] = key.public_key()
    with server.handler.store.tx() as db:
        harness.v3.authority.configure(db, login.identity(), ["vault"], [login.identity()], [])
    password = "Local-Container-123!"
    manager = ContainerManager()
    local = manager.create(tmp_path/"local", password)
    assert access_client.save_vault(login, local, 0) == 1
    manager.save(local)
    copy, v = access_client.load_vault(login, password, tmp_path/"copy", 1)
    assert v == 1 and copy.admin_secret == local.admin_secret
    assert access_client.save_vault(login, copy, v) == 2
    with pytest.raises(access_client.AccessServerError, match="concurrent_change"):
        access_client.save_vault(login, local, 1)
    genuine = login.command("vault_read")
    monkeypatch.setattr(login, "command", lambda *a, **k: {**genuine, "version":3})
    with pytest.raises(access_client.AccessServerError, match="Владелец"):
        access_client.load_vault(login, password, tmp_path/"copy", 2)


@pytest.fixture
def tls_vault(setup, tmp_path, monkeypatch):
    """Отдельный HTTPS-вход на том же обработчике с сертификатом для 127.0.0.1."""
    import datetime
    import http.server
    import ipaddress
    import ssl
    import threading
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    server, chief = setup
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "test-vault")])
    now = datetime.datetime.now(datetime.timezone.utc)
    private = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(private.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now-datetime.timedelta(minutes=1))
            .not_valid_after(now+datetime.timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .sign(private, hashes.SHA256()))
    pub_path, priv_path = tmp_path/"tls.crt", tmp_path/"tls.key"
    pub_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    priv_path.write_bytes(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()))
    monkeypatch.setenv("SSL_CERT_FILE", str(pub_path))
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pub_path, priv_path)
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), server.handler) as tls:
        tls.socket = ctx.wrap_socket(tls.socket, server_side=True)
        thread = threading.Thread(target=tls.serve_forever, daemon=True)
        thread.start()
        import urllib.request
        chief.opener = urllib.request.build_opener().open
        chief.url = f"https://127.0.0.1:{tls.server_port}"
        try:
            yield chief
        finally:
            tls.shutdown()
            thread.join(3)


def test_personal_vault_server_isolation_and_rotation(tls_vault, tmp_path):
    from portable_os_admin.admin import vault
    from portable_os_admin.container import ContainerManager
    from portable_os_admin.errors import ContainerAuthenticationError
    chief = tls_vault
    password = "PrivateTest-2026!"
    a, b = tmp_path/"alice.pem", tmp_path/"bob.pem"
    public = [vault.public_login(vault.generate_login(path, password)) for path in (a, b)]

    def enter(path, secret=password, **kwargs):
        return vault.connect(chief.url.removeprefix("https://"), path, secret, **kwargs)

    with pytest.raises(access_client.AccessServerError):
        enter(a, mode="create")
    for fp, raw in public:
        assert chief.command("permissions", key=fp[:16], login_public=raw)["key"] == fp[:16]
    with pytest.raises(access_client.AccessServerError):
        enter(a, "invalid password")
    first = enter(a, mode="create")
    assert first.path is None
    original = first.admin_secret
    assert first.data.vault_version == 1
    with pytest.raises(access_client.AccessServerError):
        enter(a, mode="create")
    other = enter(b, mode="create")
    assert other.admin_secret != original
    with pytest.raises(access_client.AccessServerError):
        other.remote.login.command("vault_read", key=public[0][0][:16])
    with pytest.raises(access_client.AccessServerError):
        chief.command("permissions", key=public[0][0][:16], roles=["chief"], objects=["*"])
    stale = enter(a)
    manager = ContainerManager()
    first.data.revocation_server_url = "https://192.0.2.10"
    manager.save(first)
    manager.save(first)
    assert first.data.vault_version == 2
    stale.data.revocation_server_url = "https://192.0.2.2"
    with pytest.raises(access_client.AccessServerError, match="concurrent_change"):
        manager.save(stale)
    stale.scrub()
    envelope = first.remote.login.command("vault_read")["envelope"]
    with pytest.raises(ContainerAuthenticationError):
        manager.open_envelope(envelope, password)
    updated = tmp_path/"changed.pem"
    first.remote.change_password(first, "New-Password-123", updated)
    first.scrub()
    assert first.remote is None and not any(first._key)
    with pytest.raises(access_client.AccessServerError):
        enter(a)
    reopened = enter(updated, "New-Password-123")
    assert reopened.admin_secret == original
    assert reopened.data.revocation_server_url == "https://192.0.2.10"
    assert not list(tmp_path.rglob("*.container"))
    chief.command("permissions", key=public[0][0][:16], revoke=True)
    reopened.data.revocation_server_url = ""
    with pytest.raises(access_client.AccessServerError):
        manager.save(reopened)
    with pytest.raises(access_client.AccessServerError):
        enter(updated, "New-Password-123")
    assert enter(b).admin_secret == other.admin_secret
    reopened.scrub()
    other.scrub()


@pytest.mark.parametrize("old_server", [False, True])
def test_one_time_migration_without_new_local_copy(tls_vault, tmp_path, old_server):
    from portable_os_admin.admin import vault
    from portable_os_admin.container import ContainerManager
    password, previous = "PrivateTest-2026!", "OldTest-2026!"
    path = tmp_path/"login.pem"
    fp, raw = vault.public_login(vault.generate_login(path, password))
    tls_vault.command("permissions", key=fp[:16], login_public=raw)
    old = tmp_path/"prior.container"
    manager = ContainerManager()
    original = manager.create(old, previous)
    disk = old.read_bytes()
    if old_server:
        login = access_client.vault_login(tls_vault.url, path, password)
        access_client.save_vault(login, original, 0)
    migrated = vault.connect(tls_vault.url, path, password, mode="migrate",
                             source=None if old_server else old, previous=previous)
    assert migrated.path is None
    migrated.scrub()
    current = vault.connect(tls_vault.url, path, password)
    assert current.admin_secret == original.admin_secret
    assert old.read_bytes() == disk and list(tmp_path.glob("*.container")) == [old]
    with pytest.raises(access_client.AccessServerError):
        vault.connect(tls_vault.url, path, password, mode="migrate", source=old, previous=previous)
    current.scrub()
    original.scrub()


def test_vault_accepts_only_an_ip_and_https():
    from portable_os_admin.admin.vault import server_address
    assert server_address("192.0.2.1:4443") == "https://192.0.2.1:4443"
    assert server_address("2001:db8::1") == "https://[2001:db8::1]"
    for value in ("", "http://192.0.2.1", "https://user@192.0.2.1", "bad", "192.0.2.1/path", "127.0.0.1:99999"):
        with pytest.raises(access_client.AccessServerError):
            server_address(value)


def test_gui_personal_vault_over_tls(tls_vault, tmp_path, monkeypatch):
    import os
    import time
    if os.getenv("GDK_BACKEND") == "broadway" and os.getenv("BROADWAY_DISPLAY"):
        from portable_os_admin.gui.ui import select_gtk
        select_gtk()
    elif not os.environ.get("DISPLAY"):
        pytest.skip("Нужен дисплей X11 или GTK Broadway")
    from portable_os_admin.gui.app import PortableOSAdminGUI
    from portable_os_admin.gui import preferences
    from portable_os_admin.admin import vault

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path/"settings"))
    identity, password = tmp_path/"qa.pem", "Login-Password-123"
    fp, raw = vault.public_login(vault.generate_login(identity, password))
    app = PortableOSAdminGUI()

    def submit(create):
        frame = app._current_frame
        frame.path_var.set(str(identity))
        if create:
            frame._switch("create")
            frame.confirm_var.set(password)
        frame.password_var.set(password)
        frame.open_btn.invoke()
        until = time.monotonic() + 10
        while frame.busy and time.monotonic() < until:
            app.update()
            time.sleep(.025)
        assert not frame.busy

    try:
        assert not app._current_frame.url.get()
        app._current_frame.url.set(tls_vault.url.removeprefix("https://"))
        submit(True)
        assert app.session is None and app._current_frame.message_bar.var.get()
        tls_vault.command("permissions", key=fp[:16], login_public=raw)
        submit(True)
        assert app.session and app.container.path is None
        app.config_manager.create(app.container, "private-profile")
        app.save_container()
        assert app.end_session()
        assert preferences.get("vault_url") == tls_vault.url.removeprefix("https://")
        submit(False)
        assert app.config_manager.list_configs(app.container) == ["private-profile"]
        assert app.end_session()
        assert not list(tmp_path.rglob("*.container"))
        for path in (tmp_path/"settings").rglob("*"):
            if path.is_file():
                assert all(word not in path.read_bytes() for word in (password.encode(), b"private-profile",
                                                                       b"ciphertext", b"PRIVATE KEY"))
    finally:
        app.destroy()


def test_hardware_login_tls_uses_rsa_but_cannot_manage_roles(tls_vault, tmp_path, monkeypatch):
    from portable_os_admin import rutoken
    from portable_os_admin.admin import vault
    from portable_os_admin.container import ContainerManager
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    class Card:
        key_object = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        removed = False

        def key(self, label):
            assert label == rutoken.ADMIN
            return 7, self.key_object.public_key().public_numbers().n.to_bytes(256, "big")

        def sign_sha256(self, handle, data):
            assert handle == 7
            if self.removed:
                raise rutoken.TokenError("Отключён")
            return self.key_object.sign(data, padding.PKCS1v15(), hashes.SHA256())

        def close(self):
            self.closed = True

    def open_card(serial, pin, flash):
        assert serial == "00112233" and pin == "test-pin" and not flash
        return Card()

    monkeypatch.setattr(rutoken, "open_token", open_card)
    public = tmp_path/"public.pem"
    public.write_bytes(Card.key_object.public_key().public_bytes(serialization.Encoding.PEM,
                                                                serialization.PublicFormat.SubjectPublicKeyInfo))
    fp, raw = vault.public_login(public)
    opts = dict(token_serial="00112233", pin="test-pin")
    def enter(password="Vault-test-123", **kw):
        return vault.connect(tls_vault.url, None, password, **opts, **kw)
    with pytest.raises(access_client.AccessServerError):
        enter(mode="create")
    tls_vault.command("permissions", key=fp[:16], login_public=raw)
    obj = enter(mode="create")
    original = obj.admin_secret
    assert obj.path is None and obj.remote.hardware
    with pytest.raises(access_client.AccessServerError):
        obj.remote.login.command("permissions")
    obj.remote.change_password(obj, "NewPassword-345")
    card = obj.remote.login.login_key.token
    obj.scrub()
    assert card.closed
    with pytest.raises(access_client.AccessServerError):
        enter()
    obj = enter("NewPassword-345")
    assert original == obj.admin_secret
    obj.data.revocation_server_url = "https://192.0.2.2"
    obj.remote.login.login_key.token.removed = True
    with pytest.raises(access_client.AccessServerError):
        ContainerManager().save(obj)
    obj.scrub()
    tls_vault.command("permissions", key=fp[:16], revoke=True)
    with pytest.raises(access_client.AccessServerError):
        enter("NewPassword-345")


def test_registry_lost_response_reads_exact_receipt_without_resending(setup):
    import urllib.request
    server, client = setup
    media = harness.MEDIA
    key = revocation_client.public_key_b64(secrets.token_bytes(32))
    posts = []

    def lost(request, **kw):
        if "/admin/media/" not in request.full_url:
            return urllib.request.urlopen(request, **kw)
        posts.append(request.data)
        with urllib.request.urlopen(request, **kw) as response:
            assert response.status in (201, 204)
        raise OSError("reply lost")

    for counter, status in ((1, "ok"), (2, "revoked")):
        message = revocation_client.publish_state(client.url, client.seed, media, status, counter,
                                                 device_public_key_b64=key, opener=lost)
        assert status in message and len(posts) == counter
    assert server.handler.db.record_of(media)["state"] == "revoked"
    for counter, digest in [(2, "0"*64), (1, hashlib.sha256(posts[0]).hexdigest())]:
        with pytest.raises(access_client.AccessServerError):
            client.command("registry_result", media=media, number=counter, digest=digest)
    params = dict(media=media, number=2, digest=hashlib.sha256(posts[1]).hexdigest())
    assert client.command("registry_result", **params)["status"] == 204
    with server.handler.store.tx() as db:
        harness.v3.authority.configure(db, server.admin_id, ["reader"], [], [media])
    with pytest.raises(access_client.AccessServerError):
        client.command("registry_result", **params)


def test_admin_and_registry_refuse_redirects(setup, monkeypatch):
    server, client = setup
    forwarded = []

    def redirect(handler):
        if handler.path == "/other":
            forwarded.append(handler.path)
            handler._send(200, b"{}")
            return
        handler.send_response(302)
        handler.send_header("Location", "/other")
        handler.send_header("Content-Length", "0")
        handler.end_headers()

    monkeypatch.setattr(server.handler, "do_GET", redirect)
    monkeypatch.setattr(server.handler, "do_POST", redirect)
    with pytest.raises(revocation_client.RevocationServerError):
        revocation_client.fetch_public_key(client.url)
    with pytest.raises(access_client.AccessServerError):
        client.command("overview")
    assert not forwarded


@pytest.mark.parametrize("url", ["http://192.0.2.23", "https://user@example.com", "https://example.org?x=1",
                                 "https://example.org#other", "https://example.org:70000"])
def test_admin_transport_rejects_bad_endpoint_before_open(url):
    def never(*args, **kwargs):
        pytest.fail("Недоверенный адрес не должен получать запрос")

    with pytest.raises(access_client.AccessServerError):
        access_client.AccessClient(url, secrets.token_bytes(32), opener=never).command("overview")
    with pytest.raises(revocation_client.RevocationServerError):
        revocation_client.fetch_public_key(url, opener=never)


@pytest.mark.parametrize("change", ["revoked", "other_recipient", "old_unsigned", "different_device"])
def test_assignment_requires_current_container_even_with_valid_issuance(monkeypatch, change):
    """Служба ещё может не знать о локальном отзыве или перевыпуске."""
    from types import SimpleNamespace
    from portable_os_admin.install.access.runtime import poa_assignment as assignment

    media = "0a1b2c3d-99999999"
    seed = secrets.token_bytes(32)
    key = revocation_client.signing_key(seed)
    public = assignment.encode(secrets.token_bytes(32))
    recipient = assignment.encode(secrets.token_bytes(32))
    record = SimpleNamespace(device_public_key_b64=public, assignment_public_key_b64=recipient,
                             employee_id="qa", is_revoked=False)
    evidence = dict(media=media, employee="qa", device=public, recipient=recipient)
    signature = assignment.encode(key.sign(b"issue " + assignment.canonical(evidence)))
    api = access_client.AccessClient("https://access.example", seed, records={media: record})
    monkeypatch.setattr(api, "command", lambda *a, **kw: dict(assignment=None, evidence=evidence,
                                                              signature=signature))
    assert api.get_targets(media, recipient_b64=recipient) == []
    if change == "revoked":
        record.is_revoked = True
    elif change == "other_recipient":
        record.assignment_public_key_b64 = assignment.encode(secrets.token_bytes(32))
    elif change == "old_unsigned":
        record.assignment_public_key_b64 = ""
    else:
        record.device_public_key_b64 = assignment.encode(secrets.token_bytes(32))
    monkeypatch.setattr(assignment, "create_bundle", lambda *a, **kw: pytest.fail("encryption started"))
    with pytest.raises(access_client.AccessServerError):
        api.set_targets(media, [], recipient_b64=recipient)
