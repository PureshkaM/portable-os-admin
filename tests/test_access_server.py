"""Сервер доступа v3: живой, в процессе, на 127.0.0.1 со случайным портом.

Проверяется договор `docs/ACCESS-PROTOCOL.md` и прежде всего правила звена --
таблица раздела 6.3 целиком: обычный вход, потерянное подтверждение, сбой
записи на носителе, клон в обоих порядках. Часы TOTP подменяются, чтобы
несколько входов подряд не упирались в защиту от повтора кода.
"""
from __future__ import annotations

import hashlib
import http.client
import http.server
import importlib.util
import json
import pathlib
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519

SERVER_DIR = pathlib.Path(__file__).resolve().parents[1] / "packaging" / "revocation-server"


def _load_server():
    spec = importlib.util.spec_from_file_location("poa_access_server_v3",
                                                  SERVER_DIR / "poa-revocation-server.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


srv = _load_server()
from poa_access import assignment, ca, canon, secrets_store, tool, totp, v3  # noqa: E402  (путь добавил сервер)
from poa_access.store import Store  # noqa: E402

MEDIA = "0a1b2c3d-11223344"


class Clock:
    """Часы TOTP под управлением теста."""

    def __init__(self) -> None:
        self.now = 1_790_000_000.0

    def time(self) -> float:
        return self.now


def _database(root: pathlib.Path):
    """База теста: sqlite-файл или, если задана POA_TEST_PG
    (`postgresql://роль:пароль@хост/postgres`), отдельная база PostgreSQL на
    тест (Э17) -- тот же набор тестов проверяет обе."""
    import os

    admin_url = os.environ.get("POA_TEST_PG")
    if not admin_url:
        return root / "media.sqlite", None
    import psycopg2

    name = f"poa_t_{secrets.token_hex(6)}"
    conn = psycopg2.connect(admin_url)
    conn.autocommit = True
    conn.cursor().execute(f"CREATE DATABASE {name}")
    conn.close()
    url = admin_url.rsplit("/", 1)[0] + f"/{name}"

    def drop():
        conn = psycopg2.connect(admin_url)
        conn.autocommit = True
        conn.cursor().execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")
        conn.close()
    return url, drop


class _Server:
    def __init__(self, root: pathlib.Path, clock: Clock, admin=None) -> None:
        self.root = root
        self.sign_key = ed25519.Ed25519PrivateKey.generate()
        self.admin = admin if admin is not None else ed25519.Ed25519PrivateKey.generate()
        self.admin_id = srv.fingerprint(self.admin.public_key())
        ca_key_pem, ca_cert_pem = ca.new_ca("test")
        self.ca_cert_pem = ca_cert_pem
        secrets_ = secrets_store.ServerSecrets(
            sign_key=self.sign_key,
            ca_key=serialization.load_pem_private_key(ca_key_pem, password=None),
            ca_cert_pem=ca_cert_pem,
            data_key=secrets.token_bytes(32),
        )
        db_path, self._drop_db = _database(root)
        self.db_path = db_path
        handler = type("TestHandler", (srv.Handler,), {
            "legacy_lab": True,
            "key": self.sign_key,
            "db": srv.Database(db_path),
            "store": Store(db_path),
            "secrets": secrets_,
            "state_dir": root,
            "admins": {self.admin_id: self.admin.public_key()},
            "admins_dir": root / "admins",
            "log_message": lambda *args: None,
        })
        with handler.store.tx() as db:
            v3.authority.configure(db, self.admin_id, list(v3.authority.ROLES), ["*"], [MEDIA])
        self.handler = handler
        self.counter = 0
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.clock = clock

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        if self._drop_db:
            self._drop_db()

    def request(self, method, path, headers=None, body=b""):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            response = conn.getresponse()
            return response.status, response.read(), response
        finally:
            conn.close()

    # -- администратор ------------------------------------------------------
    def admin_cmd(self, name: str, **params):
        self.counter += 1
        body = canon.canonical({"cmd": name, "counter": self.counter, **params})
        status, raw, _ = self.request("POST", f"/admin/v3/{name}", {
            "X-POA-Key-Id": self.admin_id,
            "X-POA-Signature": canon.b64(self.admin.sign(body)),
            "Content-Length": str(len(body)),
        }, body)
        return status, json.loads(raw) if raw else {}

    def upload_release_file(self, distribution, serial, name, data):
        digest = hashlib.sha256(data).hexdigest()
        message = f"poa-upload {distribution} {serial} {name} {digest} {len(data)}".encode("ascii")
        return self.request("PUT", f"/admin/v3/upload/{distribution}/{serial}/{name}", {
            "X-POA-Key-Id": self.admin_id, "X-POA-SHA256": digest,
            "X-POA-Signature": canon.b64(self.admin.sign(message)),
            "Content-Length": str(len(data)),
        }, data)

    def register(self, media: str, device, assignment_recipient: str = "") -> None:
        raw = device.public_key().public_bytes(serialization.Encoding.Raw,
                                               serialization.PublicFormat.Raw)
        command = f"poa-media {media} 1 ok {canon.b64(raw)}"
        if assignment_recipient:
            command += f" {assignment_recipient}"
        body = command.encode("ascii")
        status, _, _ = self.request("POST", f"/admin/media/{media}", {
            "X-POA-Key-Id": self.admin_id,
            "X-POA-Signature": canon.b64(self.admin.sign(body)),
            "Content-Length": str(len(body)),
        }, body)
        assert status == 201
        if assignment_recipient:
            data = dict(employee="staff-1", media=media, device=canon.b64(raw), recipient=assignment_recipient)
            signature = canon.b64(self.admin.sign(b"issue " + canon.canonical(data)))
            assert self.admin_cmd("issue", media=media, evidence=data, signature=signature)[0] == 200

    def issue_code(self, media: str, replace=False) -> str:
        code = secrets.token_hex(5).upper()
        status, _ = self.admin_cmd("replace_factor" if replace else "activation", media=media, verified=True,
                                   code_hash=hashlib.sha256(code.encode()).hexdigest(),
                                   expires=int(time.time()) + 3600)
        assert status == 200
        return code


class Device:
    """Носитель: ключ, звено, семя TOTP -- то, что лежит в его хранилище."""

    def __init__(self, server: _Server, media: str = MEDIA, key=None) -> None:
        self.server = server
        self.media = media
        self.key = key or ed25519.Ed25519PrivateKey.generate()
        self.link = None
        self.secret = None

    def copy(self) -> "Device":
        clone = Device(self.server, self.media, self.key)
        clone.link, clone.secret = self.link, self.secret
        return clone

    def nonce(self) -> str:
        body = canon.canonical({"media": self.media})
        status, raw, _ = self.server.request("POST", "/v3/nonce",
                                             {"Content-Length": str(len(body))}, body)
        assert status == 200
        return json.loads(raw)["nonce"]

    def post(self, path: str, obj: dict, nonce: str | None = None):
        nonce = nonce or self.nonce()
        body = canon.canonical(obj)
        message = canon.device_message("POST", path, self.media, nonce, body)
        status, raw, _ = self.server.request("POST", path, {
            "X-POA-Media": self.media, "X-POA-Nonce": nonce,
            "X-POA-Signature": canon.b64(self.key.sign(message)),
            "Content-Length": str(len(body)),
        }, body)
        return status, (json.loads(raw) if raw else {})

    def code(self) -> str:
        return totp.code_at(self.secret, int(self.server.clock.now // totp.PERIOD))

    def activate(self, code: str):
        status, body = self.post("/v3/activate", {"code": code, "info": {"virt": "none"}})
        if status == 200:
            grant = body["grant"]
            self.server.sign_key.public_key().verify(canon.unb64(body["signature"]),
                                                     canon.canonical(grant))
            self.secret, self.link = grant["totp"]["secret"], grant["link"]
        return status, body

    def session(self, link: str | None = None, virt: str = "none", serial: int = 1):
        self.server.clock.now += totp.PERIOD
        return self.post("/v3/session", {"totp": self.code(), "link": link or self.link,
                                         "status": {"virt": virt, "serial": serial}})

    def confirm(self, link: str):
        return self.post("/v3/session/confirm", {"link": link, "nonce": secrets.token_hex(16)})

    def selection_request(self, catalog, generation=1, index=0):
        key = ec.generate_private_key(ec.SECP256R1())
        pem = key.public_key().public_bytes(serialization.Encoding.PEM,
                                            serialization.PublicFormat.SubjectPublicKeyInfo)
        entry = catalog["targets"][index]
        params = {"session": catalog["session"], "generation": generation,
                  "target_id": entry["id"], "revision": entry["revision"]}
        return {**params, "nonce": secrets.token_hex(16),
                "vpn": {"provider": "openvpn", "public_key": pem.decode("ascii")}}

    def choose(self, catalog, generation=1, index=0):
        request = self.selection_request(catalog, generation, index)
        status, body = self.post("/v3/session/select", request)
        assert status == 200, body
        return {key: request[key] for key in ("generation", "target_id", "revision", "session")}, body["grant"]

    def login(self):
        status, body = self.session()
        assert status == 200, body
        proposal = body["proposal"]
        self.link = proposal          # tmp + fsync + rename на носителе
        status, body = self.confirm(proposal)
        assert status == 200, body
        return body


@pytest.fixture
def server(tmp_path, monkeypatch):
    clock = Clock()
    monkeypatch.setattr(totp, "time", clock)
    running = _Server(tmp_path, clock)
    yield running
    running.close()


@pytest.fixture
def device(server):
    dev = Device(server)
    server.register(dev.media, dev.key)
    code = server.issue_code(dev.media)
    status, _ = dev.activate(code)
    assert status == 200
    return dev


# -- обычный путь ---------------------------------------------------------------
def test_server_keys_created_without_vpn_unless_lab_is_requested(tmp_path, monkeypatch):
    monkeypatch.setattr(tool.tlscrypt, "available", lambda: True)
    monkeypatch.setattr(tool.tlscrypt, "new_server_key", lambda: b"test tls-crypt-v2 key")
    tool.init_keys(tmp_path)
    before = {path.name: path.read_bytes() for path in tmp_path.iterdir()}
    assert set(before) == {secrets_store.DATA_KEY}
    assert len(before[secrets_store.DATA_KEY]) == 32

    tool.init_keys(tmp_path, "test")
    lab = {path.name: path.read_bytes() for path in tmp_path.iterdir()}
    assert set(lab) == {secrets_store.DATA_KEY, secrets_store.CA_KEY, secrets_store.CA_CERT,
                        secrets_store.TLS_CRYPT_V2}
    assert lab[secrets_store.DATA_KEY] == before[secrets_store.DATA_KEY]
    tool.init_keys(tmp_path)
    tool.init_keys(tmp_path, "test")
    assert {path.name: path.read_bytes() for path in tmp_path.iterdir()} == lab


def test_a_registered_assignment_key_cannot_be_substituted(server):
    device = Device(server)
    recipient = assignment.encode(assignment.raw_public(x25519.X25519PrivateKey.generate().public_key()))
    replacement = assignment.encode(assignment.raw_public(x25519.X25519PrivateKey.generate().public_key()))
    server.register(device.media, device.key, recipient)

    def publish(fields):
        body = f"poa-media {device.media} 2 {fields}".encode("ascii")
        status, _, _ = server.request("POST", f"/admin/media/{device.media}", {
            "X-POA-Key-Id": server.admin_id,
            "X-POA-Signature": canon.b64(server.admin.sign(body)),
        }, body)
        return status

    device_key = assignment.encode(assignment.raw_public(device.key.public_key()))
    assert publish(f"ok {device_key} {replacement}") == 422
    assert publish(f"ok {replacement} {recipient}") == 422
    assert publish("revoked") == 204
    with server.handler.store.tx() as db:
        record = Store.media(db, device.media)
        assert record["state"] == "revoked"
        assert record["device_key"] == device_key
        assert record["assignment_key"] == recipient


def configure_workplaces(server):
    targets = [{"id": name, "name": name, "type": "rdp", "host": host, "port": 3389,
                "pin": "sha256:" + "a" * 64} for name, host in [("alpha", "10.0.0.5"), ("beta", "10.0.0.6")]]
    assert server.admin_cmd("targets", media=MEDIA, targets=targets)[0] == 200
    assert server.admin_cmd("vpn", remotes=[{"host": "gw.test", "port": 1194, "proto": "udp"}])[0] == 200
    return targets


def test_login_returns_a_signed_catalog_and_selection_grants_one_workplace(server, device):
    configure_workplaces(server)
    body = device.login()
    catalog = body["grant"]
    server.sign_key.public_key().verify(canon.unb64(body["signature"]), canon.canonical(catalog))
    assert "vpn" not in catalog and "target" not in catalog
    assert {entry["id"] for entry in catalog["targets"]} == {"alpha", "beta"}
    assert all("host" not in entry for entry in catalog["targets"])
    params, selected = device.choose(catalog)
    assert selected["target"]["id"] == "alpha"
    assert 0 < selected["not_after"] - selected["server_time"] <= 296
    cert = x509.load_pem_x509_certificate(selected["vpn"]["cert"].encode())
    assert cert.subject.rfc4514_string() == f"CN={MEDIA}"
    status, renewed = device.post("/v3/session/renew", {**params, "nonce": secrets.token_hex(16)})
    assert status == 200 and "vpn" not in renewed["grant"]
    assert renewed["grant"]["revision"] == params["revision"]
    assert device.post("/v3/session/select", device.selection_request(catalog, 2, 1))[0] == 409
    assert device.post("/v3/session/release", {**params, "nonce": secrets.token_hex(16)})[0] == 200
    device.choose(catalog, generation=2, index=1)
    status, _ = device.post("/v3/session/renew", {**params, "nonce": secrets.token_hex(16)})
    assert status == 409


def test_active_revision_changes_end_mfa_and_other_target_changes_refresh_catalog(server, device):
    targets = configure_workplaces(server)
    params, _ = device.choose(device.login()["grant"])
    other = {**targets[1], "port": 3390}
    server.admin_cmd("targets", media=MEDIA, targets=[targets[0], other])
    status, body = device.post("/v3/session/renew", {**params, "nonce": secrets.token_hex(16)})
    assert status == 200 and body["grant"]["targets"][1]["version"] == 2
    server.admin_cmd("targets", media=MEDIA, targets=[other])
    server.admin_cmd("targets", media=MEDIA, targets=[targets[0], other])
    status, body = device.post("/v3/session/renew", {**params, "nonce": secrets.token_hex(16)})
    assert (status, body["error"]) == (409, "assignment_changed")
    status, _ = device.post("/v3/session/catalog", {"session": params["session"], "nonce": secrets.token_hex(16)})
    assert status == 403


def test_legacy_ssh_assignments_leave_graphical_workplaces_available(server, device):
    targets = configure_workplaces(server)
    legacy = {**targets[0], "type": "ssh", "id": "old-console", "port": 22}
    assert server.admin_cmd("targets", media=MEDIA, targets=targets + [legacy])[0] == 400
    with server.handler.store.tx() as db:
        db.execute("INSERT INTO targets (media_id, target_id, spec) VALUES (?, ?, ?)",
                   (MEDIA, legacy["id"], json.dumps(legacy)))
    assert [t["id"] for t in server.admin_cmd("get_targets", media=MEDIA)[1]["targets"]] == ["alpha", "beta"]
    catalog = device.login()["grant"]
    assert [entry["id"] for entry in catalog["targets"]] == ["alpha", "beta"]
    request = device.selection_request(catalog)
    status, _ = device.post("/v3/session/select", {**request, "target_id": legacy["id"]})
    assert status == 409
    device.choose(catalog)


def test_expired_workplace_cannot_resume_or_switch_without_mfa(server, device):
    configure_workplaces(server)
    params, _ = device.choose(device.login()["grant"])
    with server.handler.store.tx() as db:
        db.execute("UPDATE employee_sessions SET lease_until = 1 WHERE media_id = ?", (MEDIA,))
    status, body = device.post("/v3/session/renew", {**params, "nonce": secrets.token_hex(16)})
    assert (status, body["error"]) == (401, "session_expired")
    status, _ = device.post("/v3/session/select", {**params, "generation": 2, "nonce": secrets.token_hex(16)})
    assert status == 403


def test_only_one_choice_is_committed_for_a_generation(server, device):
    configure_workplaces(server)
    catalog = device.login()["grant"]
    requests = [device.selection_request(catalog, index=i) for i in (0, 1)]
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda obj: device.post("/v3/session/select", obj), requests))
    assert sorted(status for status, _ in results) == [200, 409]
    with server.handler.store.tx() as db:
        committed = db.execute("SELECT target_id FROM employee_sessions WHERE media_id = ?", (MEDIA,)).fetchone()
        assert committed["target_id"] == next(body["grant"]["target_id"] for code, body in results if code == 200)


def test_workplace_needs_its_current_assignment_and_its_own_mfa_session(server, device):
    configure_workplaces(server)
    catalog = device.login()["grant"]
    request = device.selection_request(catalog)
    status, _ = device.post("/v3/session/select", {**request, "target_id": "unassigned"})
    assert status == 409
    status, _ = device.post("/v3/session/select", {**request, "revision": "0" * 64})
    assert status == 409
    status, _ = device.post("/v3/session/select", {**request, "session": "0" * 32})
    assert status == 403
    with server.handler.store.tx() as db:
        assert db.execute("SELECT COUNT(*) FROM certs").fetchone()[0] == 0


def test_released_workplace_can_be_changed_and_revoked_device_cannot_renew(server, device):
    configure_workplaces(server)
    catalog = device.login()["grant"]
    params, _ = device.choose(catalog)
    status, _ = device.post("/v3/session/release", {**params, "nonce": secrets.token_hex(16)})
    assert status == 200
    status, _ = device.post("/v3/session/renew", {**params, "nonce": secrets.token_hex(16)})
    assert status == 409
    params, _ = device.choose(catalog, generation=2, index=1)
    server.handler.db.put(MEDIA, server.admin_id, "revoked", 2, None)
    status, _ = device.post("/v3/session/renew", {**params, "nonce": secrets.token_hex(16)})
    assert status == 403


def test_nothing_is_granted_before_the_new_link_is_confirmed(server, device):
    """Ответ на /v3/session не содержит доступа -- только предложенное звено."""
    status, body = device.session()
    assert status == 200
    assert set(body) == {"proposal", "release", "server_time"}


# -- правила звена --------------------------------------------------------------
def test_a_copy_used_after_the_owner_logged_in_is_a_clone(server, device):
    copy = device.copy()
    device.login()
    status, body = copy.session()
    assert (status, body) == (409, {"error": "clone"})
    status, _ = device.session()
    assert status == 423, "носитель после клона должен быть заблокирован"


def test_a_copy_that_logs_in_first_is_caught_when_the_owner_returns(server, device):
    copy = device.copy()
    configure_workplaces(server)
    _, grant = copy.choose(copy.login()["grant"])
    status, body = device.session()
    assert (status, body) == (409, {"error": "clone"})
    # Сертификат, выданный копии, отозван и виден шлюзу в CRL.
    serial = x509.load_pem_x509_certificate(grant["vpn"]["cert"].encode()).serial_number
    status, raw, _ = server.request("GET", "/v3/crl")
    crl = x509.load_pem_x509_crl(raw)
    assert crl.get_revoked_certificate_by_serial_number(serial) is not None


def test_failed_write_on_the_medium_lets_the_old_link_in_again(server, device):
    """Носитель не успел записать N+1 -- предъявляет N, сервер принимает."""
    status, _ = device.session()          # предложено N+1, но не записано
    assert status == 200
    device.login()                         # снова с N
    status, _ = device.session()
    assert status == 200


def test_lost_confirmation_counts_the_written_link_as_confirmed(server, device):
    """Запись удалась, подтверждение не дошло -- носитель предъявит N+1."""
    status, body = device.session()
    device.link = body["proposal"]        # записано, confirm потерян
    device.login()
    status, _ = device.session()
    assert status == 200


def test_an_unknown_link_is_refused_without_blocking(server, device):
    status, body = device.session(link=canon.b64(secrets.token_bytes(32)))
    assert (status, body) == (403, {"error": "forbidden"})
    device.login()


def test_confirm_with_anything_but_the_proposal_is_refused(server, device):
    device.session()
    status, _ = device.confirm(device.link)
    assert status == 403


# -- TOTP и nonce -----------------------------------------------------------------
def test_wrong_totp_is_refused_and_ten_in_a_row_block_the_medium(server, device):
    for _ in range(v3.TOTP_FAIL_LIMIT):
        status, body = device.post("/v3/session", {"totp": "000000", "link": device.link,
                                                   "status": {}})
        if status == 423:
            break
        assert status in (401, 403)
    status, _ = device.session()
    assert status == 423


def test_the_same_totp_code_does_not_pass_twice(server, device):
    device.login()
    code = device.code()                 # шаг, уже принятый при входе
    status, _ = device.post("/v3/session", {"totp": code, "link": device.link, "status": {}})
    assert status == 401


def test_a_nonce_works_once(server, device):
    nonce = device.nonce()
    device.server.clock.now += totp.PERIOD
    first, _ = device.post("/v3/session", {"totp": device.code(), "link": device.link,
                                           "status": {}}, nonce=nonce)
    second, _ = device.post("/v3/session", {"totp": device.code(), "link": device.link,
                                            "status": {}}, nonce=nonce)
    assert (first, second) == (200, 403)


def test_a_foreign_signature_is_refused(server, device):
    stranger = Device(server, MEDIA, ed25519.Ed25519PrivateKey.generate())
    stranger.secret, stranger.link = device.secret, device.link
    status, body = stranger.session()
    assert (status, body) == (403, {"error": "forbidden"})


# -- активация ----------------------------------------------------------------------
def test_activation_twice_after_first_login_is_reported(server, device):
    device.login()
    code = server.issue_code(MEDIA, replace=True)
    status, _ = device.activate(code)
    assert status == 200
    device.login()
    status, body = device.activate(code)
    assert (status, body) == (409, {"error": "already_activated"})


# -- политика и выпуски -----------------------------------------------------------------
def test_virtual_machine_is_refused_unless_the_group_allows_it(server, device):
    status, body = device.session(virt="kvm")
    assert (status, body) == (403, {"error": "virtualization"})
    assert server.admin_cmd("policy", group="root", allow_vm=True)[0] == 200
    status, _ = device.session(virt="kvm")
    assert status == 200


def test_old_release_gets_426_with_the_release_to_take(server, device):
    data = b"image"
    digest = hashlib.sha256(data).hexdigest()
    assert server.admin_cmd("distribution", id="d1", family="redos", arch="x86_64",
                            layout=2, min_serial=5)[0] == 200
    assert server.upload_release_file("d1", 5, "system.squashfs", data)[0] == 200
    assert server.request("GET", "/v3/release/d1/5/system.squashfs")[0] == 404
    assert server.admin_cmd("release", distribution="d1", serial=5,
                            files={"system.squashfs": digest})[0] == 200
    assert server.admin_cmd("assign", group="root", distribution="d1")[0] == 200
    status, body = device.session(serial=4)
    assert status == 426 and body["release"]["serial"] == 5
    status, raw, response = server.request("GET", "/v3/release/d1/5/system.squashfs",
                                           {"Range": "bytes=2-"})
    assert (status, raw) == (206, b"age")
    status, body = device.session(serial=5)
    assert status == 200 and body["release"]["serial"] == 5


def test_retired_debian_releases_cannot_be_updated_or_downloaded(server, device):
    directory = server.root / "releases" / "legacy" / "5"
    directory.mkdir(parents=True)
    archive = directory / "system.squashfs"
    archive.write_bytes(b"old image")
    files = {archive.name: hashlib.sha256(archive.read_bytes()).hexdigest()}
    with server.handler.store.tx() as db:
        db.execute("INSERT INTO distributions (id, family, arch, layout, min_serial) VALUES (?, ?, ?, ?, ?)",
                   ("legacy", "debian", "amd64", 2, 5))
        db.execute("INSERT INTO releases (distribution, serial, files, published_at) VALUES (?, ?, ?, ?)",
                   ("legacy", 5, json.dumps(files), int(server.clock.time())))
        db.execute("UPDATE groups SET distribution = ? WHERE id = ?", ("legacy", "root"))

    assert server.admin_cmd("distribution", id="new-debian", family="debian", arch="amd64", layout=2)[0] == 400
    assert server.admin_cmd("distribution", id="legacy", family="debian", arch="amd64", layout=2)[0] == 400
    assert server.admin_cmd("distribution", id="legacy", family="redos", arch="x86_64", layout=2)[0] == 409
    assert server.admin_cmd("assign", group="root", distribution="legacy")[0] == 409
    assert server.admin_cmd("release", distribution="legacy", serial=6, files=files)[0] == 409
    assert server.upload_release_file("legacy", 5, archive.name, b"replacement")[0] == 409
    assert server.upload_release_file("unknown", 1, archive.name, b"new image")[0] == 404
    assert server.request("GET", "/v3/release/legacy/5/system.squashfs", {"Range": "bytes=1-"})[0] == 404
    assert archive.read_bytes() == b"old image"
    status, body = device.session(serial=4)
    assert status == 200 and body["release"] is None
    assert server.admin_cmd("assign", group="root", distribution=None)[0] == 200
    with server.handler.store.tx() as db:
        assert Store.effective(db, "root", "distribution") is None
        assert Store.latest_release(db, "legacy")["serial"] == 5


def test_group_assignment_is_inherited_and_overridden(server, device):
    for name in ("d1", "d2"):
        server.admin_cmd("distribution", id=name, family="redos", arch="x86_64", layout=2)
    server.admin_cmd("group", id="dept", parent="root")
    server.admin_cmd("group", id="team", parent="dept")
    server.admin_cmd("assign", group="dept", distribution="d1")
    server.admin_cmd("media_group", media=MEDIA, group="team")
    with server.handler.store.tx() as db:
        assert Store.effective(db, "team", "distribution") == "d1"
    server.admin_cmd("assign", group="team", distribution="d2")
    with server.handler.store.tx() as db:
        assert Store.effective(db, "team", "distribution") == "d2"
    assert server.admin_cmd("group", id="dept", parent="team")[0] == 409


def test_overview_shows_groups_with_inherited_assignment_and_releases(server, device):
    server.admin_cmd("distribution", id="d1", family="redos", arch="x86_64", layout=3, min_serial=4)
    server.admin_cmd("group", id="dept", parent="root")
    server.admin_cmd("assign", group="root", distribution="d1")
    server.admin_cmd("policy", group="dept", allow_vm=True)
    server.admin_cmd("media_group", media=MEDIA, group="dept")
    status, body = server.admin_cmd("overview")
    assert status == 200
    groups = {g["id"]: g for g in body["groups"]}
    assert groups["dept"]["distribution"] is None and groups["dept"]["effective"] == "d1"
    assert groups["dept"]["allow_vm"] is True and groups["root"]["effective_vm"] is False
    assert body["distributions"][0]["min_serial"] == 4 and body["distributions"][0]["releases"] == []
    assert {"media_id": MEDIA, "group": "dept"} in body["media"]
    # Только чтение: повтор не требует нового счётчика и ничего не меняет.
    assert server.admin_cmd("overview")[1] == body


# -- журнал и команды -----------------------------------------------------------------
def test_events_are_acknowledged_up_to_the_last_contiguous_seq(server, device):
    status, body = device.post("/v3/events", {"catalog": 1, "events": [
        {"seq": 1, "code": "E01", "t": 1, "p": {}}, {"seq": 2, "code": "D01", "t": 2}]})
    assert (status, body) == (200, {"acked": 2})
    status, body = device.post("/v3/events", {"catalog": 1, "events": [
        {"seq": 5, "code": "E02", "t": 5}]})
    assert (status, body) == (200, {"acked": 5})
    status, log = server.admin_cmd("log", since=0)
    assert any(r["kind"] == "events_gap" for r in log["server"])


def test_a_replayed_admin_command_is_refused(server):
    body = canon.canonical({"cmd": "policy", "counter": 1, "group": "root", "allow_vm": True})
    headers = {"X-POA-Key-Id": server.admin_id, "Content-Length": str(len(body)),
               "X-POA-Signature": canon.b64(server.admin.sign(body))}
    assert server.request("POST", "/admin/v3/policy", headers, body)[0] == 200
    assert server.request("POST", "/admin/v3/policy", headers, body)[0] == 409


def test_unsigned_admin_command_is_refused(server):
    body = canon.canonical({"cmd": "policy", "counter": 99, "group": "root", "allow_vm": True})
    status, _, _ = server.request("POST", "/admin/v3/policy", {
        "X-POA-Key-Id": server.admin_id, "Content-Length": str(len(body)),
        "X-POA-Signature": canon.b64(ed25519.Ed25519PrivateKey.generate().sign(body))}, body)
    assert status == 403


def test_rdp_security_is_nla_unless_the_target_says_tls(server, device):
    base = {"id": "ws9", "name": "x", "type": "rdp", "host": "10.0.0.9", "port": 3389,
            "user": "u", "domain": "", "pin": "sha256:" + "0" * 64}
    assert server.admin_cmd("targets", media=MEDIA, targets=[base])[0] == 200
    assert server.admin_cmd("get_targets", media=MEDIA)[1]["targets"][0]["security"] == "nla"
    assert server.admin_cmd("targets", media=MEDIA, targets=[{**base, "security": "tls"}])[0] == 200
    assert server.admin_cmd("get_targets", media=MEDIA)[1]["targets"][0]["security"] == "tls"
    assert server.admin_cmd("targets", media=MEDIA, targets=[{**base, "security": "rdp"}])[0] == 400


def test_log_does_not_disclose_unowned_or_unscoped_events(server, device):
    other = "0a1b2c3d-11223345"
    with server.handler.store.tx() as db:
        for i in range(501):
            Store.log(db, "foreign", other)
        Store.log(db, "global")
        Store.log(db, "own", MEDIA)
        db.execute("INSERT INTO device_events(media_id,seq,code,received) VALUES (?,1,'E01',1)", (other,))
    status, page = server.admin_cmd("log", media=MEDIA)
    assert status == 200
    assert [r["kind"] for r in page["server"] if r["kind"] in ("own", "foreign", "global")] == ["own"]
    assert page["device"] == []


def test_receipt_is_bound_to_content_and_current_permissions(server, device):
    request = dict(cmd="policy", counter=server.counter + 1, group="root", allow_vm=True)
    assert server.admin_cmd("policy", group="root", allow_vm=True)[0] == 200
    assert server.admin_cmd("result", request=request)[0] == 200
    assert server.admin_cmd("result", request={**request, "allow_vm": False})[0] == 409
    assert server.admin_cmd("permissions", key=server.admin_id, roles=["media"], objects=[MEDIA])[0] == 200
    assert server.admin_cmd("log", media=MEDIA)[0] == 403
    assert server.admin_cmd("get_targets", media=MEDIA)[0] == 403
    assert server.admin_cmd("result", request=request)[0] == 403


def test_reader_scope_and_revoked_command_key(server, device):
    key, admin = server.admin_id, server.admin
    device.login()
    reader = ed25519.Ed25519PrivateKey.generate()
    rid = srv.fingerprint(reader.public_key())
    server.handler.admins[rid] = reader.public_key()
    assert server.admin_cmd("permissions", key=rid, roles=["reader"], read=[MEDIA])[0] == 200
    server.admin_id, server.admin = rid, reader
    assert server.admin_cmd("log", media=MEDIA)[1]["server"]
    assert server.admin_cmd("log", media="deadbeef")[0] == 403
    assert server.admin_cmd("overview")[0] == 403
    server.admin_id, server.admin = key, admin
    assert server.admin_cmd("permissions", key=key, revoke=True)[0] == 200
    assert server.admin_cmd("log")[0] == 403
    with server.handler.store.tx() as db:
        assert Store.media(db, MEDIA)["state"] == "revoked"
        assert not db.execute("SELECT 1 FROM employee_sessions").fetchone()


def test_pending_activation_is_stable_until_confirmed(server):
    dev = Device(server)
    server.register(MEDIA, dev.key)
    code = server.issue_code(MEDIA)
    first = dev.activate(code)[1]["grant"]
    second = dev.activate(code)[1]["grant"]
    assert first["link"] == second["link"] and first["totp"] == second["totp"]
    with server.handler.store.tx() as db:
        assert db.execute("SELECT used_by FROM activations").fetchone()[0] is None
    dev.login()
    assert server.admin_cmd("activation", media=MEDIA, code_hash="a"*64, expires=int(time.time())+60)[0] == 409


def test_audit_failure_cannot_restore_revoked_selection(server, device, monkeypatch):
    def failed(*args, **kwargs):
        raise OSError("journal unavailable")
    monkeypatch.setattr(Store, "log", failed)
    assert server.admin_cmd("targets", media=MEDIA, targets=[])[0] == 200


def test_logout_retry_cannot_close_a_new_session(server, device):
    old = device.login()["grant"]["session"]
    request = {"session": old, "nonce": secrets.token_hex(16)}
    assert device.post("/v3/session/logout", request)[0] == 200
    new = device.login()["grant"]["session"]
    assert device.post("/v3/session/logout", request)[0] == 200
    assert device.post("/v3/session/catalog", {"session": new, "nonce": secrets.token_hex(16)})[0] == 200


def test_recovery_checkpoint_needs_complete_chain_and_external_head(server, device, tmp_path):
    from poa_access.checkpoint import checkpoint, restore
    key = secrets.token_bytes(32)
    store = server.handler.store
    first, last = tmp_path / "first", tmp_path / "last"
    old = checkpoint(store, server.admin, key, first)
    device.login()
    server.handler.db.put(MEDIA, server.admin_id, "revoked", 2, None)
    head = checkpoint(store, server.admin, key, last, old)
    assert MEDIA.encode() not in last.read_bytes()
    args = head, key, server.handler.admins, server.admin, tmp_path / "restored.sqlite"
    for files in ([first], [last], []):
        with pytest.raises(ValueError):
            restore(files, *args)
    result = restore([first, last], *args)
    with result.tx() as db:
        assert Store.media(db, MEDIA)["state"] == "revoked"
        assert not db.execute("SELECT 1 FROM employee_sessions").fetchone()
    first.write_bytes(b"{}")
    with pytest.raises(KeyError):
        restore([first, last], *args)


def test_separate_vault_login_and_conflicting_updates(server, tmp_path):
    from portable_os_admin.container import ContainerManager
    manager = ContainerManager()
    password = "Test-Password-8821!"
    container = manager.create(tmp_path / "local", password)
    encrypted = manager.envelope(container)
    assert server.admin_cmd("vault_save", previous=0, envelope=encrypted)[1]["version"] == 1
    assert server.admin_cmd("vault_save", previous=0, envelope=encrypted)[1]["version"] == 1
    assert server.admin_cmd("vault_save", previous=0, envelope=manager.envelope(container))[0] == 409
    received = server.admin_cmd("vault_read")[1]
    opened = manager.open_envelope(received["envelope"], password, tmp_path / "copy")
    assert opened.admin_secret == container.admin_secret
    assert not opened.path.exists()
    assert server.admin_cmd("permissions", key=server.admin_id, roles=["media"], objects=["*"])[0] == 200
    assert server.admin_cmd("vault_read")[0] == 403


def test_release_signer_revocation_blocks_command_key_and_not_other_owner(server, device):
    old_id = server.admin_id
    release_key = canon.b64(secrets.token_bytes(32))
    assert server.admin_cmd("permissions", key=old_id, roles=["media", "assign", "chief"],
                            objects=["*"], signer=release_key)[0] == 200
    other = ed25519.Ed25519PrivateKey.generate()
    other_id = srv.fingerprint(other.public_key())
    server.handler.admins[other_id] = other.public_key()
    assert server.admin_cmd("permissions", key=other_id, roles=["chief", "media"], objects=["*"])[0] == 200
    server.admin, server.admin_id = other, other_id
    server.register("face0002-12345678", ed25519.Ed25519PrivateKey.generate())
    assert server.admin_cmd("retire_signers", signers=[release_key])[1]["affected"] == [old_id]
    assert server.admin_cmd("permissions", key=old_id, roles=["media"], objects=["*"])[0] == 400
    with server.handler.store.tx() as db:
        assert Store.media(db, MEDIA)["state"] == "revoked"
        assert Store.media(db, "face0002-12345678")["state"] == "ok"


def test_device_cannot_update_to_unassigned_or_substituted_release(server, device):
    data = b"release"
    digest = hashlib.sha256(data).hexdigest()
    assert server.admin_cmd("distribution", id="d1", family="redos", arch="x86_64", layout=3)[0] == 200
    assert server.upload_release_file("d1", 1, "release.json", data)[0] == 200
    assert server.admin_cmd("release", distribution="d1", serial=1, files={"release.json": digest})[0] == 200
    assert server.admin_cmd("update_allowed", media=MEDIA, serial=1, digest=digest)[0] == 403
    assert server.admin_cmd("assign", group="root", distribution="d1")[0] == 200
    assert server.admin_cmd("update_allowed", media=MEDIA, serial=1, digest="a"*64)[0] == 403
    assert server.admin_cmd("update_allowed", media=MEDIA, serial=1, digest=digest)[0] == 200


def test_employee_right_survives_loss_but_revocation_spans_both_media(server):
    devices = [Device(server, f"fde0000{i}-11111111") for i in range(3)]
    for dev in devices[:2]:
        recipient = assignment.encode(assignment.raw_public(x25519.X25519PrivateKey.generate().public_key()))
        server.register(dev.media, dev.key, recipient)
    params = dict(media=devices[0].media, employee="staff-1", resource="alpha")
    first = server.admin_cmd("decision", **params, allowed=True)[1]["revision"]
    server.handler.db.put(devices[0].media, server.admin_id, "revoked", 2, None)
    with server.handler.store.tx() as db:
        assert db.execute("SELECT allowed FROM decisions WHERE employee='staff-1'").fetchone()[0] == 1
    recipient = assignment.encode(assignment.raw_public(x25519.X25519PrivateKey.generate().public_key()))
    server.register(devices[2].media, devices[2].key, recipient)
    for dev in devices[1:]:
        assert server.admin_cmd("decision", media=dev.media, employee="staff-2",
                                resource="alpha", allowed=True)[0] == 403
        with server.handler.store.tx() as db:
            db.execute("INSERT INTO approvals VALUES (?, 'alpha', 1, ?)", (dev.media, first))
            assert v3._approved(db, dev.media, "staff-1", dict(id="alpha", version=1))
            assert not v3._approved(db, dev.media, "staff-1", dict(id="alpha", version=2))
    params["media"] = devices[1].media
    assert server.admin_cmd("decision", **params, allowed=False)[0] == 200
    with server.handler.store.tx() as db:
        for dev in devices[1:]:
            assert not v3._approved(db, dev.media, "staff-1", dict(id="alpha", version=1))
        assert Store.media(db, devices[0].media)["state"] == "revoked"


def test_recovery_reservation_cannot_be_duplicated(server):
    dev = Device(server)
    recipient = assignment.encode(assignment.raw_public(x25519.X25519PrivateKey.generate().public_key()))
    server.register(dev.media, dev.key, recipient)
    assert server.admin_cmd("recovery", media=dev.media, request_hash="a"*64, slot=2)[0] == 200
    assert server.admin_cmd("recovery", media=dev.media, request_hash="b"*64, slot=2)[0] == 409
    server.handler.db.put(dev.media, server.admin_id, "revoked", 2, None)
    assert server.admin_cmd("recovery", media=dev.media, request_hash="a"*64, slot=3)[0] == 403


def test_release_requests_resource_lock_after_commit_and_ignores_stale_request(server, device, tmp_path, monkeypatch):
    import socket
    configure_workplaces(server)
    catalog = device.login()["grant"]
    params, _ = device.choose(catalog)
    observed = []
    # Длина пути UNIX-сокета на macOS ограничена 104 байтами.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(server.handler, "state_dir", pathlib.Path("."))
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind("lock.sock")
        listener.listen(1)
        listener.settimeout(3)

        def resource():
            with listener.accept()[0] as peer:
                request = json.loads(peer.makefile("rb").readline())
                observed.append(request)
                with server.handler.store.tx() as db:
                    assert db.execute("SELECT target_id FROM employee_sessions").fetchone()[0] is None
                peer.sendall(canon.canonical({**request, "locked": True})+b"\n")
        responder = threading.Thread(target=resource, daemon=True)
        responder.start()
        request = {**params, "nonce": secrets.token_hex(16)}
        status, response = device.post("/v3/session/release", request)
        assert status == 200 and response["grant"]["lock"] == "confirmed"
        responder.join(3)
        assert observed[0]["resource"] == "alpha"
        assert not {"session", "token", "link", "password"} & observed[0].keys()
        assert device.post("/v3/session/release", request)[0] == 409


def test_disconnection_never_confirms_missing_resource(server, device):
    configure_workplaces(server)
    params, _ = device.choose(device.login()["grant"])
    status, reply = device.post("/v3/session/release", {**params, "nonce":secrets.token_hex(16)})
    assert status == 200 and reply["grant"]["lock"] == "unsupported"


def test_lock_request_needs_exact_reply_and_does_not_accept_wrong_generation(tmp_path, monkeypatch):
    from poa_access import resource_lock
    import socket
    monkeypatch.chdir(tmp_path)
    with socket.socket(socket.AF_UNIX) as server:
        server.bind("lock.sock")
        server.listen(1)
        server.settimeout(4)
        def wrong():
            with server.accept()[0] as peer:
                data = json.loads(peer.makefile("rb").readline())
                data.update(generation=7, locked=True)
                peer.sendall(canon.canonical(data)+b"\n")
        thread = threading.Thread(target=wrong, daemon=True)
        thread.start()
        assert resource_lock.request(pathlib.Path("."), employee="opaque", media=MEDIA,
                                     resource="alpha", generation=8) == "unconfirmed"
        thread.join(3)


def test_continuous_recovery_from_old_copy_does_not_restore_access(server, device, tmp_path):
    from poa_access import checkpoint, history
    from poa_access.db import Database
    from poa_access.store import Store
    store = server.handler.store
    folder = tmp_path / "independent"
    folder.mkdir(mode=0o700)
    key, second_key = secrets.token_bytes(32), secrets.token_bytes(32)
    ledger = history.History(folder, second_key)
    old = tmp_path / "old.aes"
    trusted = server.handler.admins
    configure_workplaces(server)
    device.login()
    base = checkpoint.checkpoint(store, server.admin, key, old)
    ledger.initialize(store, [old], base, key, trusted)
    server.handler.db.database.history = ledger
    before = ledger.token()
    assert server.admin_cmd("targets", media=MEDIA, targets=[])[0] == 200
    assert device.post("/v3/events", {"catalog":1, "events":[{"seq":1, "t":2, "code":"E01"}]})[1]["acked"] == 1
    device.login()
    with store.tx() as db:
        last_step = Store.access(db, MEDIA)["last_step"]
        counter = db.execute("SELECT counter FROM admin_counters WHERE key_id=?", (server.admin_id,)).fetchone()[0]
        events = db.execute("SELECT count(*) FROM device_events").fetchone()[0]
        count = db.execute("SELECT count(*) FROM server_log").fetchone()[0]
    latest = ledger.token()
    assert latest != before
    with pytest.raises(RuntimeError):
        with Database(server.db_path).tx():
            pytest.fail("unprotected database")
    with pytest.raises(history.HistoryError):
        ledger.reconcile([old], base, key, trusted, server.admin, tmp_path/"bad", before)
    # Отсутствие звена блокирует все старые обслуживающие узлы.
    lost = next(folder.glob("*.sealed"))
    raw = lost.read_bytes()
    lost.unlink()
    with pytest.raises(FileNotFoundError):
        with store.tx():
            pytest.fail("gap must block live access")
    with pytest.raises(FileNotFoundError):
        ledger.reconcile([old], base, key, trusted, server.admin, tmp_path/"bad", latest)
    with pytest.raises(history.HistoryError):
        with store.tx():
            pytest.fail("service must be paused")
    lost.write_bytes(raw)
    start = time.monotonic()
    with recovery_destination(tmp_path) as destination:
        recovered = ledger.reconcile([old], base, key, trusted, server.admin, destination, latest)
        with pytest.raises(history.HistoryError):
            with recovered.tx():
                pytest.fail("not resumed")
        ledger.resume(recovered.database, trusted, server.admin)
        with pytest.raises(history.HistoryError):
            with store.tx():
                pytest.fail("old node")
        server.handler.store = Store(destination, history=ledger)
        server.handler.db = srv.Database(destination, history=ledger)
        with recovered.tx() as db:
            assert Store.access(db, MEDIA)["last_step"] == last_step
            assert not db.execute("SELECT 1 FROM targets").fetchone()
            assert not db.execute("SELECT 1 FROM employee_sessions").fetchone()
            assert db.execute("SELECT count(*) FROM device_events").fetchone()[0] == events
            assert db.execute("SELECT count(*) FROM server_log").fetchone()[0] >= count
            assert not Store.advance_counter(db, server.admin_id, counter)
        assert device.post("/v3/session", {"totp":device.code(),"link":device.link,"status":{}})[0] == 401
        server.counter = counter
        configure_workplaces(server)
        device.choose(device.login()["grant"])
        print("first fresh grant after recovery", time.monotonic() - start)


@contextmanager
def recovery_destination(tmp_path):
    root = tmp_path / "recovery"
    root.mkdir(exist_ok=True)
    path, drop = _database(root)
    try:
        yield path
    finally:
        if drop:
            drop()


def test_release_authority_and_independent_log_access(server, device):
    key = canon.b64(secrets.token_bytes(32))
    assert server.admin_cmd("prepare_release", signer=key)[0] == 403
    assert server.admin_cmd("permissions", key=server.admin_id, roles=["media", "chief"],
                            objects=["*"], signer=key, builds=["c"*64])[0] == 200
    assert server.admin_cmd("prepare_release", signer=key)[0] == 403
    assert server.admin_cmd("prepare_release", signer=key, build="a"*64)[0] == 403
    assert server.admin_cmd("prepare_release", signer=key, build="c"*64)[1]["authorized"]
    assert server.admin_cmd("read_device", media=MEDIA)[0] == 403
    assert server.admin_cmd("get_permissions", key=server.admin_id)[1]["signers"] == [key]
    assert server.admin_cmd("permissions", key=server.admin_id, roles=["reader"], read=[MEDIA])[0] == 200
    assert server.admin_cmd("read_device", media=MEDIA)[1]["authorized"]
    assert server.admin_cmd("prepare_release", signer=key)[0] == 403
    assert server.admin_cmd("get_permissions", key=server.admin_id)[0] == 403


def test_device_event_never_saves_free_form_secret_or_foreign_employee(server, device):
    code = "SECRET-123456"
    batch = [dict(seq=1, t=1, code="W03", boot=code, p={
        "employee": "another", "reason": "password="+code, "result":"unsupported", "password":code,
        "resource":"office", "generation":3})]
    assert device.post("/v3/events", {"events":batch})[1]["acked"] == 1
    with server.handler.store.tx() as db:
        raw = dict(db.execute("SELECT * FROM device_events").fetchone())
        assert code not in json.dumps(raw)
        assert "another" not in raw["params"]
        assert json.loads(raw["params"])["resource"] == "office"


def test_recovery_keeps_denials_and_used_slots_after_checkpoint(server, tmp_path):
    """Ф10.2. После снимка права, ключ, выпуск и носитель теряют силу независимо."""
    from poa_access import checkpoint, history

    active, lost = (Device(server, name) for name in ("face0001-12345678", "face0002-12345678"))
    for dev in (active, lost):
        public = x25519.X25519PrivateKey.generate().public_key()
        server.register(dev.media, dev.key, assignment.encode(assignment.raw_public(public)))
    reader = ed25519.Ed25519PrivateKey.generate()
    rid = srv.fingerprint(reader.public_key())
    trusted = server.handler.admins
    trusted[rid] = reader.public_key()
    assert server.admin_cmd("permissions", key=rid, roles=["reader"], read=[active.media])[0] == 200
    pair = dict(employee="staff-1", media=active.media, resource="alpha")
    assert server.admin_cmd("decision", **pair, allowed=True)[0] == 200
    dist = dict(id="d1", family="redos", arch="x86_64", layout=3)
    assert server.admin_cmd("distribution", **dist)[0] == 200
    digest = hashlib.sha256(b"release").hexdigest()
    assert server.upload_release_file("d1", 1, "release.json", b"release")[0] == 200
    assert server.admin_cmd("release", distribution="d1", serial=1, files={"release.json": digest})[0] == 200
    assert server.admin_cmd("assign", group="root", distribution="d1")[0] == 200
    update = dict(media=active.media, serial=1, digest=digest)
    assert server.admin_cmd("update_allowed", **update)[0] == 200

    folder = tmp_path / "independent"
    folder.mkdir(mode=0o700)
    ledger = history.History(folder, secrets.token_bytes(32))
    key = secrets.token_bytes(32)
    old = tmp_path / "base.aes"
    store = server.handler.store
    base = checkpoint.checkpoint(store, server.admin, key, old)
    ledger.initialize(store, [old], base, key, trusted)
    server.handler.db.database.history = ledger
    assert server.admin_cmd("decision", **pair, allowed=False)[0] == 200
    assert server.admin_cmd("recovery", media=active.media, slot=2, request_hash="a"*64)[0] == 200
    assert server.admin_cmd("permissions", key=rid, revoke=True)[0] == 200
    assert server.admin_cmd("distribution", **dist, min_serial=2)[0] == 200
    server.handler.db.put(lost.media, server.admin_id, "revoked", 2, None)
    with recovery_destination(tmp_path) as destination:
        recovered = ledger.reconcile([old], base, key, trusted, server.admin, destination, ledger.token())
        manifest = tmp_path / "releases/d1/1/release.json"
        manifest.write_bytes(b"damaged")
        with pytest.raises(history.HistoryError):
            ledger.resume(recovered.database, trusted, server.admin)
        with pytest.raises(history.HistoryError):
            with recovered.tx():
                pytest.fail("restored service must remain paused")
        with pytest.raises(history.HistoryError):
            ledger.resume(recovered.database, trusted, server.admin, state_dir=tmp_path)
        manifest.write_bytes(b"release")
        with pytest.raises(history.HistoryError):
            ledger.resume(recovered.database, trusted, server.admin, state_dir=tmp_path, admins={})
        ledger.resume(recovered.database, trusted, server.admin, state_dir=tmp_path)
        server.handler.store = Store(destination, history=ledger)
        server.handler.db = srv.Database(destination, history=ledger)
        assert server.admin_cmd("decision_status", **pair)[0] == 409
        assert server.admin_cmd("recovery", media=active.media, slot=2, request_hash="b"*64)[0] == 409
        assert server.admin_cmd("recovery", media=lost.media, slot=3, request_hash="c"*64)[0] == 403
        assert server.admin_cmd("update_allowed", **update)[0] == 403
        assert server.admin_cmd("get_permissions", key=rid)[1]["revoked"]
        server.admin_id, server.admin = rid, reader
        assert server.admin_cmd("log", media=active.media)[0] == 403


def test_first_admin_requires_separate_keys_and_cannot_bootstrap_twice(tmp_path):
    import subprocess
    import sys
    from portable_os_admin.admin.vault import generate_login, public_login
    from poa_access import authority

    db_file = tmp_path / "roles.sqlite"
    public = generate_login(tmp_path / "personal.pem", "TestLogin-2026!")
    fingerprint, _ = public_login(public)
    key = fingerprint[:16]
    command = [sys.executable, "-m", "poa_access.authority", str(db_file)]

    def bootstrap(*args):
        return subprocess.run(command + list(args), cwd=SERVER_DIR, capture_output=True).returncode

    assert bootstrap("--first-login", str(public)) == 0
    assert bootstrap("--first-login", str(public)) != 0
    assert bootstrap(key) != 0
    assert bootstrap("1"*16) == 0
    assert bootstrap("2"*16) != 0
    with Store(db_file).tx() as db:
        assert authority.allows(db, key, "vault_read")
        assert not authority.allows(db, key, "permissions")
        assert authority.allows(db, "1"*16, "permissions")
        assert not authority.allows(db, "1"*16, "vault_read")


def test_pin_recovery_checks_employee_and_never_consumes_a_machine_slot(server):
    dev = Device(server)
    recipient = assignment.encode(assignment.raw_public(x25519.X25519PrivateKey.generate().public_key()))
    server.register(dev.media, dev.key, recipient)
    params = dict(media=dev.media, employee="staff-1", pin_action="reset-pin",
                  device=canon.b64(assignment.raw_public(dev.key.public_key())))
    assert server.admin_cmd("recovery", **params) == (200, {"ok": True, "authorized": True})
    for change in ({"employee": "another"}, {"device": "another"}):
        assert server.admin_cmd("recovery", **{**params, **change})[0] == 403
    assert server.admin_cmd("recovery", **params, slot=2)[0] == 400
    assert server.admin_cmd("recovery", media=dev.media, slot=2, request_hash="a"*64)[0] == 200
    server.handler.db.put(dev.media, server.admin_id, "revoked", 2, None)
    assert server.admin_cmd("recovery", **params)[0] == 403


def test_profile_can_tighten_totp_limit_across_connections(server, device, monkeypatch):
    monkeypatch.setattr(server.handler, "totp_fail_limit", 2, raising=False)
    for _ in range(2):
        assert device.post("/v3/session", {"totp": "invalid", "link": device.link, "status": {}})[0] == 401
    assert device.session()[0] == 423
    assert server.admin_cmd("unblock", media=device.media)[0] == 200
    assert device.session()[0] == 200


def test_gaps_inside_and_between_batches_are_counted_once(server, device):
    events = [dict(seq=i, code="W02", t=1) for i in (1, 3, 5)]
    assert device.post("/v3/events", {"events": events})[1]["acked"] == 5
    assert device.post("/v3/events", {"events": events})[1]["acked"] == 5
    rows = server.admin_cmd("log", media=MEDIA)[1]["server"]
    gaps = [json.loads(e["detail"]) for e in rows if e["kind"] == "events_gap"]
    assert [(g["first"],g["last"]) for g in gaps] == [(2,2),(4,4)]


def test_removed_assignment_scope_does_not_restore_live_access(server, device):
    configure_workplaces(server)
    params, _ = device.choose(device.login()["grant"])
    for roles in (["media", "chief"], ["media", "assign", "chief"]):
        assert server.admin_cmd("permissions", key=server.admin_id, roles=roles, objects=["*"])[0] == 200
    assert device.post("/v3/session/renew", {**params, "nonce": secrets.token_hex(16)})[0] != 200
    assert not device.login()["grant"]["targets"]
    with server.handler.store.tx() as db:
        assert not db.execute("SELECT 1 FROM certs WHERE revoked_at IS NULL").fetchone()


def test_permanent_revoke_retires_signer_and_cancels_pending_access(server, device):
    key = canon.b64(secrets.token_bytes(32))
    assert server.admin_cmd("permissions", key=server.admin_id, roles=["media", "assign", "chief", "system"],
                            objects=["*"], signer=key)[0] == 200
    configure_workplaces(server)
    assert server.admin_cmd("permissions", key=server.admin_id, revoke=True)[0] == 200
    with server.handler.store.tx() as db:
        assert db.execute("SELECT 1 FROM retired_signers WHERE signer=?", (key,)).fetchone()
        assert not db.execute("SELECT 1 FROM targets WHERE media_id=?", (MEDIA,)).fetchone()
        assert not db.execute("SELECT 1 FROM activations WHERE used_by IS NULL AND expires>?",
                              (int(time.time()),)).fetchone()
        old = db.execute("SELECT policy FROM permissions WHERE key_id=?", (server.admin_id,)).fetchone()
        assert json.loads(old[0])["objects"] == ["*"]


def test_rejected_log_insert_cannot_undo_block_or_logout(server, device, monkeypatch):
    monkeypatch.setattr(server.handler, "totp_fail_limit", 1, raising=False)
    configure_workplaces(server)
    device.choose(device.login()["grant"])
    with server.handler.store.tx() as db:
        if db.postgres:
            db.execute("ALTER TABLE server_log ADD CHECK (kind IS NULL) NOT VALID")
        else:
            db.execute("CREATE TRIGGER broken_log BEFORE INSERT ON server_log "
                       "BEGIN SELECT RAISE(ABORT, 'log unavailable'); END")
    assert device.post("/v3/session", {"totp": "invalid", "link": device.link, "status": {}})[0] == 401
    assert device.session()[0] == 423
    with server.handler.store.tx() as db:
        assert not db.execute("SELECT 1 FROM employee_sessions").fetchone()
        assert not db.execute("SELECT 1 FROM certs WHERE revoked_at IS NULL").fetchone()


def test_published_release_cannot_be_overwritten_by_upload(server):
    data = b"published"
    assert server.admin_cmd("distribution", id="d1", family="redos", arch="x86_64", layout=3)[0] == 200
    assert server.upload_release_file("d1", 1, "release.json", data)[0] == 200
    assert server.admin_cmd("release", distribution="d1", serial=1,
                            files={"release.json": hashlib.sha256(data).hexdigest()})[0] == 200
    assert server.upload_release_file("d1", 1, "release.json", b"different")[0] == 409
    assert server.upload_release_file("d1", 1, "extra", b"different")[0] == 409
    assert server.upload_release_file("d1", 1, "release.json", data)[0] == 200
    assert server.request("GET", "/v3/release/d1/1/release.json")[:2] == (200, data)


def test_descriptor_and_vpn_survive_restore_but_not_aborted_command(server, monkeypatch, tmp_path):
    from poa_access.checkpoint import checkpoint, restore

    doc = {"descriptor": {"serial": 12}}
    assert server.admin_cmd("descriptor", document=doc)[0] == 200
    operation = v3.COMMANDS["descriptor"]
    def abort(*args):
        operation(*args)
        raise v3.Refused(409, {"error": "failed"})
    with monkeypatch.context() as patch:
        patch.setitem(v3.COMMANDS, "descriptor", abort)
        assert server.admin_cmd("descriptor", document={"descriptor": {"serial": 13}})[0] == 409
    assert json.loads(server.request("GET", "/v3/descriptor")[1]) == doc
    assert server.admin_cmd("descriptor", document={"descriptor": {"serial": 10}})[0] == 409
    remotes = [dict(host="vpn.example.org", port=1194, proto="udp")]
    assert server.admin_cmd("vpn", remotes=remotes)[0] == 200
    backup, key = tmp_path/"settings.backup", secrets.token_bytes(32)
    head = checkpoint(server.handler.store, server.admin, key, backup)
    restored = restore([backup], head, key, server.handler.admins, server.admin, tmp_path/"settings.sqlite")
    monkeypatch.setattr(server.handler, "store", restored)
    (tmp_path/"descriptor.json").write_text("{}")
    (tmp_path/"vpn.json").write_text("{}")
    assert json.loads(server.request("GET", "/v3/descriptor")[1]) == doc
    with restored.tx() as db:
        assert v3._vpn_settings(db)["remotes"] == remotes


def test_concurrent_activation_has_one_secret_and_only_one_confirmation(server):
    device = Device(server)
    server.register(device.media, device.key)
    code = server.issue_code(device.media)
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(device.activate, [code, code]))
    assert [status for status, _ in results] == [200, 200]
    a, b = [answer["grant"] for _, answer in results]
    assert a["totp"] == b["totp"] and a["link"] == b["link"]
    status, body = device.session()
    assert status == 200
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(device.confirm, [body["proposal"]]*2))
    assert sorted(status for status, _ in results) == [200, 403]
    with server.handler.store.tx() as db:
        assert db.execute("SELECT count(*) FROM employee_sessions WHERE session_id IS NOT NULL").fetchone()[0] == 1
        assert db.execute("SELECT count(*) FROM activations WHERE used_by IS NOT NULL").fetchone()[0] == 1


def test_release_withdraws_vpn_certificate_without_waiting_for_expiry(server, device):
    configure_workplaces(server)
    params, grant = device.choose(device.login()["grant"])
    serial = x509.load_pem_x509_certificate(grant["vpn"]["cert"].encode()).serial_number
    status, _, _ = server.request("GET", "/v3/crl")
    assert status == 200
    assert device.post("/v3/session/release", {**params, "nonce": secrets.token_hex(16)})[0] == 200
    _, raw, _ = server.request("GET", "/v3/crl")
    assert x509.load_pem_x509_crl(raw).get_revoked_certificate_by_serial_number(serial) is not None
    assert device.post("/v3/session/catalog", dict(session=params["session"], nonce=secrets.token_hex(16)))[0] == 200


def test_key_revocation_allows_only_scoped_reader_to_trace_previous_session(server, device):
    configure_workplaces(server)
    params, _ = device.choose(device.login()["grant"])
    owner = server.admin_id
    chief = ed25519.Ed25519PrivateKey.generate()
    cid = srv.fingerprint(chief.public_key())
    server.handler.admins[cid] = chief.public_key()
    assert server.admin_cmd("permissions", key=cid, roles=["reader", "chief"], objects=["*"], read=[MEDIA])[0] == 200
    server.admin, server.admin_id = chief, cid
    assert server.admin_cmd("permissions", key=owner, revoke=True)[0] == 200
    previous = server.admin_cmd("get_permissions", key=owner)[1]
    assert previous["revoked"] and not previous["rights"] and previous["previous"]["objects"] == ["*"]
    rows = server.admin_cmd("log", media=MEDIA)[1]["server"]
    events = {r["kind"]: json.loads(r["detail"]) for r in rows if r["detail"]}
    traced = events["admin_key_revoked"]
    assert traced["resource"] == params["target_id"] and traced["owner"] == owner
    assert traced["connection"] == events["lease_select"]["connection"]
    assert params["session"] not in json.dumps(rows)
    assert server.admin_cmd("permissions", key=cid, roles=["reader", "chief"], objects=["*"], read=["deadbeef"])[0] == 200
    assert server.admin_cmd("log", media=MEDIA)[0] == 403
    assert not server.admin_cmd("log")[1]["server"]


def test_restored_database_never_renews_a_pre_failure_vpn_certificate(server, device, tmp_path):
    from poa_access.checkpoint import checkpoint, restore
    configure_workplaces(server)
    device.choose(device.login()["grant"])
    key = secrets.token_bytes(32)
    path = tmp_path / "issued.aes"
    head = checkpoint(server.handler.store, server.admin, key, path)
    result = restore([path], head, key, server.handler.admins, server.admin, tmp_path / "after.sqlite")
    with result.tx() as db:
        assert not db.execute("SELECT 1 FROM employee_sessions").fetchone()
        assert db.execute("SELECT revoked_at FROM certs").fetchone()[0] is not None


def test_without_acceptable_fallback_old_slot_cannot_login_or_renew(server, device):
    configure_workplaces(server)
    params, _ = device.choose(device.login()["grant"])
    assert server.admin_cmd("distribution", id="mandatory", family="redos", arch="x86_64", layout=3,
                            min_serial=12)[0] == 200
    assert server.admin_cmd("assign", group="root", distribution="mandatory")[0] == 200
    assert device.post("/v3/session/renew", {**params, "nonce": secrets.token_hex(16)})[0] == 426
    status, reply = device.session(serial=1)
    assert status == 426 and reply["release"] is None
    data = b"obsolete"
    assert server.upload_release_file("mandatory", 11, "release.json", data)[0] == 200
    assert server.admin_cmd("release", distribution="mandatory", serial=11,
                            files={"release.json": hashlib.sha256(data).hexdigest()})[0] == 200
    status, reply = device.session(serial=11)
    assert status == 426 and reply["release"] is None
    assert device.session(serial=12)[0] == 200
