"""Клиент сервера доступа на носителе (`runtime/poa_client.py`) против живого сервера."""
from __future__ import annotations

import datetime
import importlib.util
import json
import pathlib
import ssl
import sys

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.x509.oid import NameOID

from portable_os_admin.admin.access_client import AccessClient, AccessServerError
from portable_os_admin.admin.revocation_client import signing_key
from portable_os_admin.install.access.runtime import poa_assignment, poa_openvpn

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module      # dataclasses ищут свой модуль в sys.modules
    spec.loader.exec_module(module)
    return module


harness = _load("access_server_harness2", ROOT / "tests" / "test_access_server.py")
rt = _load("poa_client", ROOT / "src/portable_os_admin/install/access/runtime/poa_client.py")


@pytest.fixture
def world(tmp_path, monkeypatch, request):
    clock = harness.Clock()
    monkeypatch.setattr(harness.totp, "time", clock)
    seed = b"\x31" * 32 if getattr(request, "param", False) else None
    server = harness._Server(tmp_path, clock, admin=signing_key(seed) if seed else None)
    device = harness.Device(server)
    if seed:
        private = x25519.X25519PrivateKey.generate()
        assignment_path = tmp_path / "assignment.key"
        assignment_path.write_bytes(private.private_bytes(serialization.Encoding.PEM,
                                                           serialization.PrivateFormat.PKCS8,
                                                           serialization.NoEncryption()))
        monkeypatch.setitem(sys.modules, "poa_assignment", poa_assignment)
        assignment = rt.AssignmentTrust(poa_assignment.encode(poa_assignment.raw_public(server.admin.public_key())),
                                        str(assignment_path), str(tmp_path / "accepted-assignment"))
    else:
        assignment = None
    server.register(device.media, device.key, assignment.recipient if assignment else "")
    key_path = tmp_path / "device.key"
    key_path.write_bytes(device.key.private_bytes(serialization.Encoding.PEM,
                                                  serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))
    server_key = server.sign_key.public_key().public_bytes(serialization.Encoding.Raw,
                                                           serialization.PublicFormat.Raw)
    client = rt.Client(rt.Endpoint(f"http://127.0.0.1:{server.port}"), device.media,
                       rt.FileSigner(str(key_path)), (server_key,), assignment)
    state = rt.State(str(tmp_path / "access.json"))
    yield server, client, state
    server.close()


def _vpn():
    key = ec.generate_private_key(ec.SECP256R1())
    return {"provider": "openvpn", "public_key": key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()}


@pytest.fixture
def organization_ovpn():
    ca_key, ca_pem = harness.ca.new_ca("Organization VPN test")
    key = ec.generate_private_key(ec.SECP256R1())
    cert, _, _ = harness.ca.issue_client(serialization.load_pem_private_key(ca_key, None), ca_pem,
                                        "profile-test", key.public_key())
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    return ("client\ndev tun\nproto udp\nremote 198.18.47.1 1194\n"
            "verify-x509-name org-vpn.example.org name\n"
            f"<ca>\n{ca_pem.decode()}</ca>\n<cert>\n{cert.decode()}</cert>\n"
            f"<key>\n{private.decode()}</key>\n")


def _approve(admin, media):
    for resource, version in admin.sources[media]["versions"].items():
        pair = dict(media=media, employee="staff-1", resource=resource)
        decision = admin.command("decision", **pair, allowed=True)
        admin.command("approve", **pair, decision=decision["revision"], version=version)


def _activate(server, client, state):
    grant = client.activate(server.issue_code(client.media), {"virt": "none"})
    state.save({"link": grant["link"], "totp": grant["totp"]})
    return grant["totp"]["secret"]


def test_activation_and_two_logins_keep_the_chain(world):
    server, client, state = world
    secret = _activate(server, client, state)
    harness.configure_workplaces(server)
    for _ in range(2):
        server.clock.now += 30
        code = harness.totp.code_at(secret, int(server.clock.now // 30))
        catalog = client.login(state, code, {"virt": "none", "serial": 1})
        grant = client.select(catalog["session"], catalog["targets"][0], 1, _vpn())
        renewed = client.renew(catalog["session"], catalog["targets"][0], 1)
        assert rt.boottime() < renewed["_deadline"] <= rt.boottime() + 300
        assert "BEGIN CERTIFICATE" in grant["vpn"]["cert"]
    assert json.loads(pathlib.Path(state.path).read_text())["link"]


@pytest.mark.parametrize("world", [True], indirect=True)
def test_protected_assignments_through_admin_server_and_medium(world, monkeypatch):
    server, client, state = world
    admin = AccessClient(client.endpoint.url, b"\x31" * 32)
    recipient = client.assignment.recipient
    targets = [{"id": name, "name": name, "type": "rdp", "host": host, "port": 3389,
                "pin": "sha256:" + "a" * 64} for name, host in [("alpha", "10.0.0.5"), ("beta", "10.0.0.6")]]
    assert server.admin_cmd("vpn", remotes=[{"host": "gw.test", "port": 1194, "proto": "udp"}])[0] == 200
    with pytest.raises(AccessServerError, match="bad_assignment"):
        admin.command("targets", media=client.media, targets=targets)
    assert admin.set_targets(client.media, targets, recipient_b64=recipient) == 2
    _approve(admin, client.media)
    assert [t["host"] for t in admin.get_targets(client.media, recipient_b64=recipient)] == ["10.0.0.5", "10.0.0.6"]
    first = admin.command("get_targets", media=client.media)["assignment"]
    with server.handler.store.tx() as db:
        stored = db.execute("SELECT bundle FROM work_assignments WHERE media_id = ?", (client.media,)).fetchone()
        assert all(t["host"] not in stored["bundle"] for t in targets)
        assert db.execute("SELECT 1 FROM targets WHERE media_id = ?", (client.media,)).fetchone() is None

    code = admin.issue_activation(client.media)
    activated = client.activate(code, {"virt": "none"})
    secret = activated["totp"]["secret"]
    state.save({"link": activated["link"]})
    server.clock.now += 30
    catalog = client.login(state, harness.totp.code_at(secret, int(server.clock.now // 30)), {})
    alpha = catalog["targets"][0]
    sent = []
    post = client._signed_post

    def capture(path, obj):
        result = post(path, obj)
        sent.append(json.dumps(result))
        return result

    monkeypatch.setattr(client, "_signed_post", capture)
    grant = client.select(catalog["session"], alpha, 1, _vpn())
    assert grant["target"]["host"] == "10.0.0.5"
    assert "BEGIN CERTIFICATE" in grant["vpn"]["cert"]
    assert all(t["host"] not in sent[-1] for t in targets)

    packet = first["packets"]["alpha"]
    manifest = first["document"]["manifest"]
    with pytest.raises(poa_assignment.AssignmentError, match="assignment_decryption"):
        poa_assignment.device_target(packet, manifest, manifest["entries"][0], x25519.X25519PrivateKey.generate())
    wrong = poa_assignment.create_bundle(server.admin, client.media, recipient, 2, targets, first)
    wrong["packets"]["alpha"]["device"] = wrong["packets"]["beta"]["device"]
    with pytest.raises(AccessServerError, match="bad_assignment"):
        admin.command("targets", media=client.media, previous=1, assignment=wrong)
    with pytest.raises(AccessServerError, match="assignment_changed"):
        admin.command("targets", media=client.media, previous=0, assignment=first)

    targets[1]["host"] = "10.0.0.8"
    assert admin.set_targets(client.media, targets, recipient_b64=recipient) == 2
    _approve(admin, client.media)
    renewed = client.renew(catalog["session"], alpha, 1)
    assert renewed["targets"][0] == alpha
    assert renewed["targets"][1]["version"] == 2

    # Даже узел со своим ключом допуска не может подсунуть прежнюю опись.
    def stale_catalog(_path, body):
        reply = {**body, "purpose": "catalog", "media": client.media,
                 "targets": catalog["targets"], "assignment": first["document"]}
        return harness.canon.signed("grant", reply, server.sign_key)

    monkeypatch.setattr(client, "_signed_post", stale_catalog)
    with pytest.raises(rt.AccessError, match="assignment_invalid"):
        client.catalog(catalog["session"])

    monkeypatch.setattr(client, "_signed_post", post)
    targets[0]["host"] = "10.0.0.9"
    assert admin.set_targets(client.media, targets, recipient_b64=recipient) == 2
    _approve(admin, client.media)
    with pytest.raises(rt.AccessError, match="assignment_changed"):
        client.renew(catalog["session"], alpha, 1)


@pytest.mark.parametrize("world", [True], indirect=True)
def test_external_openvpn_selection_with_no_ca_on_access_server(world, organization_ovpn, monkeypatch):
    server, client, state = world
    server.handler.secrets.ca_key = None
    server.handler.secrets.ca_cert_pem = b""
    server.handler.secrets.tls_crypt_v2_server = b""
    admin = AccessClient(client.endpoint.url, b"\x31" * 32)
    profile = poa_openvpn.import_profile(organization_ovpn)
    target = {"id": "alpha", "name": "alpha", "type": "rdp", "host": "10.0.0.5",
              "port": 3389, "pin": "sha256:" + "a" * 64, "openvpn": profile}
    assert admin.set_targets(client.media, [target], recipient_b64=client.assignment.recipient) == 1
    _approve(admin, client.media)
    assert admin.get_targets(client.media, recipient_b64=client.assignment.recipient)[0]["openvpn"] == profile
    activated = client.activate(admin.issue_activation(client.media), {"virt": "none"})
    secret = activated["totp"]["secret"]
    state.save({"link": activated["link"]})
    server.clock.now += 30
    catalog = client.login(state, harness.totp.code_at(secret, int(server.clock.now // 30)), {})

    original = client._signed_post

    def capture(path, obj):
        response = original(path, obj)
        if path.endswith("/select"):
            assert "vpn" not in obj and "vpn" not in response["grant"]
            assert "packet" in response["grant"]
            assert "BEGIN" not in json.dumps(response)
        return response

    monkeypatch.setattr(client, "_signed_post", capture)
    entry = catalog["targets"][0]
    assert entry["transport"] == poa_assignment.EXTERNAL_OPENVPN
    grant = client.select(catalog["session"], entry, 1, None)
    assert grant["vpn"] == profile
    assert "openvpn" not in grant["target"]
    assert client.renew(catalog["session"], entry, 1)["revision"] == entry["revision"]
    with server.handler.store.tx() as db:
        assert db.execute("SELECT serial FROM certs").fetchone() is None


def test_external_profile_only_generates_one_target_route(organization_ovpn):
    profile = poa_openvpn.import_profile(organization_ovpn)
    config = poa_openvpn.client_config(profile, "tun" + "1" * 12, ["10.0.0.5"])
    assert "verify-x509-name org-vpn.example.org name" in config
    assert "route-nopull" in config.splitlines()
    assert [line for line in config.splitlines() if line.startswith("route ")] == [
        "route 10.0.0.5 255.255.255.255 vpn_gateway"]


@pytest.mark.parametrize("directive", [
    "config other.ovpn", "up /tmp/script", "plugin /tmp/plugin", "ca /tmp/ca",
    "redirect-gateway", "remote-cert-tls client", "dev tap",
])
def test_external_profile_rejects_options_outside_managed_subset(organization_ovpn, directive):
    with pytest.raises(poa_openvpn.ProfileError, match="Недопустимый параметр"):
        poa_openvpn.import_profile(organization_ovpn + directive)


def test_external_profile_requires_exact_gateway_name_and_matching_key(organization_ovpn):
    with pytest.raises(poa_openvpn.ProfileError):
        poa_openvpn.import_profile(organization_ovpn.replace("example.org name", "example.org name-prefix"))
    key = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    substituted = organization_ovpn.split("<key>")[0] + f"<key>\n{key}</key>\n"
    with pytest.raises(poa_openvpn.ProfileError, match="не совпадает"):
        poa_openvpn.import_profile(substituted)


def test_a_grant_signed_by_another_key_is_rejected(world):
    server, client, state = world
    secret = _activate(server, client, state)
    client.server_keys = (b"\x00" * 32,)
    server.clock.now += 30
    with pytest.raises(rt.AccessError, match="grant_signature"):
        client.login(state, harness.totp.code_at(secret, int(server.clock.now // 30)),
                     {"virt": "none"})


@pytest.mark.parametrize("change,reason", [
    ({"purpose": "select"}, "grant_binding"), ({"nonce": "0" * 32}, "grant_binding"),
    ({"revision": "f" * 64}, "grant_binding"), ({"not_after": 401}, "grant_lifetime"),
])
def test_renew_checks_the_signed_response_context(world, change, reason, monkeypatch):
    server, client, _ = world
    entry = {"id": "a", "name": "a", "version": 1, "revision": "a" * 64}
    session = "b" * 32

    def reply(_path, request):
        grant = {**request, "purpose": "renew", "media": client.media, "server_time": 100,
                 "not_after": 400, "targets": [entry], **change}
        return harness.canon.signed("grant", grant, server.sign_key)

    monkeypatch.setattr(client, "_signed_post", reply)
    with pytest.raises(rt.AccessError, match=reason):
        client.renew(session, entry, 2)


def test_delayed_renewal_is_rejected_and_profile_hash_covers_the_pin(world, monkeypatch):
    server, client, state = world
    harness.configure_workplaces(server)
    secret = _activate(server, client, state)
    server.clock.now += 30
    catalog = client.login(state, harness.totp.code_at(secret, int(server.clock.now // 30)), {})
    entry = catalog["targets"][0]
    selected = client.select(catalog["session"], entry, 1, _vpn())
    selected["target"]["pin"] = "sha256:" + "f" * 64
    with pytest.raises(rt.AccessError, match="assignment_changed"):
        rt._checked_profile(selected, entry)
    timestamps = iter([1000.0, 1300.0])
    monkeypatch.setattr(rt, "boottime", lambda: next(timestamps))
    with pytest.raises(rt.AccessError, match="session_expired"):
        client.renew(catalog["session"], entry, 1)


def test_refusal_carries_the_server_reason(world):
    server, client, state = world
    _activate(server, client, state)
    with pytest.raises(rt.AccessError) as caught:
        client.login(state, "000000", {"virt": "none"})
    assert (caught.value.code, caught.value.reason) == (401, "totp")


def test_plain_http_is_refused_except_loopback_in_tests():
    with pytest.raises(rt.AccessError, match="insecure"):
        rt.Endpoint("http://access.example.org").request("GET", "/v3/crl")


# -- TLS с закреплением ----------------------------------------------------------
def _self_signed(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "access.test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
    cert_path, key_path = tmp_path / "tls.crt", tmp_path / "tls.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    pin = rt.spki_sha256(cert.public_bytes(serialization.Encoding.DER))
    return str(cert_path), str(key_path), pin


def test_pinned_tls_passes_and_a_foreign_key_is_cut_off(world, tmp_path):
    server, client, state = world
    cert, key, pin = _self_signed(tmp_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.httpd.socket = context.wrap_socket(server.httpd.socket, server_side=True)
    url = f"https://127.0.0.1:{server.port}"
    status, _ = rt.Endpoint(url, (pin,)).request("GET", "/v3/crl")
    assert status == 200
    with pytest.raises(rt.PinMismatch):
        rt.Endpoint(url, ("0" * 64,)).request("GET", "/v3/crl")


@pytest.mark.parametrize("world", [True], indirect=True)
def test_direct_assignment_binds_server_and_remote_id_and_requires_mfa(world):
    server, client, state = world
    admin = AccessClient(client.endpoint.url, b"\x31" * 32)
    peer = {"id": "desk", "name": "Цех", "type": "rudesktop", "peer_id": "123456789",
            "transport": poa_assignment.DIRECT, "server": "rd.example.test:8443", "always_relay": True}
    recipient = client.assignment.recipient
    admin.set_targets(client.media, [peer], recipient_b64=recipient)
    assert admin.get_targets(client.media, recipient_b64=recipient) == [peer]
    with pytest.raises(rt.AccessError):
        client.catalog("0" * 32)
    activation = client.activate(admin.issue_activation(client.media), {"virt": "none"})
    state.save({"link": activation["link"]})
    secret = activation["totp"]["secret"]
    catalog = client.login(state, harness.totp.code_at(secret, int(server.clock.now // 30)), {})
    assert not catalog["targets"]
    _approve(admin, client.media)
    catalog = client.catalog(catalog["session"])
    entry, = catalog["targets"]
    grant = client.select(catalog["session"], entry, 1, None)
    assert grant["target"] == peer and "vpn" not in grant
    assert peer["peer_id"] not in json.dumps(catalog) and peer["server"] not in json.dumps(catalog)
    assert client.renew(catalog["session"], entry, 1)["_deadline"] > rt.boottime()
    bundle = admin.command("get_targets", media=client.media)["assignment"]
    manifest = bundle["document"]["manifest"]
    altered = {**manifest["entries"][0], "transport": poa_assignment.EXTERNAL_OPENVPN}
    with pytest.raises(poa_assignment.AssignmentError, match="assignment_changed"):
        poa_assignment.device_target(bundle["packets"]["desk"], manifest, altered, client.assignment.key)
    for extra in ({"transport": "other"}, {"local_id": "123"}, {"command": "/bin/true"}, {"openvpn": {}},
                  {"always_relay": "Y"}, {"always_relay": 1}):
        with pytest.raises(poa_assignment.AssignmentError):
            poa_assignment.checked_target({**peer, **extra})
    admin.set_targets(client.media, [], recipient_b64=recipient)
    with pytest.raises(rt.AccessError, match="assignment_changed"):
        client.renew(catalog["session"], entry, 1)


@pytest.mark.parametrize("bad", ["", "-option", "rd.test:0", "rd.test:65536", "rd.test:1/x",
                                 "rd.test,other.test", "login@rd.test", "rd.test\n--service"])
def test_rudesktop_endpoint_is_data(bad):
    with pytest.raises(poa_assignment.AssignmentError):
        poa_assignment.rudesktop_server(bad)


def test_rudesktop_account_window_does_not_require_a_peer():
    target = {"id": "rd", "name": "Аккаунт", "type": "rudesktop", "transport": "direct",
              "server": "RD.Example.Org", "peer_id": ""}
    parsed = poa_assignment.checked_target(target)
    assert parsed["server"] == "rd.example.org:443"
    assert parsed["peer_id"] == ""


@pytest.mark.parametrize("world", [True], indirect=True)
def test_employee_decision_revoke_and_recipient_substitution(world, monkeypatch):
    server, client, state = world
    admin = AccessClient(client.endpoint.url, b"\x31" * 32)
    media, recipient = client.media, client.assignment.recipient
    peer = dict(id="desk", name="Цех", type="rudesktop", peer_id="",
                transport=poa_assignment.DIRECT, server="rd.example.test:8443")
    admin.set_targets(media, [peer], recipient_b64=recipient)
    assert "admin" not in admin.command("get_targets", media=media)["assignment"]["packets"]["desk"]
    _approve(admin, media)
    activated = client.activate(admin.issue_activation(media), {"virt": "none"})
    state.save({"link": activated["link"]})
    code = harness.totp.code_at(activated["totp"]["secret"], int(server.clock.now // 30))
    session = client.login(state, code, {})
    entry, = session["targets"]
    client.select(session["session"], entry, 1, None)
    admin.command("decision", media=media, employee="staff-1", resource="desk", allowed=False)
    with pytest.raises(rt.AccessError):
        client.renew(session["session"], entry, 1)
    with server.handler.store.tx() as db:
        db.execute("UPDATE media SET assignment_key=? WHERE media_id=?", ("bad", media))
    monkeypatch.setattr(poa_assignment, "create_bundle", lambda *a, **k: pytest.fail("unverified recipient"))
    with pytest.raises(AccessServerError):
        admin.set_targets(media, [peer], recipient_b64=recipient)


@pytest.mark.parametrize("world", [True], indirect=True)
def test_decision_hold_blocks_only_the_unconfirmed_right(world, monkeypatch):
    server, client, state = world
    admin = AccessClient(client.endpoint.url, b"\x31" * 32)
    media, recipient = client.media, client.assignment.recipient
    targets = [dict(id=name, name=name, type="rudesktop", peer_id="",
                    transport=poa_assignment.DIRECT, server="rd.example.test:8443") for name in ("alpha", "beta")]
    admin.set_targets(media, targets, recipient_b64=recipient)
    _approve(admin, media)
    activated = client.activate(admin.issue_activation(media), {"virt": "none"})
    state.save({"link": activated["link"]})
    code = harness.totp.code_at(activated["totp"]["secret"], int(server.clock.now // 30))
    session = client.login(state, code, {})
    assert len(session["targets"]) == 2

    def refuse(*_):
        raise harness.v3.Refused(503, {"error": "failed_commit"})

    with monkeypatch.context() as patch:
        patch.setitem(harness.v3.COMMANDS, "decision", refuse)
        with pytest.raises(AccessServerError):
            admin.command("decision", media=media, employee="staff-1", resource="alpha", allowed=False)
    assert [t["id"] for t in client.catalog(session["session"])["targets"]] == ["beta"]
    with pytest.raises(rt.AccessError):
        client.select(session["session"], session["targets"][0], 1, None)
    admin.command("decision", media=media, employee="staff-1", resource="alpha", allowed=False)
    grant = client.select(session["session"], session["targets"][1], 2, None)
    assert grant["target_id"] == "beta"


@pytest.mark.parametrize("world", [True], indirect=True)
def test_review_does_not_grant_or_reinstate_a_right(world):
    server, client, state = world
    admin = AccessClient(client.endpoint.url, b"\x31" * 32)
    media, recipient = client.media, client.assignment.recipient
    target = dict(id="desk", name="Service", type="rudesktop", peer_id="",
                  transport=poa_assignment.DIRECT, server="rd.example.test:8443")
    admin.set_targets(media, [target], recipient_b64=recipient)
    pair = dict(employee="staff-1", media=media, resource="desk")
    with pytest.raises(AccessServerError):
        admin.command("decision_status", **pair)
    admin.command("decision", **pair, allowed=True)
    decision = admin.command("decision_status", **pair)
    admin.command("decision", **pair, allowed=False)
    with pytest.raises(AccessServerError):
        admin.command("approve", **pair, version=1, decision=decision["revision"])
    with pytest.raises(AccessServerError):
        admin.command("decision_status", **pair)


@pytest.mark.parametrize("world", [True], indirect=True)
def test_filtered_grants_do_not_reveal_names_or_packet_hashes(world, monkeypatch):
    server, client, state = world
    admin = AccessClient(client.endpoint.url, b"\x31" * 32)
    media, recipient = client.media, client.assignment.recipient
    targets = [dict(id=name, name=name, type="rudesktop", peer_id="",
                    transport=poa_assignment.DIRECT, server="rd.example.test:8443")
               for name in ("invisible-desk", "visible-office")]
    admin.set_targets(media, targets, recipient_b64=recipient)
    _approve(admin, media)
    original = admin.command("get_targets", media=media)["assignment"]
    hidden = original["document"]["manifest"]["entries"][0]["packet_hash"]
    activated = client.activate(admin.issue_activation(media), {"virt": "none"})
    state.save({"link": activated["link"]})
    code = harness.totp.code_at(activated["totp"]["secret"], int(server.clock.now // 30))
    session = client.login(state, code, {})["session"]
    admin.command("decision", media=media, employee="staff-1", resource="invisible-desk", allowed=False)
    catalog = client.catalog(session)
    assert [e["id"] for e in catalog["targets"]] == ["visible-office"]
    assert "invisible-desk" not in json.dumps(catalog)
    assert hidden not in json.dumps(catalog)
    assert "invisible-desk" not in pathlib.Path(client.assignment.history_path).read_text()
    chosen = client.select(session, catalog["targets"][0], 1, None)
    assert "invisible-desk" not in json.dumps(chosen)
    client.release(session, 1)
    original_post = client._signed_post

    def substituted(path, obj):
        reply = original_post(path, obj)["grant"]
        reply["assignment"]["manifest"]["entries"][0]["name"] = "forged"
        reply["targets"][0]["name"] = "forged"
        return harness.canon.signed("grant", reply, server.sign_key)

    with monkeypatch.context() as patch:
        patch.setattr(client, "_signed_post", substituted)
        with pytest.raises(rt.AccessError, match="assignment_invalid"):
            client.catalog(session)
    admin.command("decision", media=media, employee="staff-1", resource="visible-office", allowed=False)
    empty = client.catalog(session)
    assert not empty["targets"] and "visible-office" not in json.dumps(empty)
    _approve(admin, media)
    assert len(client.catalog(session)["targets"]) == 2


def test_update_authorization_binds_device_content_line_and_challenge(world, monkeypatch):
    import hashlib

    server, client, _state = world
    data = b"release"
    digest = hashlib.sha256(data).hexdigest()
    assert server.admin_cmd("distribution", id="d1", family="redos", arch="x86_64", layout=3)[0] == 200
    assert server.upload_release_file("d1", 5, "release.json", data)[0] == 200
    assert server.admin_cmd("release", distribution="d1", serial=5, files={"release.json": digest})[0] == 200
    with pytest.raises(rt.AccessError):
        client.authorize_update("d1", 5, digest)
    assert server.admin_cmd("assign", group="root", distribution="d1")[0] == 200
    assert client.authorize_update("d1", 5, digest)
    for args in (("other", 5, digest), ("d1", 6, digest), ("d1", 5, "0"*64)):
        with pytest.raises(rt.AccessError):
            client.authorize_update(*args)
    old = client._signed_post("/v3/update/authorize", dict(nonce="a"*32, distribution="d1", serial=5, digest=digest))
    with monkeypatch.context() as patch:
        patch.setattr(client, "_signed_post", lambda *_: old)
        with pytest.raises(rt.AccessError, match="grant_binding"):
            client.authorize_update("d1", 5, digest)
    server.handler.db.put(client.media, server.admin_id, "revoked", 2, None)
    with pytest.raises(rt.AccessError):
        client.authorize_update("d1", 5, digest)


@pytest.mark.parametrize("world", [True], indirect=True)
def test_approved_inputs_required_for_new_issue_publication_and_update(world, tmp_path):
    import hashlib
    import secrets
    from types import SimpleNamespace
    from portable_os_admin.admin import org_root
    from portable_os_admin.config.schema import InstallConfig
    from portable_os_admin.install import approval
    from portable_os_admin.install.access.runtime import poa_trust as trust

    server, client, _state = world
    server.handler.legacy_lab = False
    record = SimpleNamespace(media_id=client.media, assignment_source={}, release_proof={})
    container = SimpleNamespace(admin_secret=secrets.token_bytes(32), admin_authority_secret=b"\x31"*32,
        data=SimpleNamespace(media_records=[record], revoked_keys_json="", revocation_server_url=client.endpoint.url))
    root = trust.GostSigner(secrets.randbelow(2**240)+1, "main")
    org_root.set_anchors(container, [root.entry])
    cert = org_root.certify_container(root, container)
    config = InstallConfig("Проверка", arch="x86_64", profile="kiosk")
    config.revocation.url = client.endpoint.url
    config.revocation.enabled = True
    iso, package = tmp_path/"disk.iso", tmp_path/"vendor.rpm"
    iso.write_bytes(b"approved image")
    package.write_bytes(b"approved package")
    inputs = approval.inventory(config, iso, [package])
    checksum = approval.digest(inputs)
    admin = AccessClient(client.endpoint.url, container.admin_authority_secret, records={client.media: record})
    roles = dict(key=server.admin_id, roles=["media", "chief"], objects=["*"], signer=cert["cert"]["key"])
    admin.command("permissions", **roles, builds=[checksum])
    approval.require(container, config, checksum)
    for path in (iso, package):
        original = path.read_bytes()
        path.write_bytes(b"substitution")
        with pytest.raises(AccessServerError, match="не утверждён"):
            approval.require(container, config, approval.digest(approval.inventory(config, iso, [package])))
        path.write_bytes(original)
    config.programs.append({"script": "false"})
    with pytest.raises(AccessServerError, match="не утверждён"):
        approval.require(container, config, approval.digest(approval.inventory(config, iso, [package])))
    config.programs.clear()
    with server.handler.store.tx() as db:
        db.execute("DELETE FROM issuance WHERE media_id=?", (client.media,))
        public = harness.Store.media(db, client.media)["device_key"]
    def issue():
        admin.issue_identity(client.media, "staff-1", public, client.assignment.recipient)
    with pytest.raises(AccessServerError, match="не утверждён"):
        issue()
    files = []
    payload = dict(inputs=inputs, kind="poa-release", family="redos", serial=5, layout=3, arch="x86_64")
    for part, name in (("image","rootfs.squashfs"),("verity","rootfs.verity"),("kernel","vmlinuz"),("initrd","initrd.img")):
        path = tmp_path/name
        path.write_bytes(name.encode())
        payload[part] = dict(file=name, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        files.append(str(path))
    proof = trust.sign_document(org_root.working_key(container), cert, "release", payload)
    record.release_proof = {**proof, "release": {**payload, "serial": 12}}
    with pytest.raises(AccessServerError, match="не утверждён"):
        issue()
    # После записи диска контейнер сохранён, но первый запрос регистрации
    # не дошёл. Ошибочная выдача не оставляет незавершённой регистрации.
    with server.handler.store.tx() as db:
        db.execute("DELETE FROM media WHERE media_id=?", (client.media,))
    record.revocation_counter, record.employee_id, record.is_revoked = 0, "", False
    record.device_public_key_b64, record.assignment_public_key_b64 = public, client.assignment.recipient
    with pytest.raises(AccessServerError):
        issue()
    with server.handler.store.tx() as db:
        assert harness.Store.media(db, client.media) is None
    record.release_proof = proof
    issue()
    assert record.revocation_counter == 1
    with server.handler.store.tx() as db:
        assert harness.Store.media(db, client.media)["assignment_key"] == client.assignment.recipient
    manifest = tmp_path/"release.json"
    manifest.write_bytes(trust.canonical(proof))
    files.append(str(manifest))
    admin.distribution("d1", "redos", "x86_64", 3)
    admin.publish_release("d1", 5, files)
    admin.assign("root", "d1")
    digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
    assert client.authorize_update("d1", 5, digest)
    admin.command("permissions", **roles, builds=[])
    with pytest.raises(rt.AccessError):
        client.authorize_update("d1", 5, digest)
    with pytest.raises(AccessServerError, match="не утверждён"):
        issue()


def test_event_receipt_requires_same_media_batch_and_nonce(world, monkeypatch):
    server, client, _state = world
    events = [dict(seq=1, t=1, code="E07", p={"count": 1})]
    assert client.send_events(1, events) == 1
    assert client.send_events(1, events) == 1
    with server.handler.store.tx() as db:
        assert db.execute("SELECT COUNT(*) FROM device_events").fetchone()[0] == 1
    with pytest.raises(rt.AccessError, match="event_conflict"):
        client.send_events(1, [{**events[0], "code": "W01"}])
    old = client._signed_post("/v3/events", dict(nonce="a"*32, events=events))
    for answer in (old, {"acked": 1}):
        monkeypatch.setattr(client, "_signed_post", lambda *_: answer)
        with pytest.raises(rt.AccessError):
            client.send_events(1, events)


def test_activation_rejects_signed_result_from_another_attempt(world, monkeypatch):
    server, client, _state = world
    code = server.issue_code(client.media)
    old = client._signed_post("/v3/activate", {"code": code, "nonce": "f"*32})
    monkeypatch.setattr(client, "_signed_post", lambda *_: old)
    with pytest.raises(rt.AccessError, match="grant_binding"):
        client.activate(code, {})


@pytest.mark.parametrize("world", [True], indirect=True)
@pytest.mark.parametrize("restore", [False, True])
def test_database_loss_before_first_hold_does_not_restore_pending_access(world, tmp_path, monkeypatch, restore):
    from poa_access import checkpoint, history
    import secrets

    server, client, state = world
    admin = AccessClient(client.endpoint.url, b"\x31" * 32)
    media = client.media
    targets = [dict(id=name, name=name, type="rudesktop", peer_id="",
                    transport=poa_assignment.DIRECT, server="rd.example.test:8443") for name in ("alpha", "beta")]
    admin.set_targets(media, targets, recipient_b64=client.assignment.recipient)
    _approve(admin, media)
    pair = dict(employee="staff-1", media=media, resource="alpha")
    activated = client.activate(admin.issue_activation(media), {"virt": "none"})
    state.save({"link": activated["link"]})
    code = harness.totp.code_at(activated["totp"]["secret"], int(server.clock.now // 30))
    session = client.login(state, code, {})
    chosen = next(t for t in session["targets"] if t["id"] == "alpha")
    client.select(session["session"], chosen, 1, None)
    folder = tmp_path / "ledger"
    folder.mkdir(mode=0o700)
    key, second = secrets.token_bytes(32), secrets.token_bytes(32)
    ledger = history.History(folder, second)
    store = server.handler.store
    copy = tmp_path / "copy"
    trusted = server.handler.admins
    base = checkpoint.checkpoint(store, server.admin, key, copy)
    ledger.initialize(store, [copy], base, key, trusted)
    server.handler.db.database.history = ledger
    before = ledger.token()
    with pytest.raises(AccessServerError):
        admin.command("decision", **{**pair, "employee": "foreign"}, allowed=False)
    assert ledger.token() == before

    # Используем отсутствующий локальный сокет PostgreSQL.
    unavailable = f"postgresql:///poa_stand?host={tmp_path}/absent&connect_timeout=2"
    with monkeypatch.context() as patch:
        patch.setattr(store.database, "target", unavailable)
        with pytest.raises(AccessServerError, match="Результат неизвестен"):
            admin.command("decision", **pair, allowed=False)
    reopened = history.History(folder, second)
    assert reopened.token() != before
    assert b"staff-1" not in reopened.head.read_bytes()
    with harness.recovery_destination(tmp_path) as destination:
        if restore:
            with pytest.raises(history.HistoryError):
                reopened.reconcile([copy], base, key, trusted, server.admin, destination, before)
            fresh = reopened.reconcile([copy], base, key, trusted, server.admin, destination, reopened.token())
            reopened.resume(fresh.database, trusted, server.admin)
            server.handler.store = fresh
            server.handler.db = harness.srv.Database(destination, history=reopened)
        else:
            store.database.history = reopened
        with pytest.raises(rt.AccessError):
            client.renew(session["session"], chosen, 1)
        with pytest.raises(AccessServerError):
            admin.command("decision_status", **pair)
        assert admin.command("decision_status", **{**pair, "resource": "beta"})["revision"] == 1
        with pytest.raises(AccessServerError, match="revocation_pending"):
            admin.command("decision", **pair, allowed=True)
        admin.command("decision", **pair, allowed=False)
        with server.handler.store.tx() as db:
            assert not db.execute("SELECT 1 FROM decision_holds").fetchone()
            assert not db.execute("SELECT allowed FROM decisions WHERE resource='alpha'").fetchone()[0]


@pytest.mark.parametrize("world", [True], indirect=True)
def test_four_operator_keys_and_no_encryption_after_role_loss(world, monkeypatch, tmp_path, pg_schema):
    import secrets
    from poa_access import checkpoint, history

    server, client, state = world
    media = client.media
    owner = AccessClient(client.endpoint.url, b"\x31"*32)
    chief, system, reader = [AccessClient(client.endpoint.url, secrets.token_bytes(32)) for _ in range(3)]
    for actor in (chief, system, reader):
        server.handler.admins[actor.identity()] = signing_key(actor.seed).public_key()
    owner.command("permissions", key=chief.identity(), roles=["chief"], objects=["*"])
    chief.command("permissions", key=owner.identity(), roles=["media"], objects=[media])
    chief.command("permissions", key=system.identity(), roles=["system"], objects=["*"])
    chief.command("permissions", key=reader.identity(), roles=["reader"], read=[media])
    server.handler.legacy_lab = False

    def denied(actor, name, **params):
        with pytest.raises(AccessServerError) as err:
            actor.command(name, **params)
        assert err.value.__cause__.code == 403

    denied(system, "permissions", key=system.identity(), roles=["chief"], objects=["*"])
    denied(owner, "permissions", key=owner.identity(), roles=["assign", "media"], objects=["*"])
    denied(chief, "vpn", remotes=[])
    denied(owner, "log", media=media)
    denied(reader, "log", media="deadbeef")
    denied(reader, "unblock", media=media)
    denied(reader, "get_targets", media=media)
    system.set_vpn_remotes([dict(host="vpn.example.org", port=1194, proto="udp")])
    denied(owner, "get_targets", media=media)

    trusted = server.handler.admins
    store = server.handler.store
    backup = tmp_path / "roles.aes"
    key = secrets.token_bytes(32)
    for wrong in (chief, owner, reader):
        with pytest.raises(PermissionError):
            checkpoint.checkpoint(store, signing_key(wrong.seed), key, backup)
    signer = signing_key(system.seed)
    base = checkpoint.checkpoint(store, signer, key, backup)
    folder = tmp_path / "separate"
    folder.mkdir(mode=0o700)
    ledger = history.History(folder, secrets.token_bytes(32))
    ledger.initialize(store, [backup], base, key, trusted)
    server.handler.db.database.history = ledger
    chief.command("permissions", key=owner.identity(), roles=["media", "assign"], objects=[media])
    targets = [dict(id="desk", name="Desk", type="rdp", host="10.0.0.5", port=3389,
                    pin="sha256:" + "a"*64)]
    assert owner.set_targets(media, targets, recipient_b64=client.assignment.recipient) == 1
    _approve(owner, media)
    activated = client.activate(owner.issue_activation(media), {"virt": "none"})
    state.save({"link": activated["link"]})
    code = harness.totp.code_at(activated["totp"]["secret"], int(server.clock.now // 30))
    session = client.login(state, code, {})
    entry, = session["targets"]
    client.select(session["session"], entry, 1, _vpn())
    chief.command("permissions", key=owner.identity(), roles=["media"], objects=[media])
    with monkeypatch.context() as patch:
        patch.setattr(poa_assignment, "create_bundle", lambda *_a, **_kw: pytest.fail("lost assignment role"))
        with pytest.raises(AccessServerError):
            owner.set_targets(media, targets, recipient_b64=client.assignment.recipient)
    with pytest.raises(rt.AccessError):
        client.renew(session["session"], entry, 1)
    events = reader.log(media=media)["server"]
    assert any(e["kind"] == "admin_scope_removed" for e in events)
    tip = ledger.token()
    for wrong in (chief, owner, reader):
        with pytest.raises(PermissionError):
            ledger.reconcile([backup], base, key, trusted, signing_key(wrong.seed), pg_schema, tip)
    restored = ledger.reconcile([backup], base, key, trusted, signer, pg_schema, tip)
    with pytest.raises(history.HistoryError):
        ledger.resume(restored.database, trusted, signing_key(chief.seed))
    ledger.resume(restored.database, trusted, signer)
    with restored.tx() as db:
        assert not db.execute("SELECT 1 FROM employee_sessions").fetchone()
        assert not db.execute("SELECT 1 FROM approvals").fetchone()
        assert not harness.v3.authority.allows(db, owner.identity(), "targets", media)
        assert harness.v3.authority.allows(db, owner.identity(), "issue", media)


@pytest.mark.parametrize("world", [True], indirect=True)
def test_early_activation_audit_knows_only_issued_employee(world):
    server, client, state = world
    admin = AccessClient(client.endpoint.url, b"\x31" * 32)
    media = client.media
    unrecognized = "NOT-A-REAL-ACTIVATION"
    with pytest.raises(rt.AccessError):
        client.activate(unrecognized, {"employee": "foreign", "resource": "other"})
    expired = admin.issue_activation(media)
    with server.handler.store.tx() as db:
        db.execute("UPDATE activations SET expires=1 WHERE media_id=?", (media,))
    with pytest.raises(rt.AccessError, match="expired"):
        client.activate(expired, {})
    valid = admin.issue_activation(media)
    result = client.activate(valid, {"employee": "foreign"})
    state.save({"link": result["link"]})
    with pytest.raises(rt.AccessError):
        client.login(state, "INVALID", {})
    rows = admin.log(media=media)["server"]
    relevant = {"activation_unknown_code", "activation_expired", "activation", "totp_failed"}
    details = {r["kind"]: json.loads(r["detail"] or "{}") for r in rows if r["kind"] in relevant}
    assert set(details) == relevant
    for record in details.values():
        assert record["employee"] == "staff-1"
        assert not {"resource", "connection", "code", "link"} & record.keys()
    for secret in (unrecognized, expired, valid, result["link"], result["totp"]["secret"], "foreign"):
        assert secret not in json.dumps(rows)
