"""poa-accessd: служба доступа на носителе -- против живого сервера, через сокет."""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import pathlib
import socket
import subprocess
import sys
import threading
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization

ROOT = pathlib.Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "src/portable_os_admin/install/access/runtime"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


harness = _load("access_server_harness3", ROOT / "tests" / "test_access_server.py")
sys.path.insert(0, str(RUNTIME))
accessd = _load("poa_accessd", RUNTIME / "poa_accessd.py")


class FakeRun:
    def __init__(self):
        self.calls = []
        self.tunnel = True
        self.interface = ""

    def __call__(self, argv, check=False, capture_output=False, text=False):
        self.calls.append(argv)
        if argv[:2] == ["systemctl", "start"] and argv[-1].startswith("poa-vpn@"):
            self.interface = "tun" + argv[-1].split("@")[1].split(".")[0]
        if argv[0] == "systemd-detect-virt":
            out = "none\n"
        elif argv[0] == "ip":
            out = f"{argv[-1]} dev {self.interface if self.tunnel else 'eth0'} src 10.8.0.2\n"
        else:
            out = "active\n"

        class R:
            returncode, stdout = 0, out
        return R()


@pytest.fixture
def world(tmp_path, monkeypatch):
    clock = harness.Clock()
    monkeypatch.setattr(harness.totp, "time", clock)
    monkeypatch.setattr(accessd, "VPN_RUN", str(tmp_path / "vpn"))
    server = harness._Server(tmp_path / "srv", clock) if (tmp_path / "srv").mkdir() is None else None
    device = harness.Device(server)
    server.register(device.media, device.key)
    server.admin_cmd("vpn", remotes=[{"host": "gw.test", "port": 1194, "proto": "udp"}])
    server.admin_cmd("targets", media=device.media, targets=[{
        "id": "ws1", "name": "РМ", "type": "rdp", "host": "127.0.0.1", "port": server.port,
        "user": "u", "domain": "", "pin": "sha256:" + "0" * 64}])
    key = tmp_path / "device.key"
    key.write_bytes(device.key.private_bytes(serialization.Encoding.PEM,
                                             serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption()))
    raw = server.sign_key.public_key().public_bytes(serialization.Encoding.Raw,
                                                    serialization.PublicFormat.Raw)
    config = {"endpoint": f"http://127.0.0.1:{server.port}", "media": device.media,
              "device_key": str(key), "server_sign_keys": [base64.b64encode(raw).decode()],
              "state": str(tmp_path / "access.json"), "gateway_name": "gw.test",
              "events_dir": str(tmp_path / "events")}
    runner = FakeRun()
    service = accessd.Service(config, runner=runner, clock=lambda: clock.now)
    sock = str(tmp_path / "access.sock")
    threading.Thread(target=accessd.serve, args=(service, sock), daemon=True).start()
    for _ in range(100):
        if pathlib.Path(sock).exists():
            break
        threading.Event().wait(0.02)
    yield server, service, sock, runner, tmp_path
    server.close()


def ask(sock: str, request: dict) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.connect(sock)
        conn.sendall(json.dumps(request).encode() + b"\n")
        return json.loads(conn.makefile("rb").readline())


def test_login_opens_only_the_catalog_and_select_opens_the_vpn(world):
    server, service, sock, runner, tmp = world
    answer = ask(sock, {"cmd": "activate", "code": server.issue_code(service.config["media"])})
    secret = answer["otpauth"].split("secret=")[1].split("&")[0]
    assert "secret" not in json.loads(pathlib.Path(service.config["state"]).read_text()), \
        "семя TOTP не должно оставаться на носителе"
    server.clock.now += 30
    answer = ask(sock, {"cmd": "login", "totp": harness.totp.code_at(secret, int(server.clock.now // 30))})
    assert answer["targets"][0]["id"] == "ws1", answer
    assert not list((tmp / "vpn").glob("*/client.conf"))
    assert not ask(sock, {"cmd": "status"})["active"]
    assert ask(sock, {"cmd": "select", "id": "missing"})["error"] == "unknown_target"
    assert ask(sock, {"cmd": "select", "id": "ws1"})["target"]["id"] == "ws1"
    conf = next((tmp / "vpn").glob("*/client.conf")).read_text()
    assert "<key>" in conf and "BEGIN PRIVATE KEY" in conf and "verify-x509-name gw.test name" in conf
    assert "remote gw.test 1194 udp" in conf and "tls-version-min 1.3" in conf
    assert any(c[:2] == ["systemctl", "start"] for c in runner.calls)
    status = ask(sock, {"cmd": "status"})
    assert status["activated"] is True and status["vpn"] == "up"
    assert status["active"] == "ws1"
    ask(sock, {"cmd": "disconnect"})
    assert not list((tmp / "vpn").glob("*/client.conf")), "ключ VPN должен исчезнуть с отключением"


def test_login_ships_the_event_queue_and_prunes_what_was_acknowledged(world):
    server, service, sock, runner, tmp = world
    import poa_events
    queue = poa_events.Queue(service.config["events_dir"])
    queue.append("D02", {"vid": "0781"})
    otp = ask(sock, {"cmd": "activate", "code": server.issue_code(service.config["media"])})["otpauth"]
    secret = otp.split("secret=")[1].split("&")[0]
    server.clock.now += 30
    ask(sock, {"cmd": "login", "totp": harness.totp.code_at(secret, int(server.clock.now // 30))})
    assert queue.pending() == []
    with server.handler.store.tx() as db:
        codes = [r["code"] for r in db.execute("SELECT code FROM device_events")]
    assert codes == ["D02"]


def test_server_refusal_reaches_the_window_as_a_reason(world):
    server, service, sock, runner, tmp = world
    ask(sock, {"cmd": "activate", "code": server.issue_code(service.config["media"])})
    assert ask(sock, {"cmd": "login", "totp": "000000"})["error"] == "totp"


def test_a_foreign_user_is_refused(world, monkeypatch):
    server, service, sock, runner, tmp = world
    monkeypatch.setattr(accessd, "peer_uid", lambda conn: 4242)
    left, right = socket.socketpair()
    threading.Thread(target=accessd.handle, args=(service, right, 1000), daemon=True).start()
    # Отказ уходит до чтения запроса -- клиенту остаётся только прочитать его.
    assert json.loads(left.makefile("rb").readline()) == {"error": "forbidden"}


def test_clock_is_corrected_from_the_server_when_far_off(world):
    server, service, sock, runner, tmp = world
    service.clock = lambda: 0
    service._fix_clock(1_790_000_000)
    assert ["date", "-u", "-s", "@1790000000"] in runner.calls


def test_probe_tells_refused_from_up():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    assert accessd.probe("127.0.0.1", port) == "up"
    listener.close()
    assert accessd.probe("127.0.0.1", port) == "refused"


def _trust():
    return sys.modules.get("poa_trust") or _load("poa_trust", RUNTIME / "poa_trust.py")


def _gost_root(role):
    trust = _trust()
    gost = sys.modules["poa_gost"]
    return trust.GostSigner(gost.new_private_key(gost.TC26_256_A), role)


def _descriptor(root, working, config, serial, root_updates=None):
    trust = _trust()
    cert = trust.certify(root, trust.raw_public(working), 2**40, 1)
    payload = {"serial": serial, "endpoints": [config["endpoint"]], "tls_spki": [],
               "server_sign_keys": config["server_sign_keys"], "fallback": []}
    document = trust.sign_document(working, cert, "descriptor", payload)
    if root_updates:
        document["root_updates"] = root_updates
    return document


def test_descriptor_is_taken_only_if_signed_by_the_org_root_and_newer(world):
    from cryptography.hazmat.primitives.asymmetric import ed25519

    server, service, _sock, _runner, tmp_path = world
    main, reserve = _gost_root("main"), _gost_root("reserve")
    working = ed25519.Ed25519PrivateKey.generate()
    service.config["roots"] = [main.entry, reserve.entry]
    service.config["roots_state"] = str(tmp_path / "roots.json")
    service.config["descriptor"] = str(tmp_path / "descriptor.json")
    assert service.refresh_descriptor() is False          # сервер ещё не публиковал

    server.admin_cmd("descriptor", document=_descriptor(main, working, service.config, 5))
    assert service.refresh_descriptor() is True
    assert service.descriptor()["serial"] == 5
    assert service.server()["endpoint"] == service.config["endpoint"]

    # Подлинный, но старый -- откат на перехваченный адрес -- не принимается.
    server.admin_cmd("descriptor", document=_descriptor(main, working, service.config, 4))
    assert service.refresh_descriptor() is False
    # Подписанный чужим корнем -- тоже.
    server.admin_cmd("descriptor", document=_descriptor(_gost_root("main"), working, service.config, 9))
    assert service.refresh_descriptor() is False
    assert service.descriptor()["serial"] == 5


def test_a_root_replacement_rides_with_the_descriptor_and_persists(world):
    """Основной корень утерян: резервный заменяет его, замена едет с описателем,
    носитель её принимает, запоминает -- и дальше верит новому корню."""
    from cryptography.hazmat.primitives.asymmetric import ed25519

    server, service, _sock, _runner, tmp_path = world
    trust = _trust()
    main, reserve, new_main = _gost_root("main"), _gost_root("reserve"), _gost_root("main")
    working = ed25519.Ed25519PrivateKey.generate()
    service.config["roots"] = [main.entry, reserve.entry]
    service.config["roots_state"] = str(tmp_path / "roots.json")
    service.config["descriptor"] = str(tmp_path / "descriptor.json")
    replacement = trust.root_replacement(reserve, main.entry, new_main.entry, 1)
    server.admin_cmd("descriptor", document=_descriptor(new_main, working, service.config, 7,
                                                         [replacement]))
    assert service.refresh_descriptor() is True
    ids = {trust.key_id(a) for a in service.anchors()}
    assert trust.key_id(new_main.entry) in ids and trust.key_id(main.entry) not in ids
    # Старый основной корень больше не принимается.
    server.admin_cmd("descriptor", document=_descriptor(main, working, service.config, 8))
    assert service.refresh_descriptor() is False


def test_without_org_root_descriptors_are_ignored(world):
    _server, service, *_ = world
    assert service.refresh_descriptor() is False


class FirewallLog:
    """Помнит последнее содержимое наборов -- как оно будет в ядре."""

    def __init__(self):
        self.gateways, self.targets = None, None

    def begin_request(self):
        return 123

    def open_session(self, remotes, target, interface, deadline, token):
        assert token == 123
        self.gateways, self.targets = list(remotes), [target]
        assert interface.startswith("tun") and deadline > accessd.poa_client.boottime()

    def finish_tunnel(self, interface):
        self.targets = []

    def close_session(self):
        self.gateways, self.targets = [], []


def test_network_is_opened_for_one_selected_target_and_closed_on_release(world):
    """Живая загрузка 02.10.2026: экран открывался для шлюза и тут же
    запирался закрытием «прежнего» сеанса -- openvpn получал EPERM."""
    server, service, sock, runner, _tmp = world
    service.firewall = FirewallLog()
    answer = ask(sock, {"cmd": "activate", "code": server.issue_code(service.config["media"])})
    secret = answer["otpauth"].split("secret=")[1].split("&")[0]
    server.clock.now += 30
    ask(sock, {"cmd": "login", "totp": harness.totp.code_at(secret, int(server.clock.now // 30))})
    assert not service.firewall.gateways and not service.firewall.targets
    assert ask(sock, {"cmd": "select", "id": "ws1"})["target"]["id"] == "ws1"
    assert service.firewall.gateways == [{"host": "gw.test", "port": 1194, "proto": "udp"}]
    assert service.firewall.targets and service.firewall.targets[0]["id"] == "ws1"
    ask(sock, {"cmd": "disconnect"})
    assert service.firewall.gateways == [] and service.firewall.targets == []


@pytest.mark.skipif(not sys.platform.startswith("linux") or os.getuid() != 0, reason="проверка SO_PEERCRED на Linux с понижением UID")
@pytest.mark.parametrize("launcher_failed", [False, True], ids=["rdp-journal", "unit-start-failure"])
def test_rdp_stdio_keeps_the_password_private_and_closes_the_vpn(tmp_path, monkeypatch, launcher_failed):
    runner = FakeRun()
    firewall = FirewallLog()
    session_id = "123456789abc"
    work_unit = f"poa-work-{session_id}.service"
    journal_path = tmp_path / "work.journal"
    journal_reads = []

    def run(command, **options):
        if command[0] != "journalctl":
            return runner(command, **options)
        assert command[command.index("-u") + 1] == work_unit
        assert command[command.index("-n") + 1] == "50"
        assert command[command.index("-o") + 1] == "cat"
        assert options["capture_output"]
        assert options["encoding"] == "utf-8" and options["errors"] == "replace"
        assert options["timeout"] == 5
        journal_reads.append(command)
        output = journal_path.read_text() if journal_path.exists() else ""
        return SimpleNamespace(returncode=0, stdout=output)

    service = accessd.Service({"state": str(tmp_path / "access.json"), "kiosk_user": "kiosk"},
                              runner=run, firewall=firewall)
    service.session_id = session_id
    service.generation = 1
    service.entry = {"id": "workstation"}
    service.grant = {"_deadline": accessd.poa_client.boottime() + 60,
                     "target": {"type": "rdp", "host": "127.0.0.1", "port": 3389,
                                "pin": "sha256:" + "0" * 64}}
    runner.interface = service.interface
    monkeypatch.setattr(service, "_revoked", lambda: False)
    monkeypatch.setattr(accessd.pwd, "getpwnam", lambda _name: SimpleNamespace(pw_uid=500, pw_dir="/home/kiosk"))
    monkeypatch.setattr(accessd, "VPN_RUN", str(tmp_path / "vpn"))
    vpn_config = tmp_path / "vpn" / session_id / "client.conf"
    vpn_config.parent.mkdir(parents=True)
    vpn_config.write_text("VPN configuration")

    real_popen = subprocess.Popen
    password_marker = "проверочный-пароль"
    password = password_marker if launcher_failed else password_marker.ljust(4096, "🔐")
    expected_input = hashlib.sha256(password.encode() + b"\n").hexdigest()
    launched = []
    finished = threading.Event()
    disconnect = service.disconnect

    def mark_disconnected():
        result = disconnect()
        finished.set()
        return result

    # Учёт cgroup здесь имитируется. Проверку настоящей cgroup выполняет
    # сквозное испытание systemd. Ядро проверяет UID настоящего процесса.
    monkeypatch.setattr(accessd, "in_work_unit", lambda pid, unit: len(launched) == 2 and pid == launched[-1].pid and unit + ".service" == work_unit)

    def imitate_systemd(command, **options):
        assert {"--wait", "--uid=500", "BindsTo=poa-accessd.service", "After=poa-accessd.service",
                "NoNewPrivileges=yes", "StandardOutput=journal", "StandardError=inherit"}.issubset(command)
        assert all(password_marker not in part for part in command)
        assert all(password_marker not in value for value in options["env"].values())
        assert options["stdin"] == subprocess.DEVNULL
        argv = command[command.index("--") + 1:]
        assert argv[:3] == ["/usr/bin/python3", "-I", accessd.poa_launch.__file__]
        assert argv[4:] == accessd.poa_launch.client_command(service.grant["target"])[0]
        if launcher_failed:
            process = real_popen([sys.executable, "-c",
                                  "print('Failed to start transient service unit: Connection reset by peer'); "
                                  "raise SystemExit(1)"], **options)
        else:
            # До запуска юнита другой процесс того же UID пытается получить
            # ввод. Он выходит за пределы ожидаемой cgroup.
            outsider = real_popen([sys.executable, "-c",
                "import os,socket,sys; os.setuid(500); s=socket.socket(socket.AF_UNIX); "
                "s.connect(chr(0)+sys.argv[1]); print('ready', flush=True); assert not s.recv(4096)",
                argv[3]], stdout=subprocess.PIPE)
            launched.append(outsider)
            # Убедиться, что проверяемый процесс успел подключиться первым,
            # пока клиент ещё не забрал одноразовый канал.
            with outsider.stdout:
                assert outsider.stdout.readline() == b"ready\n"
            journal_path.write_text("ERRCONNECT_LOGON_FAILURE")
            consumer = [sys.executable, "-c",
                        "import hashlib,sys; assert hashlib.sha256(sys.stdin.buffer.read()).hexdigest()==sys.argv[1]; "
                        "sys.exit(141)", expected_input]
            # Каталог исходников может быть закрыт для UID 500. Даём чтение
            # только обёртки, сохраняя проверку UID и реальный запуск Python.
            with open(argv[2], "rb") as wrapper:
                fd = wrapper.fileno()
                process = real_popen([*argv[:2], f"/proc/self/fd/{fd}", argv[3], *consumer],
                                     pass_fds=(fd,), user=500, **options)
        launched.append(process)
        return process

    monkeypatch.setattr(service, "disconnect", mark_disconnected)
    monkeypatch.setattr(accessd.subprocess, "Popen", imitate_systemd)
    try:
        with service.lock:
            assert service.start_work(1, ":0", password) == {"started": True}
        assert finished.wait(5), "служба не завершила сеанс после завершения клиента"
        if not launcher_failed:
            assert launched[0].wait(timeout=2) == 0
    finally:
        for process in launched:
            if process.poll() is None:
                process.kill()
                process.wait(5)
    assert service.work_result == ("Локальная служба не смогла запустить клиент RDP." if launcher_failed
                                   else "Неверный пользователь или пароль.")
    if not launcher_failed:
        assert len(journal_reads) == 1
    assert service.work_process is None and service.grant is None
    assert firewall.targets == firewall.gateways == []
    assert ["systemctl", "stop", work_unit] in runner.calls
    assert ["systemctl", "stop", f"poa-vpn@{session_id}.service"] in runner.calls
    assert not vpn_config.exists()


def test_vpn_is_up_only_once_the_route_to_the_target_goes_through_the_tunnel(world):
    """Юнит openvpn активен задолго до туннеля -- окно не должно проверять цели раньше."""
    server, service, sock, runner, _tmp = world
    answer = ask(sock, {"cmd": "activate", "code": server.issue_code(service.config["media"])})
    secret = answer["otpauth"].split("secret=")[1].split("&")[0]
    server.clock.now += 30
    runner.tunnel = False
    ask(sock, {"cmd": "login", "totp": harness.totp.code_at(secret, int(server.clock.now // 30))})
    assert ask(sock, {"cmd": "select", "id": "ws1"})["generation"] == 1
    assert ask(sock, {"cmd": "status"})["vpn"] == "connecting"
    runner.tunnel = True
    assert ask(sock, {"cmd": "status"})["vpn"] == "up"


@pytest.mark.parametrize("reason", ["expired", "revoked", "tunnel"])
def test_active_connection_is_closed_and_mfa_forgotten(world, monkeypatch, reason):
    server, service, sock, runner, _ = world
    service.firewall = FirewallLog()
    secret = ask(sock, {"cmd": "activate", "code": server.issue_code(service.config["media"])})["otpauth"]
    server.clock.now += 30
    login = ask(sock, {"cmd": "login", "totp": harness.totp.code_at(
        secret.split("secret=")[1].split("&")[0], int(server.clock.now // 30))})
    assert login["targets"]
    assert ask(sock, {"cmd": "select", "id": "ws1"})["target"]
    assert ask(sock, {"cmd": "status"})["vpn"] == "up"
    if reason == "expired":
        deadline = service.grant["_deadline"]
        monkeypatch.setattr(accessd.poa_client, "boottime", lambda: deadline)
    elif reason == "revoked":
        monkeypatch.setattr(service, "_revoked", lambda: True)
    else:
        runner.tunnel = False
    service.maintain()
    status = ask(sock, {"cmd": "status"})
    assert not status["active"] and not status["authenticated"]
    assert service.firewall.targets == service.firewall.gateways == []
    assert any(c[:2] == ["systemctl", "stop"] for c in runner.calls)


@pytest.mark.parametrize("expire", [True, False], ids=["expired-session", "updated-catalog"])
def test_slow_renewal_preserves_newer_local_state(tmp_path, monkeypatch, expire):
    now = 100.0
    monkeypatch.setattr(accessd.poa_client, "boottime", lambda: now)
    monkeypatch.setattr(accessd, "VPN_RUN", str(tmp_path / "vpn"))
    runner, firewall = FakeRun(), FirewallLog()
    service = accessd.Service({"state": str(tmp_path / "access.json")}, runner=runner, firewall=firewall)
    target = {"id": "ws1", "host": "127.0.0.1", "port": 3389}
    remotes = [{"host": "gw.test", "port": 1194, "proto": "udp"}]
    service.session_id = "123456789abc"
    service.catalog = {"session": "session", "targets": [target]}
    service.entry = target
    service.grant = {"_deadline": 200.0, "target": target, "vpn": {"remotes": remotes}}
    service.work_process = object()
    runner.interface = service.interface
    firewall.open_session(remotes, target, service.interface, 200.0, 123)
    monkeypatch.setattr(service, "_revoked", lambda: False)

    started, respond = threading.Event(), threading.Event()
    renewal_threads = []

    def renew(*_args):
        renewal_threads.append(threading.current_thread())
        started.set()
        assert respond.wait(10)
        return {"_deadline": 400.0, "not_after": 400, "targets": [target]}

    monkeypatch.setattr(service, "client", lambda: SimpleNamespace(renew=renew))

    def maintain_once():
        with service.lock:
            service.maintain()

    watcher = threading.Thread(target=maintain_once, daemon=True)
    refreshed_targets = [{**target, "name": "Новое имя"}]
    watcher.start()
    try:
        assert started.wait(2), "служба не начала продление допуска"
        watcher.join(2)
        assert not watcher.is_alive(), "запрос продления заблокировал контроль срока допуска"
        assert service.lock.acquire(timeout=2), "запрос продления удерживает блокировку состояния"
        try:
            service.maintain()  # Пока старый запрос в полёте, второй отправлять нельзя.
            if expire:
                now = 200.0
                service.enforce()
                assert service.last_error == "session_expired"
                assert ["systemctl", "stop", "poa-work-123456789abc.service"] in runner.calls
                assert ["systemctl", "stop", "poa-vpn@123456789abc.service"] in runner.calls
            else:
                service.catalog["targets"] = refreshed_targets
        finally:
            service.lock.release()
    finally:
        respond.set()
        watcher.join(2)
        for worker in renewal_threads:
            worker.join(2)
    assert len(renewal_threads) == 1 and not renewal_threads[0].is_alive()
    if expire:
        assert service.catalog is service.grant is service.work_process is None
        assert service.last_error == "session_expired"
        assert firewall.targets == firewall.gateways == []
    else:
        assert service.catalog["targets"] is refreshed_targets
        assert service.grant["_deadline"] == 400.0


def test_a_revocation_list_is_remembered_even_if_the_next_descriptor_omits_it(world):
    from cryptography.hazmat.primitives.asymmetric import ed25519

    server, service, _sock, _runner, tmp_path = world
    trust = _trust()
    main, reserve = _gost_root("main"), _gost_root("reserve")
    good, bad = ed25519.Ed25519PrivateKey.generate(), ed25519.Ed25519PrivateKey.generate()
    service.config.update(roots=[main.entry, reserve.entry], roots_state=str(tmp_path / "r.json"),
                          revoked_state=str(tmp_path / "rev.json"),
                          descriptor=str(tmp_path / "d.json"))
    document = _descriptor(main, good, service.config, 5)
    document["revoked"] = trust.revocation_list(reserve, [trust.raw_public(bad)], 1)
    server.admin_cmd("descriptor", document=document)
    assert service.refresh_descriptor() is True
    # Отозванный ключ выпускает описатель без списка отзыва -- не проходит.
    server.admin_cmd("descriptor", document=_descriptor(main, bad, service.config, 6))
    assert service.refresh_descriptor() is False
    assert service.descriptor()["serial"] == 5



# -- портал (Э14) ---------------------------------------------------------------------
def _http_server(handler_body):
    import http.server

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            handler_body(self)

        def log_message(self, *args):
            pass

    httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def test_the_probe_tells_our_server_from_a_portal(world):
    _server, service, *_ = world
    assert accessd.portal_probe(service.probe_url())["state"] == "open"

    def redirect(h):
        h.send_response(302)
        h.send_header("Location", "http://portal.example/login?x=1")
        h.end_headers()

    def page(h):
        h.send_response(200)
        h.end_headers()
        h.wfile.write(b"<html>Welcome to Hotel WiFi</html>")

    for body, expected in ((redirect, "http://portal.example/login?x=1"), (page, None)):
        httpd = _http_server(body)
        url = f"http://127.0.0.1:{httpd.server_port}/v3/probe"
        assert accessd.portal_probe(url) == {"state": "portal", "url": expected or url}
        httpd.shutdown()
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()
    assert accessd.portal_probe(f"http://127.0.0.1:{port}/v3/probe", timeout=1)["state"] == "offline"


def test_the_portal_window_runs_as_its_own_user_for_a_limited_time(world):
    _server, service, *_ = world
    assert service.open_portal(":0") == {"error": "no_portal"}
    service.portal = {"state": "portal", "url": "http://portal.example/login"}
    assert service.open_portal(":0; rm -rf /") == {"error": "bad_display"}
    assert service.open_portal(":0") == {"ok": True}
    argv = service.run.calls[-1]
    assert argv[0] == "systemd-run" and "--uid=poa-portal" in argv and "--unit=poa-portal" in argv
    assert f"RuntimeMaxSec={accessd.PORTAL_SECONDS}" in argv and "--setenv=DISPLAY=:0" in argv
    assert argv[-2:] == ["http://portal.example/login", service.probe_url()]


def test_an_opened_network_starts_the_revocation_check_at_once(world, monkeypatch):
    """После портала (или подключения к Wi-Fi) проверка отзыва не ждёт таймера."""
    _server, service, _sock, runner, tmp = world
    service.config["authorized"] = str(tmp / "authorized")
    states = iter([{"state": "portal", "url": "u"}, {"state": "open", "url": ""}])
    monkeypatch.setattr(accessd, "portal_probe", lambda url: next(states))
    calls = []

    def sleep(_seconds):
        calls.append(service.portal["state"])
        if len(calls) == 2:
            raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        service.watch_portal(sleep=sleep)
    assert calls == ["portal", "open"]
    started = [c for c in runner.calls if c[:2] == ["systemctl", "start"]]
    assert started == [["systemctl", "start", "--no-block", accessd.REVOCATION_UNIT]]


def test_old_direct_assignment_requires_admin_to_select_server(tmp_path, monkeypatch):
    runner = FakeRun()
    firewall = FirewallLog()
    service = accessd.Service({"state": str(tmp_path / "state")}, runner=runner, firewall=firewall)
    entry = {"id": "desk", "transport": "direct"}
    service.catalog = {"session": "active", "targets": [entry]}
    peer = {"id": "desk", "type": "rudesktop", "transport": "direct", "peer_id": "123456789"}

    def select(session, selected, generation, request):
        assert (session, selected, request) == ("active", entry, None)
        return {"target": peer, "_deadline": accessd.poa_client.boottime() + 300}

    monkeypatch.setattr(service, "client", lambda: SimpleNamespace(select=select))
    with pytest.raises(accessd.poa_client.AccessError, match="rudesktop_config"):
        service.select("desk")
    assert service.grant is None and not service.session_id
    assert not runner.calls and not firewall.gateways and not firewall.targets


def test_direct_selection_and_expiry_close_the_entire_rudesktop_group(tmp_path, monkeypatch):
    operations = []
    deadline = accessd.poa_client.boottime() + 300

    def runner(argv, **kwargs):
        operations.append(argv)
        return SimpleNamespace(returncode=0, stdout="active\n")

    firewall = SimpleNamespace(
        begin_request=lambda: 17,
        prepare_direct=lambda: operations.append("guard"),
        open_direct=lambda end, token: operations.append(("network", end, token)),
        close_session=lambda: operations.append("close"),
    )
    service = accessd.Service({"state": str(tmp_path / "state"), "kiosk_user": "employee"},
                              runner=runner, firewall=firewall)
    entry = {"id": "desk", "transport": "direct"}
    target = {"id": "desk", "name": "Цех", "type": "rudesktop", "peer_id": "123456789",
              "server": "rd.example.test:8443", "transport": "direct"}
    service.catalog = {"session": "active", "targets": [entry]}

    def select(session, selected, generation, request):
        assert (session, selected, generation, request) == ("active", entry, 1, None)
        return {"target": target, "targets": [entry], "_deadline": deadline, "not_after": 300}

    monkeypatch.setattr(service, "client", lambda: SimpleNamespace(select=select))
    monkeypatch.setattr(accessd.pwd, "getpwnam", lambda _: SimpleNamespace(pw_uid=1000))
    monkeypatch.setattr(accessd.poa_routes.os, "access", lambda *args: True)
    monkeypatch.setattr(service, "_revoked", lambda: False)
    monkeypatch.setattr(accessd.poa_rudesktop, "GRANT_MARKER", str(tmp_path / "grant"))
    assert service.select("desk")["generation"] == 1
    assert (tmp_path / "grant").read_text() == service.session_id
    assert operations.index("guard") < operations.index(("network", deadline, 17))
    assert operations[-1] == ["systemctl", "start", "rudesktop.service"]
    service.enforce()
    assert service.route_state == "up"
    service.work_process = object()
    sid = service.session_id
    monkeypatch.setattr(accessd.poa_client, "boottime", lambda: deadline - 3)
    service.enforce()
    assert service.grant is not None
    monkeypatch.setattr(accessd.poa_client, "boottime", lambda: deadline - 2)
    service.enforce()
    assert service.grant is None and service.catalog is None and service.last_error == "session_expired"
    assert not (tmp_path / "grant").exists()
    assert operations[-3:] == ["close", ["systemctl", "stop", f"poa-work-{sid}.service"],
                               ["systemctl", "stop", "poarudesktop.slice"]]


def test_idle_is_measured_from_input_and_logout_closes_locally_on_failure(tmp_path, monkeypatch):
    service = accessd.Service({"state": str(tmp_path / "s"), "events_dir": str(tmp_path / "events"),
                               "idle_seconds": 900}, firewall=FirewallLog())
    now = [900.0]
    monkeypatch.setattr(accessd.poa_client, "boottime", lambda: now[0])
    service.catalog = {"session": "a"*32}
    service.observe_idle(899000)
    assert service.catalog
    service.observe_idle(0)
    now[0] += 1
    service.enforce()
    assert service.catalog
    service.observe_idle(900000)
    service.enforce()
    assert service.catalog is None and service.last_error == "idle"


def test_idle_observation_is_received_even_during_long_slot_verification(tmp_path, monkeypatch):
    """Медленная проверка загрузки держит основную блокировку дольше 15 секунд."""
    import time
    service = accessd.Service({"state": str(tmp_path / "s"), "events_dir": str(tmp_path / "events"),
                               "idle_seconds": 900}, firewall=FirewallLog())
    now = [100.]
    monkeypatch.setattr(accessd.poa_client, "boottime", lambda: now[0])
    service.catalog = {"session": "a"*32, "targets": []}
    service.observe_idle(0)
    left, right = socket.socketpair()
    with left:
        with service.lock:
            now[0] = 110.
            worker = threading.Thread(target=accessd.handle, args=(service, right, None), daemon=True)
            worker.start()
            left.sendall(b'{"cmd":"status","idle_ms":10000}\n')
            for _ in range(100):
                if service.window_deadline == 125:
                    break
                time.sleep(.005)
            now[0] = 119.
            service.enforce()
            alive = service.catalog is not None
            deadline = service.input_deadline
        left.settimeout(3)
        left.recv(65536)
        worker.join(2)
    assert alive and deadline == 1000
    assert service.input_deadline == 1000 and service.window_deadline == 125
    now[0] = 126.
    service.observe_idle(0)  # запоздалый отчёт не возобновляет доступ
    service.enforce()
    assert service.last_error == "idle" and not service.catalog


def _activate_once(world):
    server, service, _, _, _ = world
    media = service.config["media"]
    uri = service.activate(server.issue_code(media))["otpauth"]
    server.clock.now += 30
    return harness.totp.code_at(uri.split("secret=")[1].split("&")[0], int(server.clock.now // 30))


def test_activation_result_after_lost_confirm_and_restart(world, monkeypatch):
    server, service, _, runner, _ = world
    code = _activate_once(world)
    client = service.client()
    original = client._signed_post

    def drop_after_commit(path, body):
        result = original(path, body)
        if path == "/v3/session/confirm":
            raise OSError("lost response")
        return result

    monkeypatch.setattr(client, "_signed_post", drop_after_commit)
    monkeypatch.setattr(service, "client", lambda: client)
    with pytest.raises(OSError):
        service.login(code)
    with server.handler.store.tx() as db:
        assert db.execute("SELECT activated FROM access").fetchone()[0] == 1
        assert db.execute("SELECT used_by FROM activations").fetchone()[0]
    restarted = accessd.Service(service.config, runner=runner)
    assert restarted.activation_status() == {"state": "confirmed"}
    assert restarted.status()["activated"] and not restarted.catalog
    assert "secret" not in restarted.state.load()
    assert restarted.activation_status() == {"state": "confirmed"}
    server.issue_code(service.config["media"], replace=True)
    assert restarted.activation_status() == {"state": "invalid"}
    assert not restarted.status()["activated"]


def test_pending_factor_resumes_without_new_seed_or_session(world):
    server, service, _, _, _ = world
    code = _activate_once(world)
    before = service.state.load()
    assert service.activation_status() == {"state": "pending"}
    assert service.state.load() == before and not service.catalog
    assert service.login(code)["targets"]
    assert service.activation_status() == {"state": "confirmed"}


def test_logout_retry_survives_restart_and_forgets_only_after_receipt(world, monkeypatch):
    server, service, _, runner, _ = world
    service.login(_activate_once(world))
    session = service.catalog["session"]
    offline = SimpleNamespace(logout=lambda s: False)
    monkeypatch.setattr(service, "client", lambda: offline)
    assert service.logout() == {"local": True, "confirmed": False}
    assert not service.catalog
    assert service.state.load()["pending_logout"] == session
    restarted = accessd.Service(service.config, runner=runner)
    restarted.maintain()
    restarted._logout_worker.join(timeout=5)
    assert "pending_logout" not in restarted.state.load()
    with server.handler.store.tx() as db:
        assert not db.execute("SELECT * FROM employee_sessions").fetchone()


def test_open_catalog_observes_removal_without_relogin(world):
    server, service, _, _, _ = world
    assert service.login(_activate_once(world))["targets"]
    assert server.admin_cmd("targets", media=service.config["media"], targets=[])[0] == 200
    service.next_catalog = 0
    service.maintain()
    service._catalog_worker.join(timeout=5)
    assert service.status()["authenticated"] and service.status()["targets"] == []


def test_large_queue_is_split_without_deleting_unconfirmed_events(world):
    import poa_events
    server, service, _, _, _ = world
    q = poa_events.Queue(service.config["events_dir"])
    with open(q.path, "w") as stream:
        for i in range(1, 2001):
            stream.write(json.dumps(dict(seq=i, code="W02", t=1, p=dict(resource="a"*64, generation=i)))+"\n")
    assert os.path.getsize(q.path) > harness.v3.EVENTS_LIMIT
    service.flush_events()
    assert len(q.pending()) < 2000
    for _ in range(5):
        if not q.pending():
            break
        service.flush_events()
    assert not q.pending()
    with server.handler.store.tx() as db:
        assert db.execute("SELECT COUNT(*) FROM device_events").fetchone()[0] == 2000


def test_unreadable_trust_state_never_falls_back_to_initial_authority(world):
    _, service, _, _, tmp = world
    service.config.update(roots=[{"role":"initial"}], roots_state=str(tmp/"roots"), revoked_state=str(tmp/"rev"))
    (tmp/"roots").write_text("{")
    assert not service.anchors()
    (tmp/"rev").write_text("{")
    with pytest.raises(accessd.poa_client.AccessError, match="untrusted_boot"):
        service._revocation([], None)


def test_applied_recovery_is_delivered_after_reboot_and_checked_against_issue(world):
    server, service, _, _, tmp = world
    media = service.config["media"]
    boot = "c50ac5a5-06ef-44ad-ab86-b7720343a254"
    for slot in (3, 4):
        marker = tmp / f"recovery-{slot}"
        marker.write_text(f"{media} {slot} 1000 {boot}\n")
        marker.chmod(0o600)
    with server.handler.store.tx() as db:
        db.execute("INSERT INTO recovery_use VALUES (?,?,?)", (media, 3, "a"*64))
    service.flush_events()
    service.flush_events()
    assert not list(tmp.glob("recovery-*"))
    with server.handler.store.tx() as db:
        rows = list(db.execute("SELECT * FROM device_events ORDER BY seq"))
        assert [(r["code"], r["t"], r["boot"]) for r in rows] == [("L05", 1000, boot)]*2
        assert [json.loads(r["params"]) for r in rows] == [
            dict(n=3, result="confirmed"), dict(n=4, result="unconfirmed")]


def test_denial_keeps_employee_and_time_of_receipt_after_local_close(tmp_path, monkeypatch):
    import poa_events

    service = accessd.Service({"state": str(tmp_path / "access.json"), "events_dir": str(tmp_path)},
                              runner=FakeRun(), firewall=FirewallLog())
    target = {"id": "ws1", "type": "rdp"}
    service.catalog = {"employee": "qa-user", "session": "opaque", "targets": [target]}
    service.entry = target
    service.grant = {"_deadline": 200.0, "target": target}
    service.generation = 4
    monkeypatch.setattr(service, "enforce", lambda: None)
    monkeypatch.setattr(accessd.poa_client, "boottime", lambda: 123.0)
    monkeypatch.setattr(poa_events.time, "time", lambda: 1000)
    close = service._close_local

    def stop():
        close()
        monkeypatch.setattr(poa_events.time, "time", lambda: 1012)

    def deny(*args):
        raise accessd.poa_client.AccessError(403, "denied")

    monkeypatch.setattr(service, "_close_local", stop)
    service._renew(SimpleNamespace(renew=deny), service.catalog, target, service.grant, 4, None)
    assert service.catalog is service.grant is None
    events = {e["code"]: e for e in poa_events.Queue(str(tmp_path))._read()}
    assert events["W08"]["t"] == 1000
    assert events["W02"]["t"] == 1012
    for name in ("W02", "W08"):
        assert events[name]["p"]["employee"] == "qa-user"
        assert events[name]["p"]["connection"] == poa_events.connection_id("opaque", 4)
