"""Приёмочное измерение. Только выделенная ВМ Debian с обслуживаемым xrdp."""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import subprocess as sp
import sys
import time
import urllib.parse

from accept_image import URL, lab
from portable_os_admin.admin import access_client, revocation_client
from portable_os_admin.install import revocation
from portable_os_admin.install.access import files
from portable_os_admin.install.access.runtime import poa_trust
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

ROOT = Path.cwd()
DATA = ROOT / "exchange"
RUN = Path("/run/accept-poa")
NET = "accept-poa"
USER = "poa-kiosk-qa"
DISPLAY = ":174"
RUNTIME = ROOT / "src/portable_os_admin/install/access/runtime"
sys.path.insert(0, str(ROOT / "packaging/revocation-server"))
from poa_access import totp


def cmd(*args, **kw):
    return sp.run(args, check=True, **kw)


def now():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def setup():
    if ROOT.parent != Path("/root") or not ROOT.name.startswith("accept.") or DATA.exists():
        raise SystemExit("Требуется новый выделенный стенд")
    for unit in ["poa-accessd.service", "poa-vpn@.service"]:
        if any((Path(d) / unit).exists() for d in ("/etc/systemd/system", "/run/systemd/system",
                                                   "/usr/lib/systemd/system")):
            raise SystemExit("Служба уже установлена")
    DATA.mkdir(mode=0o700)
    RUN.mkdir(mode=0o755)
    RUN.chmod(0o755)
    cmd("useradd", "--system", "--no-create-home", "--home-dir", str(RUN / "home"), "--shell", "/usr/sbin/nologin", USER)
    account = pwd.getpwnam(USER)
    cmd("install", "-d", "-m", "700", "-o", USER, str(RUN/"home"))
    cmd("install", "-m", "755", str(RUNTIME/"poa_launch.py"), str(RUN/"poa_launch.py"))
    auth = RUN / "home/.Xauthority"
    cmd("xauth", "-f", str(auth), "add", DISPLAY, ".", secrets.token_hex(16))
    os.chown(auth, account.pw_uid, account.pw_gid)
    cmd("systemd-run", "--unit=accept-screen", "--collect", "/usr/bin/Xvfb", DISPLAY, "-auth", str(auth),
        "-screen", "0", "1024x768x24", "-nolisten", "tcp")
    cmd("ip", "netns", "add", NET)
    cmd("ip", "link", "add", "poa-qa-host", "type", "veth", "peer", "name", "poa-qa")
    cmd("ip", "link", "set", "poa-qa", "netns", NET)
    cmd("ip", "address", "add", "198.18.96.1/30", "dev", "poa-qa-host")
    cmd("ip", "link", "set", "poa-qa-host", "up")
    for args in (["link", "set", "lo", "up"], ["link", "set", "poa-qa", "up"],
                 ["addr", "add", "198.18.96.2/30", "dev", "poa-qa"],
                 ["route", "add", "default", "via", "198.18.96.1"]):
        cmd("ip", "-n", NET, *args)
    network = f"NetworkNamespacePath=/run/netns/{NET}\n"
    units = Path("/run/systemd/system")
    (units / "poa-work-.service.d").mkdir()
    (units / "poa-work-.service.d/network.conf").write_text("[Service]\n" + network)
    (units / "poa-vpn@.service").write_text("[Unit]\nBindsTo=poa-accessd.service\nAfter=poa-accessd.service\n"
        "[Service]\n" + network + "ExecStart=/usr/sbin/openvpn --config /run/openvpn/poa/%i/client.conf\n")
    (units / "poa-accessd.service").write_text("[Service]\n" + network +
        f"WorkingDirectory={ROOT}\nEnvironment=PYTHONPATH=src\nExecStart=/usr/bin/python3 -u tools/stand/accept_exchange.py service\n")
    cmd("systemctl", "daemon-reload")


def register(separate=False):
    from accept_roles import authorize, operator
    owner = lab()
    authorize(owner, assignments=False)
    media = secrets.token_hex(4) + "-" + secrets.token_hex(4)
    seed = owner.admin_authority_secret
    dev, public = revocation.new_device_key()
    private, recipient = files.new_assignment_key()
    (DATA / "device.pem").write_text(dev)
    (DATA / "assignment.pem").write_text(private)
    revocation_client.publish_state(URL, seed, media, "ok", 1, device_public_key_b64=public,
                                    assignment_public_key_b64=recipient)
    # Клиент измерений имитирует уже проверенный выпуск выделенного стенда.
    # Сквозная запись и фактическая выдача проверяются accept_issue.py.
    from types import SimpleNamespace
    from portable_os_admin.install import distribution
    release = ROOT / "release"
    meta = distribution.read_metadata(str(release))
    verdict = distribution.verify_distribution(str(release), owner.admin_secret, expected=meta)
    raw = (release / distribution.RELEASE_NAME).read_bytes()
    if (verdict.status != distribution.SIGNED_BY_THIS_CONTAINER
            or distribution.sha256_of(release / distribution.RELEASE_NAME) != meta.release_sha256):
        raise RuntimeError("Нужен подтверждённый выпуск стенда")
    admin = access_client.AccessClient(URL, seed, records={media: SimpleNamespace(
        release_proof=json.loads(raw), revocation_counter=1, employee_id="",
        device_public_key_b64=public, assignment_public_key_b64=recipient)})
    employee = "qa-independent" if separate else "employee-qa"
    admin.issue_identity(media, employee, public, recipient)
    admin.records[media].employee_id = employee
    authorize(owner, assignments=True, device=media)
    admin.allow_vm("root", True)
    operator("system").set_vpn_remotes([dict(host="10.0.2.2", port=443, proto="tcp")], "gw.stand")
    cert = x509.load_pem_x509_certificate(Path("/etc/xrdp/cert.pem").read_bytes())
    targets = [dict(id=key, type="rdp", name=key, host="10.99.0.1", port=3389, user=("poa-qa-" + key) if separate else "rdpuser",
                    pin="sha256:" + cert.fingerprint(hashes.SHA256()).hex(), security="tls")
               for key in ("first", "second")]
    admin.set_targets(media, targets, recipient_b64=recipient)
    for target in targets:
        pair = dict(media=media, employee=employee, resource=target["id"])
        decision = admin.command("decision", **pair, allowed=True)
        admin.command("approve", **pair, decision=decision["revision"], version=1)
    (DATA / "activation").write_text(admin.issue_activation(media))
    raw = poa_trust.raw_public(serialization.load_pem_public_key(owner.data.revocation_public_key_pem.encode()))
    cfg = dict(endpoint=URL, media=media, device_key=str(DATA/"device.pem"), assignment_key=str(DATA/"assignment.pem"),
               server_sign_keys=[base64.b64encode(raw).decode()], tls_spki=[access_client.fetch_tls_spki(URL)],
               state=str(DATA/"state.json"), kiosk_user=USER, assignment_owner=revocation_client.public_key_b64(seed),
               events_dir=str(DATA/"events"), descriptor=str(DATA/"descriptor"), renew_seconds=30)
    (DATA / "config.json").write_text(json.dumps(cfg))
    (DATA / "employee").write_text(employee)
    owner.scrub()


def service():
    if os.stat("/proc/self/ns/net").st_ino != os.stat("/run/netns/" + NET).st_ino:
        raise SystemExit("Требуется изолированная сеть")
    import threading
    sys.path.insert(0, str(RUNTIME))
    import poa_accessd as daemon
    import poa_firewall
    daemon.poa_launch.__file__ = str(RUN / "poa_launch.py")
    cfg = json.loads((DATA / "config.json").read_text())
    fw = poa_firewall.Firewall()
    fw.load()
    fw.close_session()
    fw.bind_client(pwd.getpwnam(USER).pw_uid)
    fw.allow_server("10.0.2.2", 14443)
    svc = daemon.Service(cfg, firewall=fw)
    threading.Thread(target=svc.watch_session, daemon=True).start()
    daemon.serve(svc, str(DATA / "access.sock"), 0)


def ask(action, **kw):
    from portable_os_admin.install.access.runtime import poa_launch
    response = poa_launch.ask(dict(cmd=action, **kw), path=str(DATA/"access.sock"))
    if response.get("error"):
        raise RuntimeError(action + ": " + response["error"])
    return response


def split():
    """Два независимых тестовых рабочего стола терминального сервера."""
    import datetime
    if ROOT.parent != Path("/root") or not ROOT.name.startswith("accept.") or DATA.exists():
        raise RuntimeError("Нужен чистый каталог опыта")
    DATA.mkdir(mode=0o700)
    for name in ("first", "second"):
        user = "poa-qa-" + name
        cmd("useradd", "--create-home", "--expiredate", str(datetime.date.today()+datetime.timedelta(days=1)),
            "--shell", "/bin/sh", user)
        password = secrets.token_urlsafe(24)
        (DATA / (name+".pass")).write_text(password)
        cmd("chpasswd", input=(user+":"+password+"\n").encode())
    register(separate=True)


def connect(resource):
    factor = DATA / "factor"
    if not factor.exists():
        uri = ask("activate", code=(DATA/"activation").read_text())["otpauth"]
        factor.write_text(urllib.parse.parse_qs(urllib.parse.urlsplit(uri).query)["secret"][0])
        (DATA/"activation").unlink()
    period = int(time.time() // totp.PERIOD)
    state = DATA / "last-login"
    if state.exists() and int(state.read_text()) == period:
        time.sleep((period + 1) * totp.PERIOD - time.time() + .2)
        period += 1
    if not ask("status")["authenticated"]:
        catalog = ask("login", totp=totp.code_at(factor.read_text(), period))
        state.write_text(str(period))
        print("catalog", [e["id"] for e in catalog["targets"]], flush=True)
    response = ask("select", id=resource)
    print("selected", resource, now(), flush=True)
    for _ in range(75):
        status = ask("status")
        if status["route_ready"]:
            break
        if not status["authenticated"]:
            raise RuntimeError(status["reason"])
        time.sleep(.4)
    else:
        raise RuntimeError("VPN не поднялся")
    manual = (ROOT / "tools/stand/README.md").read_text()
    password = re.search(r"`rdpuser` / `([^`]+)`", manual).group(1)
    if response["target"].get("user") == "poa-qa-" + resource and resource in ("first","second"):
        password = (DATA/(resource+".pass")).read_text()
    assert ask("start", generation=response["generation"], display=DISPLAY, password=password)["started"]
    time.sleep(4)
    status = ask("status")
    if not status["working"]:
        raise RuntimeError(status["result"] or status["reason"])
    print("client running", now())


if __name__ == "__main__":
    os.umask(0o077)
    action = sys.argv[1]
    if action == "setup":
        setup()
    elif action == "register":
        register()
    elif action == "split":
        split()
    elif action == "service":
        service()
    elif action == "connect":
        connect(sys.argv[2])
    elif action == "status":
        status = ask("status")
        print(status["working"], status["reason"], status["result"])
    elif action in ("disconnect", "logout"):
        print(ask(action))
