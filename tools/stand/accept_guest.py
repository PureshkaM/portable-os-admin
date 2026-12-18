"""Сетевой опыт с отдельной тестовой идентичностью и изолированным дисплеем."""
from __future__ import annotations

import os
from pathlib import Path
import pwd
import secrets
import subprocess as sp
import sys
import time
from urllib.parse import urlsplit, parse_qs

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from accept_image import lab
from portable_os_admin.admin import access_actions
from portable_os_admin.container import ContainerManager

ROOT = Path.cwd()
GUEST = ROOT/"lab"
RUN = Path("/run/accept-poa/home")
os.environ.update(DISPLAY=":175", XAUTHORITY=str(RUN/"qa.auth"))
os.umask(0o077)


def provision():
    container = lab()
    record = container.data.media_records[-1]
    assert record.employee_id == "demo-qa"
    cert = x509.load_pem_x509_certificate(Path("/etc/xrdp/cert.pem").read_bytes())
    target = dict(id="rdp-qa", type="rdp", name="Офисный ПК", host="10.99.0.1", port=3389,
                  user="poa-qa-second", pin="sha256:" + cert.fingerprint(hashes.SHA256()).hex(), security="tls")
    media = record.media_id
    from accept_roles import authorize, operator
    authorize(container, assignments=True)
    access_actions.set_targets(container,media,[target])
    ContainerManager().save(container)
    api = access_actions.client(container)
    system = operator("system")
    system.set_vpn_remotes([dict(host="10.0.2.2", port=443, proto="tcp")], "gw.stand")
    api.allow_vm("root", True)
    pair = dict(media=media, employee=record.employee_id,resource=target["id"])
    api.command("decision", **pair, allowed=True)
    decision = api.command("decision_status", **pair)
    api.command("approve", **pair, version=record.assignment_source["versions"][target["id"]],
                decision=decision["revision"])
    with (GUEST/"usb.activation").open("x") as activation:
        activation.write(api.issue_activation(media))
    container.scrub()


def boot():
    user = pwd.getpwnam(os.getenv("POA_STAND_USER", "poa-kiosk-qa"))
    if not user.pw_uid:
        raise RuntimeError("Нужна непривилегированная учётная запись стенда")
    image = Path("/var/tmp")/("accept-usb-"+secrets.token_hex(8))
    image.mkdir(mode=0o700)
    from approved_guest import verify, verify_transfer, TEMPLATE
    import json
    import shutil
    try:
        shutil.copyfile(TEMPLATE, image/"vars.fd")
        if os.getenv("POA_PUBLIC_HANDOFF"):
            # На хосте гостя нет личных ключей администратора.
            os.rename("usb.qcow2", image/"test.qcow2")
            verify_transfer(Path("public.json"), os.environ["POA_PUBLIC_HANDOFF"],
                            image/"test.qcow2", image/"vars.fd")
        else:
            sp.run(["cp","--reflink=auto","usb.qcow2",str(image/"test.qcow2")],check=True)
            owner = lab()
            try:
                verify(owner, owner.data.media_records[-1], json.loads(Path("usb.start.json").read_bytes()),
                       image/"test.qcow2", image/"vars.fd")
            finally:
                owner.scrub()
    except Exception:
        if os.getenv("POA_PUBLIC_HANDOFF") and (image/"test.qcow2").is_file() and not Path("usb.qcow2").exists():
            os.rename(image/"test.qcow2", "usb.qcow2")
        shutil.rmtree(image)
        raise
    for path in (image/"test.qcow2", image/"vars.fd", image):
        os.chown(path,user.pw_uid,user.pw_gid)
    (GUEST/"guest-path").write_text(str(image))
    network = "user,restrict=on,id=lab,host=10.0.2.3,dns=10.0.2.4"
    for port in (80,443,14443):
        network += f",guestfwd=tcp:10.0.2.2:{port}-cmd:socat - TCP:10.0.2.2:{port}"
    network_path = []
    if os.stat("/proc/self/ns/net").st_ino != os.stat("/proc/1/ns/net").st_ino:
        network_path = ["-p", f"NetworkNamespacePath=/proc/{os.getpid()}/ns/net"]
    sp.run(["systemd-run", "--collect", "--unit=accept-guest", "--uid="+user.pw_name,
            "--service-type=exec", *network_path,
            "-p", "NoNewPrivileges=yes", "-E", "DISPLAY=:175", "-E", "XAUTHORITY="+os.environ["XAUTHORITY"],
            "/usr/bin/qemu-system-x86_64", "-no-user-config", "-nodefaults", "-machine","q35,accel=tcg",
            "-m","3072","-smp","2","-display","gtk","-device","virtio-vga","-netdev",network,
            "-device","e1000,netdev=lab","-monitor","none","-serial","none","-no-reboot",
            "-drive","if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
            "-drive",f"if=pflash,format=raw,file={image}/vars.fd",
            "-device","qemu-xhci","-device","usb-tablet","-device","usb-kbd",
            "-drive",f"if=none,id=stick,format=qcow2,file={image}/test.qcow2",
            "-device","usb-storage,drive=stick,bootindex=1"],check=True)


def window():
    ids = sp.check_output(["xdotool", "search", "--onlyvisible", "--name", "^QEMU"],text=True).splitlines()
    if len(ids) != 1:
        raise RuntimeError("Нет единственного окна испытательной ВМ")
    pid = sp.check_output(["xdotool","getwindowpid",ids[0]],text=True).strip()
    main = sp.check_output(["systemctl","show","accept-guest","-p","MainPID","--value"],text=True).strip()
    if pid != main:
        raise RuntimeError("Окно не принадлежит тестовому процессу")
    return ids[0]


def enter(value):
    wid = window()
    sp.run(["xdotool","windowfocus","--sync",wid],check=True)
    sp.run(["xdotool","type","--delay","180","--file","-"],input=value.encode(),check=True)
    sp.run(["xdotool","key","Return"],check=True)


def scan():
    # Считывается только QR тестовой привязки, без файла снимка и вывода URI.
    raw = sp.check_output(["import","-window",window(),"png:-"])
    read = sp.run(["zbarimg","-q","--raw","-"],input=raw,stdout=sp.PIPE,stderr=sp.DEVNULL)
    if read.returncode or not read.stdout.startswith(b"otpauth://totp/"):
        print("Код не распознан")
        return
    secret = parse_qs(urlsplit(read.stdout.decode().strip()).query)["secret"][0]
    (GUEST/"usb.factor").write_text(secret)
    print("Тестовый QR распознан")


if __name__ == "__main__":
    action = sys.argv[1]
    if action == "boot":
        boot()
    elif action == "provision":
        provision()
    elif action == "phrase":
        enter((GUEST/"usb.pass").read_text())
    elif action == "activate":
        enter((GUEST/"usb.activation").read_text())
    elif action == "scan":
        scan()
    elif action == "login":
        sys.path.insert(0,str(ROOT/"packaging/revocation-server"))
        from poa_access import totp
        enter(totp.code_at((GUEST/"usb.factor").read_text(),int(time.time()//totp.PERIOD)))
    elif action == "rdp":
        enter((ROOT/"exchange/second.pass").read_text())
