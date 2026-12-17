"""Один тест Ф4.4. Изолированная служба на localhost и прямой RDP в тестовой сети."""
from __future__ import annotations

import argparse
import getpass
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import test_access_server as lab
from portable_os_admin.install.access.runtime import poa_launch


def run(folder, server, args):
    device = lab.Device(server)
    server.register(device.media, device.key)
    assert device.activate(server.issue_code(device.media))[0] == 200
    target = dict(id="windows", name="Windows", type="rdp", host=args.address, port=3389,
                  user=args.user, domain="", pin="sha256:" + args.fingerprint)
    assert server.admin_cmd("targets", media=device.media, targets=[target])[0] == 200
    assert server.admin_cmd("vpn", remotes=[dict(host="test.invalid", port=1194, proto="udp")])[0] == 200
    params, grant = device.choose(device.login()["grant"])
    argv, use_stdin = poa_launch.client_command(grant["target"])
    assert use_stdin and "-clipboard" in argv and "/from-stdin" in argv
    print("socket", folder / "lock.sock", flush=True)
    password = getpass.getpass() if sys.stdin.isatty() else sys.stdin.readline().rstrip("\r\n")
    if not password:
        raise ValueError("Нет пароля")
    with tempfile.TemporaryFile() as output:
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=output, stderr=output,
                                env=dict(os.environ, HOME=str(folder)))
        try:
            proc.stdin.write(password.encode() + b"\n")
            proc.stdin.close()
            del password
            limit = time.monotonic() + 85
            while not (folder / "lock.sock").exists():
                if proc.poll() is not None:
                    output.seek(0)
                    print(poa_launch.session_error("rdp", proc.returncode, output.read().decode(
                        errors="replace").splitlines()), flush=True)
                    raise RuntimeError("RDP не открыт")
                if time.monotonic() > limit:
                    raise TimeoutError("Нет наблюдателя")
                time.sleep(.1)
            time.sleep(.6)
            assert proc.poll() is None
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=6)
    started = time.monotonic()
    status, answer = device.post("/v3/session/release", {**params, "nonce": secrets.token_hex(16)})
    assert status == 200
    server.sign_key.public_key().verify(lab.canon.unb64(answer["signature"]),
                                         lab.canon.canonical(answer["grant"]))
    print("signed lock", answer["grant"]["lock"], "elapsed", round(time.monotonic() - started, 3))
    assert device.post("/v3/session/catalog", dict(session=params["session"], nonce=secrets.token_hex(16)))[0] == 200
    print("catalog still active")
    assert answer["grant"]["lock"] == "confirmed"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("address")
    parser.add_argument("user")
    parser.add_argument("fingerprint")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        clock = lab.Clock()
        lab.totp.time = clock
        instance = lab._Server(Path(temp), clock)
        try:
            run(Path(temp), instance, options)
        finally:
            instance.close()
