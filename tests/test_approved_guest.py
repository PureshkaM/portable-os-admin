"""Файлы из изолированного профиля до первого запуска QEMU."""
import importlib.util
import json
from pathlib import Path
import secrets
from types import SimpleNamespace

import pytest

from portable_os_admin.admin import org_root
from portable_os_admin.install import distribution
from portable_os_admin.install.access.runtime import poa_trust as trust

spec = importlib.util.spec_from_file_location("approved_guest",
    Path(__file__).resolve().parents[1] / "tools/stand/approved_guest.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def test_first_launch_requires_exact_issued_copy_firmware_and_current_key(tmp_path, monkeypatch):
    issuer = SimpleNamespace(admin_secret=secrets.token_bytes(32), data=SimpleNamespace(revoked_keys_json=""))
    root = trust.GostSigner(secrets.randbelow(2**240)+1, "main")
    org_root.set_anchors(issuer, [root.entry])
    cert = org_root.certify_container(root, issuer)
    proof = trust.sign_document(org_root.working_key(issuer), cert, "release",
                                dict(serial=1, employee_profile=trust.EMPLOYEE_PROFILE))
    record = SimpleNamespace(media_id="face0001", employee_id="staff", is_revoked=False, release_proof=proof)
    for name in ("code", "qemu", "vars", "usb.qcow2"):
        (tmp_path/name).write_bytes(name.encode())
    monkeypatch.setattr(gate, "FIRMWARE", tmp_path/"code")
    monkeypatch.setattr(gate, "EMULATOR", tmp_path/"qemu")
    monkeypatch.setattr(gate, "REFERENCE", {k: distribution.sha256_of(tmp_path/k) for k in gate.REFERENCE})
    gate.seal(issuer, record, tmp_path/"usb.qcow2")
    doc = json.loads((tmp_path/"usb.start.json").read_bytes())
    args = (issuer, record, doc, tmp_path/"usb.qcow2", tmp_path/"vars")
    assert gate.verify(*args)["media"] == record.media_id
    for name in ("code", "qemu", "vars", "usb.qcow2"):
        (tmp_path/name).write_bytes(b"changed")
        with pytest.raises(ValueError):
            gate.verify(*args)
        (tmp_path/name).write_bytes(name.encode())
    record.media_id = "face0002"
    with pytest.raises(ValueError):
        gate.verify(*args)
    record.media_id = "face0001"
    public = trust.raw_public(org_root.working_key(issuer))
    issuer.data.revoked_keys_json = json.dumps(trust.revocation_list(root, [public], 1))
    with pytest.raises(trust.TrustError):
        gate.verify(*args)


def test_remote_guest_checks_external_digest_before_any_boot(tmp_path):
    import hashlib
    proof = tmp_path / "public.json"
    proof.write_bytes(b"{}")
    with pytest.raises(ValueError, match="Подменена"):
        gate.verify_transfer(proof, hashlib.sha256(b"another").hexdigest(), tmp_path/"usb", tmp_path/"vars")
