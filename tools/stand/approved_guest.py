"""Доверенная сторона первого запуска на выделенном QEMU/UEFI стенда."""
from __future__ import annotations

import json
from pathlib import Path

from portable_os_admin.admin import org_root
from portable_os_admin.install import approval, distribution
from portable_os_admin.install.access.runtime import poa_trust

# Контрольный набор именно этого стенда. Не применяется как политика организации.
FIRMWARE = Path("/usr/share/OVMF/OVMF_CODE_4M.fd")
TEMPLATE = Path("/usr/share/OVMF/OVMF_VARS_4M.fd")
EMULATOR = Path("/usr/bin/qemu-system-x86_64")
REFERENCE = {
    "code": "624e06de18b4fa535e90db7160d00d3d07d206422b89999bf1e27d920264e4e0",
    "vars": "5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e",
    "qemu": "475472547d6acf47fe8903dd0812e667f904e10e924339f509631624ba9e8c3a",
}


def _reference(image, record):
    if image.is_symlink() or not image.is_file() or record.is_revoked or not record.employee_id:
        raise ValueError("Нет проверенной выдачи или файла USB")
    return dict(kind="first-boot-qemu", version=1, media=record.media_id,
                release=approval.digest(record.release_proof), machine="q35", firmware=REFERENCE,
                qcow2=distribution.sha256_of(image))


def seal(container, record, image):
    """Только после сверки qcow2 с фактической записью и подтверждения выдачи."""
    document = poa_trust.sign_document(org_root.working_key(container),
        json.loads(container.data.working_key_cert_json), "start", _reference(image, record))
    with image.with_suffix(".start.json").open("xb") as stream:
        stream.write(poa_trust.canonical(document))


def verify(container, record, document, image, variables):
    revoked = json.loads(container.data.revoked_keys_json or "null")
    anchors = org_root.anchors(container)
    return check_files(anchors, revoked, document, record.release_proof, _reference(image, record), variables)


def check_files(anchors, revoked, document, release, expected, variables):
    reference = poa_trust.verify_document(anchors, document, "start", revoked)
    payload = poa_trust.verify_document(anchors, release, "release", revoked)
    if (reference != expected
            or document["signer"]["cert"]["key"] != release["signer"]["cert"]["key"]
            or payload.get("employee_profile") != poa_trust.EMPLOYEE_PROFILE):
        raise ValueError("Не подтверждён исходный образ, получатель или профиль")
    for item, path in (("code", FIRMWARE), ("vars", variables), ("qemu", EMULATOR)):
        if not path.is_file() or path.is_symlink() or distribution.sha256_of(path) != REFERENCE[item]:
            raise ValueError(f"Не подтверждён компонент QEMU/UEFI ({item})")
    return reference


def verify_transfer(path, trusted_digest, image, variables):
    """Отпечаток передаётся по отдельному каналу администратора стенда."""
    import hashlib
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != trusted_digest or path.is_symlink() or image.is_symlink():
        raise ValueError("Подменена передача тестового USB")
    data = json.loads(raw)
    expected = dict(kind="first-boot-qemu", version=1, media=data["media"],
                    release=approval.digest(data["release"]), machine="q35", firmware=REFERENCE,
                    qcow2=distribution.sha256_of(image))
    return check_files(data["anchors"], data["revoked"], data["start"], data["release"], expected, variables)
