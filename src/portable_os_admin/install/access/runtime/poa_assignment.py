"""Подписанная опись назначений и зашифрованные профили рабочих мест."""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

if __package__:
    from . import poa_openvpn
else:
    import poa_openvpn

FORMAT = "poa-assignments-1"
EXTERNAL_OPENVPN = "external-openvpn"
DIRECT = "direct"
OWNER_ROUTES = (EXTERNAL_OPENVPN, DIRECT)
MAX_VERSION = 2**31 - 1
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
DIGEST = re.compile(r"[a-f0-9]{64}")


class AssignmentError(ValueError):
    pass


def canonical(obj):
    try:
        return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    except UnicodeError as exc:
        raise AssignmentError("bad_encoding") from exc


def sha256(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()


def encode(raw):
    return base64.b64encode(raw).decode("ascii")


def decode(value, length=None):
    if not isinstance(value, str):
        raise AssignmentError("bad_encoding")
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError as exc:
        raise AssignmentError("bad_encoding") from exc
    if encode(raw) != value or (length is not None and len(raw) != length):
        raise AssignmentError("bad_encoding")
    return raw


def raw_public(key):
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def valid_host(host):
    if not isinstance(host, str) or not host or len(host) > 253 or "%" in host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        label = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
        return all(re.fullmatch(label, part) for part in host.removesuffix(".").split("."))


PUBLIC_RUDESKTOP = "1.rz.rudesktop.ru:443"


def rudesktop_server(value):
    """Единственный сервер регистрации. В назначении нет URL, пароля или команды."""
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9.-]+(?::[0-9]{1,5})?", value):
        raise AssignmentError("bad_rudesktop_server")
    host, sep, port = value.partition(":")
    if not valid_host(host) or not host[0].isalnum() or (sep and not 1 <= int(port) <= 65535):
        raise AssignmentError("bad_rudesktop_server")
    return f"{host.rstrip('.').lower()}:{int(port) if sep else 443}"


def checked_target(target):
    if not isinstance(target, dict):
        raise AssignmentError("bad_target")
    if target.get("type") == "rudesktop":
        fields = {"id", "name", "type", "peer_id", "transport"}
        if (set(target) not in (fields, fields | {"server"}, fields | {"server", "always_relay"})
                or type(target.get("always_relay", False)) is not bool
                or target["transport"] != DIRECT or not isinstance(target["id"], str)
                or not ID.fullmatch(target["id"]) or not isinstance(target["name"], str)
                or len(target["name"]) > 4096 or not isinstance(target["peer_id"], str)
                or not re.fullmatch(r"[0-9]{0,20}", target["peer_id"])
                or (not target["peer_id"] and "server" not in target)):
            raise AssignmentError("bad_target")
        if "server" in target:
            return {**target, "server": rudesktop_server(target["server"])}
        return target.copy()
    if "transport" in target and (target["transport"] != EXTERNAL_OPENVPN or "openvpn" not in target):
        raise AssignmentError("bad_transport")
    spec = {name: target.get(name, "") for name in ("id", "name", "type", "host", "user", "domain", "pin")}
    if any(not isinstance(value, str) or len(value) > 4096 for value in spec.values()):
        raise AssignmentError("bad_target")
    port, smartcard, security = target.get("port"), target.get("smartcard", False), target.get("security", "nla")
    if not ID.fullmatch(spec["id"]) or not valid_host(spec["host"]) or spec["type"] not in ("rdp", "vnc") \
            or type(port) is not int or not 1 <= port <= 65535 or type(smartcard) is not bool \
            or security not in ("nla", "tls") or not spec["pin"] or (
                spec["type"] == "rdp" and not re.fullmatch(r"sha256:[a-f0-9]{64}", spec["pin"])):
        raise AssignmentError("bad_target")
    spec.update(port=port, smartcard=smartcard, security=security)
    if "program" in target:
        ref = target["program"]
        if (not isinstance(ref, str) or not re.fullmatch(r"[a-zA-Z0-9_.+-]{1,63}@[a-zA-Z0-9_.+-]{1,63}#[a-f0-9]{64}", ref)
                or spec["type"] != "rdp" or spec["smartcard"]):
            raise AssignmentError("bad_program")
        spec["program"] = ref
    if "openvpn" in target:
        try:
            spec["transport"] = EXTERNAL_OPENVPN
            spec["openvpn"] = poa_openvpn.checked_profile(target["openvpn"])
        except poa_openvpn.ProfileError as exc:
            raise AssignmentError("bad_openvpn_profile") from exc
    return spec


def _validate_manifest(manifest, media, recipient_b64):
    if not isinstance(manifest, dict) or set(manifest) != {
        "format", "media", "owner_generation", "recipient", "version", "entries",
    } or manifest["format"] != FORMAT or manifest["media"] != media or manifest["recipient"] != recipient_b64 \
            or type(manifest["owner_generation"]) is not int or manifest["owner_generation"] != 1:
        raise AssignmentError("bad_manifest")
    decode(recipient_b64, 32)
    version, entries = manifest["version"], manifest["entries"]
    if type(version) is not int or not 1 <= version <= MAX_VERSION or not isinstance(entries, list) or len(entries) > 64:
        raise AssignmentError("bad_manifest")
    seen = set()
    for entry in entries:
        fields = {"id", "name", "version", "packet_hash"}
        if not isinstance(entry, dict) or (set(entry) not in (fields, fields | {"transport"})) \
                or ("transport" in entry and entry["transport"] not in OWNER_ROUTES) \
                or not isinstance(entry["id"], str) or not ID.fullmatch(entry["id"]) or entry["id"] in seen \
                or not isinstance(entry["name"], str) or not 1 <= len(entry["name"]) <= 4096 \
                or type(entry["version"]) is not int or not 1 <= entry["version"] <= version \
                or not isinstance(entry["packet_hash"], str) or not DIGEST.fullmatch(entry["packet_hash"]):
            raise AssignmentError("bad_manifest")
        seen.add(entry["id"])
    return manifest


def verify_manifest(document, owner_public, media, recipient_b64):
    if not isinstance(document, dict) or set(document) != {"manifest", "signature"}:
        raise AssignmentError("bad_manifest")
    manifest = _validate_manifest(document["manifest"], media, recipient_b64)
    try:
        owner_public.verify(decode(document["signature"], 64), canonical(manifest))
    except InvalidSignature as exc:
        raise AssignmentError("assignment_signature") from exc
    return manifest


def _view_header(manifest, digest):
    header = {k: v for k, v in manifest.items() if k != "entries"}
    return b"poa-catalog-v1\0" + canonical({**header, "digest": digest})


def _proof(owner_key, manifest):
    # Подписи привязаны к версии и отпечатку полной описи. Служба
    # может скрывать строки, но не подписывать их вместо автора.
    digest = sha256(manifest)
    header = _view_header(manifest, digest)
    return {"digest": digest, "signature": encode(owner_key.sign(header)),
            "rows": {e["id"]: encode(owner_key.sign(header + b"\0" + canonical(e)))
                     for e in manifest["entries"]}}


def catalog_document(bundle, visible):
    document = bundle["document"]
    manifest = document["manifest"]
    if "proof" not in bundle or len(visible) == len(manifest["entries"]):
        return document
    proof = bundle["proof"]
    entries = [e for e in manifest["entries"] if e["id"] in visible]
    return {"manifest": {**manifest, "entries": entries},
            "proof": {**proof, "rows": {e["id"]: proof["rows"][e["id"]] for e in entries}}}


def verify_catalog(document, owner_public, media, recipient_b64):
    if not isinstance(document, dict) or "proof" not in document:
        manifest = verify_manifest(document, owner_public, media, recipient_b64)
        return manifest, sha256(manifest)
    if set(document) != {"manifest", "proof"}:
        raise AssignmentError("bad_catalog")
    manifest = _validate_manifest(document["manifest"], media, recipient_b64)
    proof = document["proof"]
    if (not isinstance(proof, dict) or set(proof) != {"digest", "signature", "rows"}
            or not isinstance(proof["digest"], str) or not DIGEST.fullmatch(proof["digest"])
            or not isinstance(proof["rows"], dict)
            or set(proof["rows"]) != {e["id"] for e in manifest["entries"]}):
        raise AssignmentError("bad_catalog")
    header = _view_header(manifest, proof["digest"])
    try:
        owner_public.verify(decode(proof["signature"], 64), header)
        for entry in manifest["entries"]:
            owner_public.verify(decode(proof["rows"][entry["id"]], 64),
                                header + b"\0" + canonical(entry))
    except InvalidSignature as exc:
        raise AssignmentError("assignment_signature") from exc
    return manifest, proof["digest"]


def _check_packet(packet, entry):
    if not isinstance(packet, dict) or set(packet) not in ({"ephemeral", "device"}, {"ephemeral", "device", "admin"}):
        raise AssignmentError("bad_packet")
    decode(packet["ephemeral"], 32)
    for name in set(packet) - {"ephemeral"}:
        if not 28 <= len(decode(packet[name])) <= 64 * 1024:
            raise AssignmentError("bad_packet")
    if sha256(packet) != entry["packet_hash"]:
        raise AssignmentError("assignment_changed")


def verify_bundle(bundle, owner_public, media, recipient_b64):
    if not isinstance(bundle, dict) or set(bundle) not in (
            {"document", "packets"}, {"document", "packets", "proof"}):
        raise AssignmentError("bad_bundle")
    manifest = verify_manifest(bundle["document"], owner_public, media, recipient_b64)
    if "proof" in bundle:
        _, digest = verify_catalog({"manifest": manifest, "proof": bundle["proof"]},
                                   owner_public, media, recipient_b64)
        if digest != sha256(manifest):
            raise AssignmentError("bad_catalog")
    packets = bundle["packets"]
    if not isinstance(packets, dict) or set(packets) != {entry["id"] for entry in manifest["entries"]}:
        raise AssignmentError("bad_bundle")
    for entry in manifest["entries"]:
        _check_packet(packets[entry["id"]], entry)
    return manifest


def _crypt(secret, manifest, entry, recipient):
    aad = canonical({"format": FORMAT, "media": manifest["media"], "recipient": manifest["recipient"],
                     "owner_generation": manifest["owner_generation"], "target": entry["id"],
                     "version": entry["version"], "copy": recipient})
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
               info=b"poa-assignment-key:" + aad).derive(secret)
    return AESGCM(key), aad


def _seal(secret, target, manifest, entry, recipient):
    cipher, aad = _crypt(secret, manifest, entry, recipient)
    nonce = os.urandom(12)
    return encode(nonce + cipher.encrypt(nonce, canonical(target), aad))


def _open(secret, packet, manifest, entry, recipient):
    cipher, aad = _crypt(secret, manifest, entry, recipient)
    raw = decode(packet[recipient])
    try:
        target = checked_target(json.loads(cipher.decrypt(raw[:12], raw[12:], aad)))
    except (InvalidTag, ValueError) as exc:
        raise AssignmentError("assignment_decryption") from exc
    if target["id"] != entry["id"] or (target["name"] or target["id"]) != entry["name"]:
        raise AssignmentError("assignment_changed")
    if target.get("transport") != entry.get("transport"):
        raise AssignmentError("assignment_changed")
    return target


def _admin_secret(owner_key):
    # Отдельный ключ шифрования для редактирования администратором.
    raw = owner_key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                  serialization.NoEncryption())
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"poa-assignment-admin-copy").derive(raw)


def admin_targets(bundle, owner_key, media, recipient_b64):
    if bundle is None:
        return []
    manifest = verify_bundle(bundle, owner_key.public_key(), media, recipient_b64)
    secret = _admin_secret(owner_key)
    return [_open(secret, bundle["packets"][entry["id"]], manifest, entry, "admin")
            for entry in manifest["entries"]]


def create_bundle(owner_key, media, recipient_b64, version, targets, old_bundle=None, *, source=None):
    if type(version) is not int or not 1 <= version <= MAX_VERSION or len(targets) > 64:
        raise AssignmentError("bad_version")
    recipient = x25519.X25519PublicKey.from_public_bytes(decode(recipient_b64, 32))
    if old_bundle:
        verify_bundle(old_bundle, owner_key.public_key(), media, recipient_b64)
    old_targets = {t["id"]: checked_target(t) for t in source or []}
    previous = {e["id"]: e for e in old_bundle["document"]["manifest"]["entries"]} if old_bundle else {}
    manifest = {"format": FORMAT, "media": media, "recipient": recipient_b64,
                "owner_generation": 1, "version": version, "entries": []}
    packets = {}
    for target in sorted(map(checked_target, targets), key=lambda t: t["id"]):
        target_id = target["id"]
        if target_id in packets:
            raise AssignmentError("duplicate_target")
        if target_id in previous and old_targets.get(target_id) == target and "admin" not in old_bundle["packets"][target_id]:
            packets[target_id] = old_bundle["packets"][target_id].copy()
            manifest["entries"].append(previous[target_id].copy())
            continue
        entry = {"id": target_id, "name": target["name"] or target_id, "version": version}
        if "transport" in target:
            entry["transport"] = target["transport"]
        ephemeral = x25519.X25519PrivateKey.generate()
        try:
            shared = ephemeral.exchange(recipient)
        except ValueError as exc:
            raise AssignmentError("bad_recipient") from exc
        packet = {"ephemeral": encode(raw_public(ephemeral.public_key())),
                  "device": _seal(shared, target, manifest, entry, "device")}
        packets[target_id] = packet
        manifest["entries"].append({**entry, "packet_hash": sha256(packet)})
    return {"document": {"manifest": manifest, "signature": encode(owner_key.sign(canonical(manifest)))},
            "packets": packets, "proof": _proof(owner_key, manifest)}


def device_target(packet, manifest, entry, private_key):
    _check_packet(packet, entry)
    ephemeral = x25519.X25519PublicKey.from_public_bytes(decode(packet["ephemeral"], 32))
    try:
        shared = private_key.exchange(ephemeral)
    except ValueError as exc:
        raise AssignmentError("bad_packet") from exc
    return _open(shared, packet, manifest, entry, "device")


def revision(entry, transport):
    return sha256({"entry": entry, "transport": transport})
