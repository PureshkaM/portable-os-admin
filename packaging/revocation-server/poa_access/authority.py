"""Полномочия командных ключей. Все проверки внутри транзакции операции."""
from __future__ import annotations

import base64
import hashlib
import json
import re

SCHEMA = (
    "CREATE TABLE IF NOT EXISTS permissions (key_id TEXT PRIMARY KEY, policy TEXT NOT NULL,"
    " revoked INTEGER NOT NULL DEFAULT 0)",
    "CREATE TABLE IF NOT EXISTS receipts (key_id TEXT, counter INTEGER, digest TEXT NOT NULL,"
    " result TEXT NOT NULL, PRIMARY KEY(key_id,counter))",
)
ROLES = {
    "vault": {"vault_read", "vault_save"},
    "chief": {"permissions", "get_permissions", "retire_signers"},
    "system": {"vpn", "descriptor", "restore", "backup"},
    "media": {"prepare_release", "update_allowed", "register", "registry_result", "query", "activation", "replace_factor", "unblock", "media_group",
              "dst", "recovery", "issue", "overview", "group", "assign", "policy",
              "distribution", "release", "upload"},
    "assign": {"decision_status", "targets", "get_targets", "decision", "approve"},
    "reader": {"log", "read_device"},
}
KEY = re.compile("[0-9a-f]{16}")
OBJECT = re.compile("[a-zA-Z0-9_.-]{1,128}")


def registry_receipt_key(owner, media):
    # В реестре нумерация отдельная у каждого носителя. У команд v3
    # пространство имён состоит только из шестнадцатеричного ID ключа.
    return f"registry/{owner}/{media}"


def policy(db, key):
    row = db.execute("SELECT policy FROM permissions WHERE key_id=? AND revoked=0", (key,)).fetchone()
    return json.loads(row["policy"]) if row else {}


def allows(db, key, action, media=None):
    rights = policy(db, key)
    if not any(action in ROLES.get(role, ()) for role in rights.get("roles", [])):
        return False
    scope = rights.get("read" if action in ("log", "read_device") else "objects", [])
    if action in ("vault_read", "vault_save"):
        return key in scope or "*" in scope
    if action in ("get_permissions", "retire_signers", "permissions", "restore", "backup", "vpn", "descriptor"):
        return "*" in scope
    if (action == "log" and media is None) or action == "overview":
        return bool(scope)
    return "*" in scope or (media is not None and media in scope)


def login_public_key(raw):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
    if len(raw) == 32:
        return ed25519.Ed25519PublicKey.from_public_bytes(raw)
    if len(raw) != 294:
        raise ValueError
    key = serialization.load_der_public_key(raw)
    if (not isinstance(key, rsa.RSAPublicKey) or key.key_size != 2048 or key.public_numbers().e != 65537
            or key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) != raw):
        raise ValueError
    return key


def register_login(db, key, public, *, first=False):
    """Главный администратор связывает открытый ключ только с его хранилищем."""
    if not isinstance(public, str):
        raise ValueError
    raw = base64.b64decode(public, validate=True)
    login_public_key(raw)
    if hashlib.sha256(raw).hexdigest()[:16] != key:
        raise ValueError
    if first and db.execute("SELECT 1 FROM permissions").fetchone():
        raise ValueError
    data = json.dumps(dict(roles=["vault"], objects=[key], read=[], login_public=public, first_login=first))
    if not db.execute("INSERT INTO permissions(key_id,policy,revoked) VALUES (?,?,0)"
                      " ON CONFLICT(key_id) DO NOTHING", (key, data)).rowcount:
        raise ValueError


def configure(db, key, roles, objects, read, revoke=False, *, builds=None):
    if not isinstance(key, str) or not KEY.fullmatch(key) or type(revoke) is not bool:
        raise ValueError
    for values in (roles, objects, read):
        if not isinstance(values, list) or len(values) > 512 or any(
                not isinstance(v, str) or not (v == "*" or OBJECT.fullmatch(v)) for v in values):
            raise ValueError
    if set(roles) - ROLES.keys() or ("assign" in roles and "media" not in roles):
        raise ValueError
    existing = policy(db, key)
    if builds is None:
        builds = existing.get("builds", [])
    if (not isinstance(builds, list) or len(builds) > 64
            or any(not isinstance(item, str) or not re.fullmatch("[0-9a-f]{64}", item) for item in builds)):
        raise ValueError
    if existing.get("login_public") and not revoke:
        raise ValueError
    data = json.dumps(existing if revoke else
                      dict(roles=roles, objects=objects, read=read, builds=sorted(set(builds))))
    changed = db.execute("INSERT INTO permissions(key_id,policy,revoked) VALUES (?,?,?)"
                         " ON CONFLICT(key_id) DO UPDATE SET policy=excluded.policy,revoked=excluded.revoked"
                         " WHERE permissions.revoked=0", (key, data, int(revoke))).rowcount
    if not changed:
        raise ValueError
    if revoke:
        db.execute("INSERT INTO retired_signers SELECT signer FROM release_keys WHERE key_id=?"
                   " ON CONFLICT DO NOTHING", (key,))
    impacts = {}
    if revoke or "assign" in existing.get("roles", ()):
        from .store import Store
        previous = existing.get("objects", ())
        for row in db.execute("SELECT media_id FROM media WHERE owner=?", (key,)):
            media = row["media_id"]
            was_allowed = "*" in previous or media in previous
            allowed = "assign" in roles and ("*" in objects or media in objects)
            if revoke or (was_allowed and not allowed):
                impact = Store.suspend_assignments(db, media, permanent=revoke)
                impacts[media] = dict(impact, owner=key, permanent=revoke)
    return impacts


if __name__ == "__main__":
    import argparse
    from .store import Store

    parser = argparse.ArgumentParser(description="Первичная регистрация главного администратора")
    parser.add_argument("database")
    parser.add_argument("key_id", nargs="?")
    parser.add_argument("--first-login", help="Открытый PEM личного ключа первого администратора")
    args = parser.parse_args()
    if bool(args.first_login) == bool(args.key_id):
        parser.error("Укажите либо --first-login, либо идентификатор командного ключа.")
    with Store(args.database).tx() as db:
        if args.first_login:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            with open(args.first_login, "rb") as stream:
                public = serialization.load_pem_public_key(stream.read(16384))
            if isinstance(public, Ed25519PublicKey):
                raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            else:
                raw = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
                login_public_key(raw)
            fingerprint = hashlib.sha256(raw).hexdigest()[:16]
            register_login(db, fingerprint, base64.b64encode(raw).decode(), first=True)
            print(fingerprint)
        else:
            rows = list(db.execute("SELECT key_id,policy,revoked FROM permissions LIMIT 2"))
            if rows and (len(rows) != 1 or rows[0]["revoked"] or rows[0]["key_id"] == args.key_id
                         or not json.loads(rows[0]["policy"]).get("first_login")):
                parser.error("Полномочия уже настроены")
            configure(db, args.key_id, ["chief"], ["*"], [])
