"""Полномочия командных ключей. Все проверки внутри транзакции операции."""
from __future__ import annotations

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
    "media": {"prepare_release", "update_allowed", "register", "query", "activation", "replace_factor", "unblock", "media_group",
              "dst", "recovery", "issue", "overview", "group", "assign", "policy",
              "distribution", "release", "upload"},
    "assign": {"decision_status", "targets", "get_targets", "decision", "approve"},
    "reader": {"log", "read_device"},
}
KEY = re.compile("[0-9a-f]{16}")
OBJECT = re.compile("[a-zA-Z0-9_.-]{1,128}")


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


def configure(db, key, roles, objects, read, revoke=False):
    if not isinstance(key, str) or not KEY.fullmatch(key) or type(revoke) is not bool:
        raise ValueError
    for values in (roles, objects, read):
        if not isinstance(values, list) or len(values) > 512 or any(
                not isinstance(v, str) or not (v == "*" or OBJECT.fullmatch(v)) for v in values):
            raise ValueError
    if set(roles) - ROLES.keys() or ("assign" in roles and "media" not in roles):
        raise ValueError
    data = json.dumps(dict(roles=roles, objects=objects, read=read))
    changed = db.execute("INSERT INTO permissions(key_id,policy,revoked) VALUES (?,?,?)"
                         " ON CONFLICT(key_id) DO UPDATE SET policy=excluded.policy,revoked=excluded.revoked"
                         " WHERE permissions.revoked=0", (key, data, int(revoke))).rowcount
    if not changed:
        raise ValueError
    if revoke:
        from .store import Store
        for row in db.execute("SELECT media_id FROM media WHERE owner=?", (key,)):
            media = row["media_id"]
            db.execute("UPDATE media SET blocked=1,state='revoked' WHERE media_id=?", (media,))
            db.execute("DELETE FROM employee_sessions WHERE media_id=?", (media,))
            Store.revoke_certs_of(db, media)


if __name__ == "__main__":
    import argparse
    from .store import Store

    parser = argparse.ArgumentParser(description="Первичная регистрация главного администратора")
    parser.add_argument("database")
    parser.add_argument("key_id")
    args = parser.parse_args()
    with Store(args.database).tx() as db:
        if db.execute("SELECT 1 FROM permissions").fetchone():
            parser.error("Полномочия уже настроены")
        configure(db, args.key_id, ["chief"], ["*"], [])
