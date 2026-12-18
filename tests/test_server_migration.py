"""Импорт архивной SQLite в PostgreSQL из ISO и повторный импорт."""
from __future__ import annotations

import importlib.util
import json
import pathlib

from cryptography.hazmat.primitives.asymmetric import x25519

_spec = importlib.util.spec_from_file_location(
    "access_server_harness_m", pathlib.Path(__file__).with_name("test_access_server.py"))
harness = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(harness)

from poa_access import assignment, migrate  # noqa: E402  (путь добавил сервер)
from poa_access.store import Store  # noqa: E402

def test_a_working_sqlite_base_moves_to_postgresql_and_the_server_goes_on(tmp_path, pg_schema):
    import sqlite3
    target = pg_schema
    old = tmp_path / "old.sqlite"
    media = "aabb0001-12345678"
    signer = harness.ed25519.Ed25519PrivateKey.generate()
    key = x25519.X25519PrivateKey.generate()
    recipient = assignment.encode(assignment.raw_public(key.public_key()))
    bundle = assignment.create_bundle(signer, media, recipient, 1, [
        {"id": "alpha", "type": "rdp", "host": "10.0.0.5", "port": 3389,
         "pin": "sha256:" + "a" * 64}])
    with sqlite3.connect(old) as db:
        db.execute("CREATE TABLE media (media_id TEXT PRIMARY KEY, owner TEXT, state TEXT,"
                   " counter INTEGER, updated_at TEXT, group_id TEXT, assignment_key TEXT)")
        db.execute("INSERT INTO media VALUES (?,?,?,?,?,?,?)", (media, "a"*16, "ok", 1, "today", "dept", recipient))
        db.execute("CREATE TABLE groups (id TEXT PRIMARY KEY,parent TEXT,distribution TEXT,allow_vm INTEGER)")
        db.execute("INSERT INTO groups VALUES ('root',NULL,NULL,NULL),('dept','root',NULL,0)")
        db.execute("CREATE TABLE device_events (media_id TEXT, seq INTEGER, code TEXT, received INTEGER)")
        db.execute("INSERT INTO device_events VALUES (?,1,'E01',1),(?,2,'D01',2)", (media, media))
        db.execute("CREATE TABLE work_assignments (media_id TEXT PRIMARY KEY, version INTEGER, bundle TEXT)")
        db.execute("INSERT INTO work_assignments VALUES (?,1,?)", (media, json.dumps(bundle)))
        db.execute("CREATE TABLE server_log (id INTEGER PRIMARY KEY, t INTEGER, kind TEXT)")
        db.execute("INSERT INTO server_log VALUES (41,1,'activation')")
    source = old.read_bytes()
    counts = migrate.migrate(str(old), target)
    assert counts["media"] == 1 and counts["device_events"] == 2 and counts["groups"] == 2
    assert counts["work_assignments"] == 1
    # Повторный перенос ничего не удваивает.
    migrate.migrate(str(old), target)

    store = Store(target)
    with store.tx() as db:
        assert Store.media(db, media)["group_id"] == "dept"
        assert Store.media(db, media)["assignment_key"] == recipient
        migrated = db.execute("SELECT bundle FROM work_assignments WHERE media_id = ?", (media,)).fetchone()
        assert json.loads(migrated["bundle"]) == bundle
        events = db.execute("SELECT id, seq, code FROM device_events ORDER BY id").fetchall()
        assert [r["seq"] for r in events] == [1, 2]
        last = db.execute("SELECT MAX(id) FROM server_log").fetchone()[0]
        Store.log(db, "after_migration")
        assert db.execute("SELECT MAX(id) FROM server_log").fetchone()[0] == last + 1
    assert old.read_bytes() == source
    assert [r["code"] for r in events] == ["E01", "D01"]


def test_migration_does_not_replace_a_newer_revocation_or_ignore_conflicts(tmp_path, pg_schema):
    import sqlite3
    import pytest
    file = tmp_path / "old.sqlite"
    with sqlite3.connect(file) as old:
        old.execute("CREATE TABLE media (media_id TEXT, owner TEXT, state TEXT, counter INTEGER, updated_at TEXT)")
        old.execute("INSERT INTO media VALUES ('feed0001','aaaa','ok',1,'then')")
    migrate.migrate(str(file), pg_schema)
    store = Store(pg_schema)
    with store.tx() as db:
        db.execute("UPDATE media SET state='revoked', counter=2 WHERE media_id='feed0001'")
    with pytest.raises(migrate.MigrationError):
        migrate.migrate(str(file), pg_schema)
    with store.tx() as db:
        assert Store.media(db, "feed0001")["state"] == "revoked"
