"""Штатное хранилище доступа на RED OS Certified."""
from pathlib import Path
import sys

import pytest

server = Path(__file__).resolve().parents[1] / "packaging/revocation-server"
sys.path.insert(0, str(server))
from poa_access.db import Database, DatabaseError, IntegrityError


@pytest.mark.parametrize("target", ["media.sqlite", ":memory:", "postgresql://admin:secret@localhost/app",
                                     "postgresql://localhost/app?password=secret", "mysql://localhost/app"])
def test_service_has_no_file_or_password_in_uri_fallback(target):
    with pytest.raises(ValueError):
        Database(target)


def test_native_postgres_binary_text_null_and_rollback(pg_schema):
    db = Database(pg_schema)
    with db.tx() as conn:
        conn.execute("CREATE TABLE sample (n BIGINT PRIMARY KEY, b BYTEA, t TEXT, v TEXT)")
        params = (2**58, bytes(range(256)), "Носитель ' ? % \\ $1", None)
        assert conn.execute("INSERT INTO sample VALUES (?,?,?,?)", params).rowcount == 1
        assert conn.execute("SELECT * FROM sample").fetchone()._values == list(params)
        with pytest.raises(ValueError):
            conn.execute("SELECT ?::text", ("invalid\0value",))
    with pytest.raises(DatabaseError):
        conn.execute("SELECT 1")
    with pytest.raises(IntegrityError):
        with db.tx() as conn:
            conn.execute("INSERT INTO sample VALUES (42,?,?,?)", (b"", "", None))
            conn.execute("INSERT INTO sample VALUES (?,?,?,?)", params)
    with db.tx() as conn:
        assert conn.execute("SELECT COUNT(*) FROM sample").fetchone()[0] == 1
        assert conn.execute("SHOW server_version_num").fetchone()[0] == "160009"
