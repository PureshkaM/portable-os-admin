"""На каждый тест выделяется отдельная схема в тестовой PostgreSQL."""
from __future__ import annotations

import os
import secrets


def temporary_schema():
    from poa_access.db import Database
    url = os.getenv("POA_TEST_PG")
    if not url:
        import pytest
        pytest.skip("нужна изолированная PostgreSQL из ISO РЕД ОС (POA_TEST_PG)")
    name = "test_" + secrets.token_hex(12)
    owner = Database(url)
    with owner.connect() as conn:
        conn.execute(f"CREATE SCHEMA {name}")

    def drop():
        with owner.connect() as conn:
            conn.execute(f"DROP SCHEMA {name} CASCADE")

    return url + ("&" if "?" in url else "?") + f"options=-csearch_path%3D{name}", drop
