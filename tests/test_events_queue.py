"""Э20: очередь событий на носителе."""
from __future__ import annotations

import importlib.util
import pathlib
import sys

RUNTIME = pathlib.Path(__file__).resolve().parents[1] / "src/portable_os_admin/install/access/runtime"
_spec = importlib.util.spec_from_file_location("poa_events", RUNTIME / "poa_events.py")
events = importlib.util.module_from_spec(_spec)
sys.modules["poa_events"] = events
_spec.loader.exec_module(events)


def test_events_are_numbered_and_kept_until_acknowledged(tmp_path):
    queue = events.Queue(str(tmp_path))
    assert [queue.append("E01", {"slot": "A"}), queue.append("D02"), queue.append("E02")] == [1, 2, 3]
    queue.ack(2)
    assert [e["seq"] for e in queue.pending()] == [3]
    assert queue.append("X01") == 4, "номер не переиспользуется после очистки"


def test_overflow_drops_informational_first_and_keeps_a_reserve(tmp_path, monkeypatch):
    monkeypatch.setattr(events, "LIMIT_BYTES", 300)
    monkeypatch.setattr(events, "RESERVE", 300)
    queue = events.Queue(str(tmp_path))
    while queue.append("E01") is not None:
        pass
    assert queue.append("C03") is not None, "критическое должно лечь в резерв"
    assert (tmp_path / "overflow").exists()


def test_cli_writes_params(tmp_path, monkeypatch):
    monkeypatch.setattr(events, "QUEUE_DIR", str(tmp_path))
    monkeypatch.setattr(events.Queue.__init__, "__defaults__", (str(tmp_path),))
    assert events.main(["D01", "vid=1234", "pid=abcd"]) == 0
    assert events.Queue(str(tmp_path)).pending()[0]["p"] == {"vid": "1234", "pid": "abcd"}


def test_local_event_schema_discards_secrets_before_storage(tmp_path):
    queue = events.Queue(str(tmp_path))
    queue.append("W01", {"password": "do-not-store", "reason": "token=do-not-store", "generation": 2})
    assert queue.pending()[0]["p"] == {"generation": 2}
    assert "do-not-store" not in pathlib.Path(queue.path).read_text()


def test_overflow_is_bounded_and_reported_once_after_ack(tmp_path, monkeypatch):
    monkeypatch.setattr(events, "LIMIT_BYTES", 1)
    monkeypatch.setattr(events, "RESERVE", 0)
    q = events.Queue(str(tmp_path))
    assert q.append("E01") == 1
    for _ in range(20):
        assert q.append("D02") is None
    assert (tmp_path/"overflow").stat().st_size < 32
    q.ack(1)
    alert, = q.pending()
    assert alert["code"] == "E03" and alert["p"]["count"] == 20
    q.ack(alert["seq"])
    assert not q.pending()


def test_corrupt_rows_cannot_hold_up_valid_events_or_disclose_their_contents(tmp_path):
    queue = events.Queue(str(tmp_path))
    queue.append("W01", {"resource": "office"})
    with open(queue.path, "ab") as stream:
        stream.write(b'{"password":"SECRET"\xff\n[]\n{"seq":2,"code":"oops"}')
    queue.append("W02", {"resource": "office"})
    records = queue.pending()
    assert [r["code"] for r in records] == ["W01", "W02", "E07"]
    assert records[-1]["p"] == {"count": 3}
    assert "SECRET" not in repr(records)
    assert queue.pending() == records
    queue.ack(records[0]["seq"])
    assert queue.pending() == records[1:]
    queue.ack(records[-1]["seq"])
    assert queue.pending() == []


def test_disk_failure_during_repair_keeps_original_for_next_attempt(tmp_path, monkeypatch):
    import pytest
    q = events.Queue(str(tmp_path))
    q.append("W01")
    with open(q.path, "ab") as stream:
        stream.write(b"broken\n")
    original = pathlib.Path(q.path).read_bytes()
    with monkeypatch.context() as patch:
        def full(_rows):
            raise OSError("no space")
        patch.setattr(q, "_replace", full)
        with pytest.raises(OSError):
            q.pending()
    assert pathlib.Path(q.path).read_bytes() == original
    assert [r["code"] for r in q.pending()] == ["W01", "E07"]
