"""Границы работы с профилем оператора RuDesktop."""
import importlib
from pathlib import Path
import sys

import pytest

RUNTIME = Path(__file__).resolve().parents[1] / "src/portable_os_admin/install/access/runtime"
sys.path.insert(0, str(RUNTIME))
rd = importlib.import_module("poa_rudesktop")


def test_operator_checks_server_before_launch(monkeypatch, tmp_path):
    monkeypatch.setattr(rd.os, "geteuid", lambda: 1000)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(rd, "command", lambda *args: "other.example.test:443")
    monkeypatch.setattr(rd.os, "execv", lambda *args: pytest.fail("unverified client launch"))
    with pytest.raises(ValueError, match="отличается"):
        rd.operator("rd.example.test:8443", "Y", "123456789")


@pytest.mark.parametrize("peer", ["", "123456789"])
def test_operator_applies_relay_and_launches_with_no_password(monkeypatch, tmp_path, peer):
    calls = []
    monkeypatch.setattr(rd.os, "geteuid", lambda: 1000)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(rd, "command", lambda *args: "rd.example.test:443")
    monkeypatch.setattr(rd, "set_option", lambda *args: calls.append(args))
    monkeypatch.setattr(rd.os, "execv", lambda *args: calls.append(args))
    rd.operator("rd.example.test:443", "N", peer)
    assert calls == [(str(tmp_path), "allow-always-relay", "N"),
                     (rd.BINARY, [rd.BINARY, "--connect", peer] if peer else [rd.BINARY])]


def test_reissuing_profile_keeps_existing_operator_data(monkeypatch, tmp_path):
    server = "rd.example.test:443"
    monkeypatch.setattr(rd, "PROFILES", tmp_path)
    monkeypatch.setattr(rd.os.path, "ismount", lambda path: True)
    configured = []
    monkeypatch.setattr(rd, "configure", lambda *args: configured.append(args))
    monkeypatch.setattr(rd, "set_option", lambda *args: None)
    dest = rd.profile_path(server)
    dest.mkdir()
    record = dest / "RuDesktop.toml"
    record.write_text("test-only state")
    rd.prepare(server, 1000, "Y")
    assert configured == [("/root", server)]
    assert record.read_text() == "test-only state"
