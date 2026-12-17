"""Проверка данных WTS тестовой виртуальной машины."""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

module = Path(__file__).resolve().parents[1] / "tools/stand/windows_lock.py"
spec = importlib.util.spec_from_file_location("windows_lock", module)
lock = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lock)

USER = r"PC\operator"
ACTIVE = dict(account=USER, station="RDP-Tcp#9", state=0, flags=1, session=2,
              logon="100", connected="120", disconnected="0")
LOCKED = dict(ACTIVE, station="", state=4, flags=0, disconnected="150")


def test_only_the_same_logged_in_disconnected_locked_desktop_is_accepted():
    assert lock.active([ACTIVE], USER) == ACTIVE
    assert lock.active([ACTIVE, ACTIVE], USER) is None
    assert lock.active([dict(ACTIVE, station="Console")], USER) is None
    assert lock.protected(ACTIVE, [LOCKED])
    assert not lock.protected(ACTIVE, [])
    assert not lock.protected(ACTIVE, [LOCKED, ACTIVE])


@pytest.mark.parametrize("changes", [dict(flags=1), dict(state=0), dict(flags=-1), dict(logon="110"),
                                      dict(session=7), dict(connected="125"), dict(disconnected="100"),
                                      dict(account="OTHER")])
def test_foreign_or_unconfirmed_observation_is_refused(changes):
    assert not lock.protected(ACTIVE, [{**LOCKED, **changes}])


def test_request_cannot_choose_a_different_session():
    binding = dict(employee="user", media="deadbeef", resource="office", generation=1)
    request = dict(binding, challenge="f"*32)
    assert lock.matches(request, binding)
    for changes in (dict(generation=True), dict(generation=2), dict(resource="other"), dict(challenge=""),
                    dict(media="other"), dict(employee="other"), dict(vm="other")):
        assert not lock.matches({**request, **changes}, binding)
