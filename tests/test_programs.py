import hashlib
import json
from types import SimpleNamespace

import pytest

from portable_os_admin.config.schema import InstallConfig
from portable_os_admin.install.access.runtime import poa_program as program


def profile():
    code = "raise SystemExit(0)"
    action = dict(event="prepare", version="1", enabled=True, timeout=3,
                  python=code, sha256=hashlib.sha256(code.encode()).hexdigest())
    return dict(name="office", version="1", package="office", binary="office", actions=[action])


def test_program_round_trip_and_tamper(make_employee_config):
    config = make_employee_config()
    config.packages.append("office")
    config.programs = [profile()]
    other = InstallConfig.from_dict(json.loads(json.dumps(config.to_dict())))
    assert program.validate(other.programs, other.packages) == config.programs
    with pytest.raises(ValueError):
        program.validate(other.programs, [])
    old = program.reference(other.programs[0])
    other.programs[0]["actions"][0]["python"] += "#changed"
    assert program.reference(other.programs[0]) != old
    with pytest.raises(ValueError):
        program.validate(other.programs, other.packages)


def test_program_context_and_late_result():
    target = dict(host="office.test", port=123, pin="fixed", password="forbidden")
    active = [True]

    def run(argv, **kwargs):
        assert "PrivateNetwork=yes" in argv and "DynamicUser=yes" in argv
        assert "forbidden" not in repr(argv) and kwargs["timeout"] == 6
        active[0] = False
        return SimpleNamespace(returncode=0)

    with pytest.raises(ValueError):
        program.execute(profile(), "prepare", target, lambda: active[0], lambda _: None, run)
    with pytest.raises(ValueError):
        program.execute(profile(), "prepare", target, lambda: False, lambda _: None, pytest.fail)


def test_linux_isolated_script_and_nonzero_exit():
    import os
    from pathlib import Path
    if not Path("/run/systemd/system").is_dir() or os.getuid():
        pytest.skip("нужен стенд systemd")
    candidate = profile()
    target = dict(host="office.test", port=123, pin="fixed")
    script = """import os, socket
assert os.geteuid() != 0
try:
    socket.socket()
except OSError:
    pass
else:
    raise SystemExit(2)
"""
    action = candidate["actions"][0]
    for code in (script, "raise SystemExit(3)"):
        action.update(python=code, sha256=hashlib.sha256(code.encode()).hexdigest())
        if code == script:
            program.execute(candidate, "prepare", target, lambda: True, lambda _: None)
        else:
            with pytest.raises(ValueError):
                program.execute(candidate, "prepare", target, lambda: True, lambda _: None)
