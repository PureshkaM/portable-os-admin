import os
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from portable_os_admin.admin import image_trial as trial
from portable_os_admin.errors import InstallError


def test_trial_allows_only_the_current_loop_and_exact_events():
    identity = (123, 123)
    trial.check_loop(SimpleNamespace(kind="loop", loop_file=identity), identity)
    for kind, file in (("disk", identity), ("loop", (123, 124)), ("loop", None)):
        with pytest.raises(InstallError):
            trial.check_loop(SimpleNamespace(kind=kind, loop_file=file), identity)
    assert trial.decode_event(b'{"event":"window"}')
    for raw in (b'{"event":"window","code":"123"}', b'{"event":"secret"}', b'{"event":[]}', b"x"*300):
        assert not trial.decode_event(raw)
    argv = trial.command("code", "vars", "usb")
    assert "-chardev" not in argv and "-vnc" not in argv and "none" == argv[argv.index("-nic")+1]


@pytest.mark.skipif(not sys.platform.startswith("linux") or not os.getenv("DISPLAY")
                    or not Path("/usr/bin/qemu-system-x86_64").exists(), reason="нужны QEMU и X11")
@pytest.mark.parametrize("debug", [False, True])
def test_real_qemu_accepts_offline_usb_and_private_channel(debug):
    code, template = trial.firmware()
    with tempfile.TemporaryDirectory() as tmp:
        variables = Path(tmp) / "vars.fd"
        shutil.copyfile(template, variables)
        image = Path(tmp) / "empty.raw"
        with image.open("wb") as stream:
            stream.truncate(16 << 20)
        reader, writer = socket.socketpair()
        with reader, writer:
            fd = writer.fileno() if debug else None
            argv = trial.command(code, variables, image, fd)
            # Только проверка инициализации устройств, процессора и GTK. Без загрузки ОС.
            argv += ["-S"]
            if os.getuid() == 0:
                import pwd
                user = pwd.getpwnam("nobody")
                for path in (tmp, variables, image):
                    os.chown(path, user.pw_uid, user.pw_gid)
                argv = ["/usr/bin/xvfb-run", "-a", *argv]
                options = dict(user=user.pw_uid, group=user.pw_gid, extra_groups=[])
            else:
                options = {}
            import signal
            with subprocess.Popen(argv, pass_fds=(fd,) if debug else (), stderr=subprocess.PIPE,
                                  start_new_session=True,
                                  cwd=tmp, **options) as proc:
                try:
                    with pytest.raises(subprocess.TimeoutExpired):
                        proc.wait(timeout=1)
                finally:
                    if proc.poll() is None:
                        os.killpg(proc.pid, signal.SIGTERM)
                    _, err = proc.communicate(timeout=5)
                    if proc.returncode not in (-15, 0, 143):
                        pytest.fail(err.decode())


def test_guest_debug_source_filters_and_closes_without_reader(tmp_path, monkeypatch):
    from portable_os_admin.install.access.runtime import poa_accessd
    service = poa_accessd.Service(dict(state=str(tmp_path/"data"), trial_debug=True))
    read, write = os.pipe()
    try:
        monkeypatch.setattr(poa_accessd.os, "open", lambda *a: os.dup(write))
        service.debug("ready")
        assert trial.decode_event(os.read(read, 256)) == trial.EVENTS["ready"]
        service.config.pop("trial_debug")
        service.debug("window")
        os.set_blocking(read, False)
        with pytest.raises(BlockingIOError):
            os.read(read, 256)
    finally:
        os.close(write)
        os.close(read)
