"""Проверка окна QEMU оператором на отдельном экране стенда, без рабочей сети."""
import os
from pathlib import Path
import pwd
import subprocess
import time

from accept_image import lab
from portable_os_admin.gui.ui import select_gtk
select_gtk()
from portable_os_admin.gui.app import PortableOSAdminGUI
from portable_os_admin.gui.screens.release_wizard import ReleaseWizardFrame, SOURCE_IMAGE, TARGET_DISTRIBUTION
from portable_os_admin.install import distribution


def run():
    assert os.getenv("DISPLAY") == ":175"
    os.environ["SUDO_UID"] = str(pwd.getpwnam("poa-kiosk-qa").pw_uid)
    os.umask(0o077)
    container = lab()
    directory = str(Path.cwd()/"release")
    meta = distribution.read_metadata(directory)
    signature = distribution.verify_distribution(directory, container.admin_secret, expected=meta)
    assert signature.status == distribution.SIGNED_BY_THIS_CONTAINER
    before = len(container.data.media_records)
    app = PortableOSAdminGUI()
    app.open_session(container, container.path)
    app.show_frame(ReleaseWizardFrame, config_name=meta.name)
    wizard = app._current_frame
    wizard.source_kind, wizard.target = SOURCE_IMAGE, TARGET_DISTRIBUTION
    wizard.destination = directory
    wizard.selected_config_name = meta.name
    wizard._apply_step_plan()
    wizard.step_index = wizard.step_keys.index("run")
    wizard._render_step()
    wizard._offer_trial(directory)
    wizard.debug_mode.set(True)
    wizard.trial_btn.invoke()
    assert wizard._running
    last = ""
    start = time.monotonic()
    stop = Path("trial.stop")
    while wizard._running:
        app.update()
        output = wizard._trial_widgets[-1].get("1.0", "end").strip()
        if output != last:
            assert wizard._release.phrase not in output
            print(output.splitlines()[-1], flush=True)
            last = output
        if Path("trial.unlock").exists():
            Path("trial.unlock").unlink()
            # Действие оператора только в окне ВМ выделенного дисплея.
            win = subprocess.check_output(["xdotool", "search", "--onlyvisible", "--name", "^QEMU"],
                                          text=True).splitlines()
            assert len(win) == 1
            subprocess.run(["xdotool", "windowfocus", "--sync", win[0]], check=True)
            subprocess.run(["xdotool", "type", "--delay", "150", "--file", "-"],
                           input=wizard._release.phrase.encode(), check=True)
            subprocess.run(["xdotool", "key", "Return"], check=True)
        if stop.exists() or time.monotonic()-start > 1800:
            stop.unlink(missing_ok=True)
            wizard._release.abort()
        time.sleep(.2)
    assert len(container.data.media_records) == before
    assert distribution.verify_distribution(directory, container.admin_secret, expected=meta) == signature
    print(wizard.message_bar.var.get(), flush=True)
    app.end_session()
    app.destroy()


if __name__ == "__main__":
    run()
