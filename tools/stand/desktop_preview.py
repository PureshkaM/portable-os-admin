"""Снимки настоящих окон GTK под Xvfb с тестовым ответом службы."""
import os
import sys
import tempfile
import time
from pathlib import Path

os.environ["XDG_CONFIG_HOME"] = tempfile.mkdtemp()
from portable_os_admin.gui import ui
ui.select_gtk()
from gi.repository import Gdk, Gtk
from portable_os_admin.gui import preferences
from portable_os_admin.gui.app import PortableOSAdminGUI
sys.path.insert(0, str(Path("src/portable_os_admin/install/access/runtime").resolve()))
import poa_connect

phase, mode = sys.argv[1:3]
Gtk.Settings.get_default().set_property("gtk-application-prefer-dark-theme", mode == "dark")
preferences.set_value("theme", mode)
poa_connect.poa_launch.ask = lambda *a, **k: dict(authorized=True, activated=True)


def capture(window, label):
    window.show_all()
    for _ in range(35):
        while Gtk.events_pending():
            Gtk.main_iteration_do(False)
        time.sleep(.01)
    width, height = window.get_size()
    pix = Gdk.pixbuf_get_from_window(window.get_window(), 0, 0, width, height)
    pix.savev(f"{phase}-{label}-{mode}.png", "png", [], [])


app = PortableOSAdminGUI()
capture(app.widget, "admin")
if phase.startswith("after"):
    from portable_os_admin.container import ContainerManager
    from portable_os_admin.gui.screens.program_editor import ProgramEditor
    from portable_os_admin.config.schema import InstallConfig
    import secrets
    path = Path(os.environ["XDG_CONFIG_HOME"]) / "demo.container"
    app.open_session(ContainerManager().create(path, "Aa1!" + secrets.token_hex(16)), path)
    app.show_dashboard()
    capture(app.widget, "dashboard")
    config = InstallConfig.create_default("demo", "redos")
    config.packages = ["customer-client"]
    editor = ProgramEditor(app, config, lambda: None)
    for k, v in dict(package="customer-client", binary="customer-client", name="office").items():
        editor.variables[k].set(v)
    capture(editor.widget, "program")
    editor.destroy()
app.widget.hide()
employee = poa_connect.ConnectWindow()
capture(employee, "employee")
