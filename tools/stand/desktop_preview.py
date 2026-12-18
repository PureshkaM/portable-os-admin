"""Снимки GTK в изолированном сеансе X11 с тестовым ответом службы."""
import os
import sys
import tempfile
import portable_os_admin
import time
from pathlib import Path

temporary = tempfile.TemporaryDirectory()
os.environ["XDG_CONFIG_HOME"] = temporary.name
from portable_os_admin.gui import ui
ui.select_gtk()
from gi.repository import Gdk, Gtk
from portable_os_admin.gui import preferences
from portable_os_admin.gui.app import PortableOSAdminGUI
sys.path.insert(0, str(Path(portable_os_admin.__file__).parent / "install/access/runtime"))
import poa_connect

phase, mode = sys.argv[1:3]
Gtk.Settings.get_default().set_property("gtk-application-prefer-dark-theme", mode == "dark")
preferences.set_value("theme", mode)
poa_connect.poa_launch.ask = lambda *a, **k: dict(authorized=True, activated=True)


def capture(window, label):
    window.show_all()
    # На выделенном экране при первом запуске указатель стоит поверх кнопки.
    # Увести его к краю, чтобы отдельное окно подсказки не перекрывало снимок.
    display = Gdk.Display.get_default()
    monitor = display.get_monitor(0).get_geometry()
    display.get_default_seat().get_pointer().warp(Gdk.Screen.get_default(), monitor.width-2, monitor.height-2)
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
    from types import SimpleNamespace
    from portable_os_admin.container import ContainerManager
    from portable_os_admin.gui.screens.program_editor import ProgramEditor
    from portable_os_admin.config.schema import InstallConfig
    import secrets
    app._current_frame.url.set("192.0.2.21")
    app._current_frame.path_var.set("/media/key/admin.pem")
    capture(app.widget, "password")
    app._current_frame.create_btn.invoke()
    capture(app.widget, "new")
    container = ContainerManager().create_in_memory("Aa1!" + secrets.token_hex(16))
    container.data.vault_version = 1
    container.remote = SimpleNamespace(login=SimpleNamespace(url="https://192.0.2.21"),
                                       save=lambda *_: None, close=lambda: None)
    app.open_session(container, None)
    app.show_dashboard()
    capture(app.widget, "dashboard")
    app.show_section("settings")
    capture(app.widget, "settings")
    from portable_os_admin.gui.screens.permissions import PermissionsDialog
    rights = PermissionsDialog(app._current_frame, app)
    capture(rights.widget, "permissions")
    rights.destroy()
    assert app._shell.close_btn.widget.get_tooltip_text()
    app._shell.theme_btn.invoke()
    assert preferences.get("theme") != mode
    app._shell.theme_btn.invoke()
    assert preferences.get("theme") == mode
    app.show_section("releases")
    app.show_section("recovery")
    capture(app.widget, "recovery")
    app.show_section("configs")
    from portable_os_admin.gui.screens.config_wizard import ConfigWizardFrame
    app.show_frame(ConfigWizardFrame)
    wizard = app._current_frame
    wizard.step_index = wizard.step_keys.index("disk")
    wizard._render_step()
    assert not wizard.token_boot_var.get()
    capture(app.widget, "profile")
    from portable_os_admin.gui.screens.release_wizard import ReleaseWizardFrame
    app.show_frame(ReleaseWizardFrame)
    capture(app.widget, "wizard")
    from portable_os_admin.gui.screens.release_wizard import SOURCE_IMAGE, TARGET_DISTRIBUTION
    wizard = app._current_frame
    wizard.source_kind, wizard.target = SOURCE_IMAGE, TARGET_DISTRIBUTION
    wizard.selected_config = InstallConfig.create_default("demo", "redos")
    wizard.extra_packages = ["client.rpm"]
    wizard._apply_step_plan()
    wizard.step_index = 2
    wizard._render_step()
    capture(app.widget, "inventory")
    app.show_dashboard()
    config = InstallConfig.create_default("demo", "redos")
    config.packages = ["customer-client"]
    editor = ProgramEditor(app, config, lambda: None)
    for k, v in dict(package="customer-client", binary="customer-client", name="office").items():
        editor.variables[k].set(v)
    import hashlib
    editor.actions = [dict(event="prepare", version="1", timeout=5, enabled=True,
                           sha256=hashlib.sha256(b"pass").hexdigest(), python="pass")]
    editor._render()
    editor.items.selection_set(0)
    assert editor.step_buttons[0].cget("text") == "Отключить"
    capture(editor.widget, "program")
    editor.destroy()
app.widget.hide()
employee = poa_connect.ConnectWindow()
capture(employee, "employee")
assert not employee.exit_button.get_sensitive()
poa_connect.poa_launch.ask = lambda *a, **k: dict(authorized=False)
employee.stack.set_visible_child_name("wait")
employee._poll()
capture(employee, "wait")
assert employee.stack.get_visible_child_name() == "wait"
assert employee.wait_label.get_text() == "Ожидаем ответ сервера"
poa_connect.poa_launch.ask = lambda *a, **k: dict(authorized=True, activated=True, authenticated=True)
employee.targets = [dict(id="office", name="Офисный ПК")]
employee._show_targets()
assert employee.exit_button.get_sensitive()
capture(employee, "targets")
poa_connect.poa_launch.ask = lambda *a, **k: dict(authorized=True, activated=True, local=True, confirmed=True)
employee.exit_button.clicked()
capture(employee, "logout")
assert employee.totp_error.get_style_context().has_class("access-success")
employee._session_over("Сервер отказал в доступе. Обратитесь к администратору.", authenticated=False)
assert employee.again_button.get_label() == "Ко входу"
capture(employee, "revoked")
initial = employee.dark
employee.theme_button.clicked()
employee.stack.set_visible_child_name("wifi")
assert employee.dark != initial
assert employee.exit_button.get_tooltip_text()
assert "tkinter" not in sys.modules
app.end_session()
temporary.cleanup()
