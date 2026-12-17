"""Снимки окон GTK на отдельном дисплее с временными демонстрационными данными."""
from __future__ import annotations

import os
import secrets
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

import portable_os_admin
from portable_os_admin.gui import ui
ui.select_gtk()
from gi.repository import Gdk, GLib, Gtk
from portable_os_admin.gui import preferences
from portable_os_admin.gui.app import PortableOSAdminGUI
from portable_os_admin.gui.screens import (config_properties, configs_share, config_wizard, media_properties,
    media_access, org_root_tab, password, permissions, program_editor, release_wizard, releases_tab, token)
from portable_os_admin.admin import access_actions, revocation_publish, org_root
from portable_os_admin.container import ContainerManager, MediaRecord
from portable_os_admin.config import InstallConfig
from portable_os_admin.install import BlockDevice, distribution
from portable_os_admin.install.devices import DeviceLister
sys.path.insert(0, str(Path(portable_os_admin.__file__).parent / "install/access/runtime"))
import poa_connect

def pump(delay=.12):
    until = time.monotonic() + delay
    while time.monotonic() < until:
        while Gtk.events_pending():
            Gtk.main_iteration_do(False)
        time.sleep(.005)


def capture(window, label):
    window = window if isinstance(window, Gtk.Window) else window.widget
    window.show_all()
    pump()
    size = window.get_size()
    print(label, *size, flush=True)
    pixels = Gdk.pixbuf_get_from_window(window.get_window(), 0, 0, *size)
    pixels.savev(label+".png", "png", [], [])


def modal(label, callback):
    def respond():
        for window in Gtk.Window.list_toplevels():
            if isinstance(window, Gtk.Dialog) and window.get_visible():
                capture(window, label)
                window.response(Gtk.ResponseType.CANCEL)
                return False
        return True
    GLib.timeout_add(200, respond)
    callback()
    assert Path(label+".png").is_file(), label


def employee(mode):
    poa_connect.poa_launch.ask = lambda *a, **k: dict(authorized=True, activated=True)
    window = poa_connect.ConnectWindow()
    window._theme(mode)
    window.networks.append_text("Office")
    window.networks.set_active(0)
    window.targets = [dict(id="desk", name="Офисный ПК"), dict(id="second", name="Бухгалтерия")]
    window._show_targets()
    window.rd_status.set_text("Подключение установлено")
    window.again_error.set_text("Сервер отказал в доступе. Обратитесь к администратору.")
    for page in ("wait", "wifi", "activate", "qr", "totp", "busy", "targets", "rudesktop", "again", "power_error"):
        if page == "qr":
            try:
                import gi
                gi.require_foreign("cairo")
            except ImportError:
                print("SKIP QR: требуется преобразователь PyGObject для Cairo", flush=True)
                continue
            window.qr_modules = poa_connect.poa_qr.encode("DEMO")
        window.stack.set_visible_child_name(page)
        capture(window, "employee-"+page)
    window.totp_error.set_text("Проверьте код и время на устройстве.")
    window.stack.set_visible_child_name("totp")
    capture(window, "employee-error")
    modal("employee-rdp", lambda: window._ask_password({"user": "staff"}))
    import poa_vnc
    modal("employee-vnc", lambda: poa_vnc.ask_credentials(window, "staff"))
    window.hide()


def run():
    mode, group = sys.argv[1:3]
    assert mode in ("light","dark") and group in ("admin","employee")
    with tempfile.TemporaryDirectory() as tmp:
        os.environ["XDG_CONFIG_HOME"] = tmp
        Gtk.Settings.get_default().set_property("gtk-application-prefer-dark-theme", mode == "dark")
        preferences.set_value("theme", mode)
        screen = Gdk.Display.get_default()
        screen.get_default_seat().get_pointer().warp(Gdk.Screen.get_default(), 1, 1)
        if group == "employee":
            employee(mode)
        else:
            admin(tmp)

def admin(tmp):
    # Отдельный процесс, демонстрационные данные без сети, реальных токенов и томов.
    def popup(dialog, name):
        capture(dialog, name)
        dialog.destroy()
        pump(.03)

    def tabs(window, frame, prefix):
        for i in range(len(frame.notebook.tabs())):
            frame.notebook.select(i)
            capture(window, prefix+"-"+str(i))

    info = SimpleNamespace(ulUserRetryCountLeft=10, ulAdminRetryCountLeft=10)
    token.token_tool.inventory = lambda flash: ("1234abcd", info)
    device = BlockDevice("sdb", "/dev/sdb", 31914459136, "Рутокен Flash", True, (),
                         token_serial="1234abcd", diskseq=1, mounts_known=True)
    DeviceLister.list_removable = lambda self: [device]
    DeviceLister.describe = lambda self, path: device if path == device.path else None
    target = dict(id="office", name="Рабочее место", type="rdp", host="192.0.2.3",
                  port=3389, user="staff", pin="sha256:" + "1"*64)
    access_actions.get_targets = lambda *a: [target]
    access_actions.overview = lambda *_: dict(groups=[dict(id="root", parent="", distribution="",
        allow_vm=False, effective_vm=False, effective="")], media=[], distributions=[])
    revocation_publish.query_record = lambda *a: None
    app = PortableOSAdminGUI()
    s = app._current_frame
    s.url.set("192.0.2.21")
    capture(app, "login-file")
    s._use_token()
    capture(app, "login-token")
    s._switch("create")
    capture(app, "login-create")
    popup(token.TokenDialog(s, "1234abcd", info, False), "token-personal")
    c = ContainerManager().create_in_memory("Aa1!"+secrets.token_hex(16))
    c.data.vault_version = 1
    c.remote = SimpleNamespace(login=SimpleNamespace(url="https://192.0.2.21"),
                               save=lambda *_: None, close=lambda: None)
    app.open_session(c, None)
    capture(app, "main-empty")
    c.data.revocation_server_url = "https://192.0.2.21"
    record = MediaRecord(media_id="01234567-1234abcd", name="Рутокен Flash", label="USB",
                         owner="Тестовый сотрудник", employee_id="staff", token_serial="1234abcd",
                         config_name="Офис", target_os="redos", luks_uuid="523e0993-4dac-4eee-9f72-a272ce456d34")
    c.add_media_record(record)
    cfg = InstallConfig.create_baseline("office", "redos")
    cfg.arch, cfg.release, cfg.packages = "x86_64", "8.0c", ["customer-client"]
    app.config_manager.save(c, cfg)
    for section in ("media", "configs", "releases", "recovery", "settings"):
        app.show_section(section)
        frame = app._current_frame
        if section == "settings":
            tabs(app, frame, "settings")
        else:
            capture(app, "main-"+section)
        if section == "recovery":
            popup(token.TokenDialog(frame, "1234abcd", info, True, record), "token-recovery")
    popup(permissions.PermissionsDialog(app,app), "roles")
    popup(org_root_tab.PhraseEntryDialog(app, lambda *_: None), "root-input")
    popup(org_root_tab.ConfirmDialog(app, "Проверка ключа", [("Отпечаток", "0123 4567 89ab cdef")]), "root-confirm")
    _, entry = org_root.create_reserve_root(Path(tmp)/"demo-root")
    popup(org_root_tab.PhraseDialog(app, "DEMO"*6, entry), "root-display")
    popup(releases_tab.ChoiceDialog(app, "Запуск в ВМ", "Политика", ["Запретить","Разрешить"],
                                   "Запретить", lambda *_: None), "choice")
    app.show_frame(password.PasswordFrame)
    capture(app,"password")
    app.show_section("media")
    properties = media_properties.MediaPropertiesWindow(app, app, record.media_id)
    pump()
    tabs(properties, properties, "media")
    properties.destroy()
    for kind in ("rdp","vnc","rudesktop"):
        popup(media_access.TargetDialog(app, dict(type=kind, name="Офис"), lambda *_: None,
                                        allow_openvpn=True), "target-"+kind)
    app.show_section("configs")
    conf = config_properties.ConfigPropertiesWindow(app,app,cfg.name)
    tabs(conf,conf,"config")
    conf.destroy()
    popup(configs_share.ConfigsShareWindow(app,app,cfg.name), "config-transfer")
    editor = program_editor.ProgramEditor(app,cfg,lambda *_: None)
    editor.actions = [dict(event="prepare", version="1", timeout=5, enabled=True, sha256="0"*64)]
    editor._render()
    popup(editor, "program")
    for mode in ("basic","expert"):
        app.show_frame(config_wizard.ConfigWizardFrame, config_name=cfg.name)
        w = app._current_frame
        w.expert_mode = mode == "expert"
        w._apply_step_plan()
        for i, key in enumerate(w.step_keys):
            w.step_index = i
            w._render_step()
            capture(app, mode+"-"+key)
    for branch in ("build","deploy","usb"):
        app.show_frame(release_wizard.ReleaseWizardFrame)
        w = app._current_frame
        w.source_kind = release_wizard.SOURCE_DISTRIBUTION if branch=="deploy" else release_wizard.SOURCE_IMAGE
        w.target = release_wizard.TARGET_DISTRIBUTION if branch=="build" else release_wizard.TARGET_MEDIUM
        w.image_path, w.destination = "/media/redos.iso", "/srv/images"
        w.selected_config, w.selected_config_name, w.dist_config = cfg, cfg.name, cfg
        w.metadata = distribution.DistributionMetadata.for_config(
            cfg, release=cfg.release, arch=cfg.arch, rootfs_bytes=4500000000, emulated=False)
        w.metadata.sha256 = "1"*64
        w.device_path, w._selected_device = device.path, device
        if branch == "usb":
            from dataclasses import replace
            w._selected_device = replace(device, token_serial="", model="USB")
        w._apply_step_plan()
        for i, key in enumerate(w.step_keys):
            w.step_index = i
            w._render_step()
            if branch == "deploy" and key == "device":
                from unittest.mock import patch
                with patch("portable_os_admin.rutoken.Token") as reader:
                    reader.return_value.__enter__.return_value.select.return_value.flags = 15
                    assert w._validate_step_device()
            if branch=="usb" and key=="passphrase":
                w.passphrase_var.set("ПРИМЕР")
                w.passphrase_confirm_var.set("ПРИМЕР")
            capture(app,branch+"-"+key)
    popup(token.TokenDialog(w,"1234abcd",info,True), "token-flash")
    from portable_os_admin.gui.gtk3 import dialogs
    modal("message-warning",lambda:dialogs.askyesno("Подтверждение","Продолжить?",parent=app))
    modal("message-error",lambda:dialogs.showerror("Ошибка","Сервер недоступен.",parent=app))
    modal("message-info",lambda:dialogs.showinfo("Готово","Данные сохранены.",parent=app))
    modal("input",lambda:dialogs.askstring("Имя","Название",parent=app))
    for name in ("askopenfilename","asksaveasfilename","askdirectory"):
        modal(name,lambda:getattr(dialogs,name)(parent=app,title="Выбор",initialdir=tmp))
    app.end_session()
    app.destroy()


if __name__ == "__main__":
    run()
