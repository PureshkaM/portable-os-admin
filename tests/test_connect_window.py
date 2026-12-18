"""Окно «Подключение» и запуск клиентов (Э8)."""
from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import socket
import sys
import threading

import pytest

RUNTIME = pathlib.Path(__file__).resolve().parents[1] / "src/portable_os_admin/install/access/runtime"
sys.path.insert(0, str(RUNTIME))


def _load(name):
    spec = importlib.util.spec_from_file_location(name, RUNTIME / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


launch = _load("poa_launch")
RDP = {"id": "ws1", "type": "rdp", "host": "10.0.0.5", "port": 3389, "user": "ivanov",
       "domain": "CORP", "pin": "sha256:" + "ab" * 32, "smartcard": False}


def test_rdp_password_goes_through_stdin_not_argv():
    argv, needs_password = launch.client_command(RDP)
    assert needs_password and "/from-stdin" in argv
    assert "/floatbar" in argv
    assert not any("/p:" in a for a in argv)
    assert "/f" in argv and "/sec:nla" in argv and "/d:CORP" in argv
    assert f"/cert:deny,fingerprint:sha256:{'ab' * 32}" in argv
    assert not any(a.startswith(("/drive", "/usb", "+drives")) for a in argv)
    assert "/smartcard" not in argv
    assert "/smartcard" in launch.client_command({**RDP, "smartcard": True})[0]


def test_rdp_without_domain_still_passes_an_empty_one_and_tls_is_per_target():
    """Без /d: FreeRDP спрашивает домен первым, и пароль из stdin уходит в
    него (живая загрузка 02.10.2026). TLS -- только если цель так помечена."""
    argv, _ = launch.client_command({**RDP, "domain": ""})
    assert "/d:" in argv
    tls, _ = launch.client_command({**RDP, "security": "tls"})
    assert "/sec:tls" in tls and "/sec:nla" not in tls


def test_graphical_client_opens_and_text_target_is_rejected():
    argv, needs_password = launch.client_command({**RDP, "type": "vnc", "port": 5900})
    assert argv[1].endswith("poa_vnc.py") and not needs_password
    with pytest.raises(ValueError, match="тип цели"):
        launch.client_command({**RDP, "type": "ssh", "port": 22})


def test_messages_are_human():
    assert "Неверный код" in launch.explain({"error": "totp"})
    assert "Возможна атака" in launch.explain({"error": "tls_pin"})
    assert "Нет связи" in launch.explain({"error": "network: timed out"})
    assert launch.reachability_text("silent").startswith("Рабочее место не отвечает")


def _fake_service(path: str, answers: dict) -> None:
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(path)
    listener.listen(8)

    def loop():
        while True:
            conn, _ = listener.accept()
            with conn:
                request = json.loads(conn.makefile("rb").readline())
                conn.sendall(json.dumps(answers.get(request["cmd"], {})).encode() + b"\n")
    threading.Thread(target=loop, daemon=True).start()


@pytest.fixture
def connect_module(monkeypatch):
    connect = _load("poa_connect")
    # Тесты уничтожают окно без запуска основного цикла GTK.
    monkeypatch.setattr(connect.Gtk, "main_quit", lambda *_args: None)
    return connect


@pytest.mark.skipif(not os.environ.get("DISPLAY"), reason="нужен экран (xvfb-run)")
@pytest.mark.parametrize("status,page", [
    ({"authorized": False}, "wait"),
    ({"authorized": True, "activated": False}, "activate"),
    ({"authorized": True, "activated": True}, "totp"),
])
def test_window_picks_the_page_from_the_service_state(tmp_path, monkeypatch, status, page, connect_module):
    path = str(tmp_path / "s.sock")
    _fake_service(path, {"status": status})
    monkeypatch.setattr(launch, "SOCKET", path)
    monkeypatch.setattr(launch.ask, "__defaults__", (path, 120.0))
    window = connect_module.ConnectWindow()
    assert window.stack.get_visible_child_name() == page
    window.destroy()


@pytest.mark.skipif(not os.environ.get("DISPLAY"), reason="нужен экран (xvfb-run)")
def test_rdp_password_dialog_shows_how_to_lock_before_disconnect(monkeypatch, connect_module):
    monkeypatch.setattr(launch, "ask", lambda request, timeout=5: {
        "authorized": True, "activated": True,
    })
    window = connect_module.ConnectWindow()
    labels = []

    def cancel_dialog(dialog):
        labels.extend(
            child.get_text() for child in dialog.get_content_area().get_children()
            if isinstance(child, connect_module.Gtk.Label) and child.get_visible()
        )
        return connect_module.Gtk.ResponseType.CANCEL

    monkeypatch.setattr(connect_module.Gtk.Dialog, "run", cancel_dialog)
    try:
        assert window._ask_password(RDP) is None
        assert ("Перед отключением заблокируйте сеанс средствами удалённой системы. "
                "Когда появится экран разблокировки, нажмите × на верхней панели FreeRDP.") in labels
    finally:
        window.destroy()


@pytest.mark.skipif(not os.environ.get("DISPLAY"), reason="нужен экран (xvfb-run)")
def test_window_reports_disconnection_and_unconfirmed_remote_lock(monkeypatch, connect_module):
    monkeypatch.setattr(launch, "ask", lambda request, timeout=5: {
        "authorized": True, "activated": True,
    })
    window = connect_module.ConnectWindow()
    try:
        window._session_over()
        assert window.stack.get_visible_child_name() == "again"
        assert window.again_title.get_text() == "Подключение завершено."
        assert window.again_error.get_text() == "Блокировка удалённого рабочего места не подтверждена."
    finally:
        window.destroy()


# Строки сняты с FreeRDP 3 против xrdp стенда 03.10.2026.
FINGERPRINT_CHANGED = [
    "[13:38:30:953] [2757180:002a123f] [ERROR][com.freerdp.crypto] - [tls_print_new_certificate_warn]: "
    "Host key verification failed.",
    "[13:38:30:953] [2757180:002a123f] [ERROR][com.freerdp.core] - [transport_default_connect_tls]: "
    "ERRCONNECT_TLS_CONNECT_FAILED [0x00020008]",
]
NLA_REFUSED = [
    "[13:38:30:982] [2757212:002a1260] [ERROR][com.freerdp.core] - [rdp_client_connect]: "
    "ERRCONNECT_SECURITY_NEGO_CONNECT_FAILED [0x0002000C]",
]
NO_ANSWER = [
    "[13:38:46:221] [2757327:002a12d3] [ERROR][com.freerdp.core] - [freerdp_tcp_default_connect]: "
    "ERRCONNECT_CONNECT_FAILED [0x00020006]",
]


def test_rdp_failures_are_explained_in_words():
    assert "подмена" in launch.session_error("rdp", 143, FINGERPRINT_CHANGED)
    assert "NLA или TLS" in launch.session_error("rdp", 133, NLA_REFUSED)
    assert "не отвечает" in launch.session_error("rdp", 141, NO_ANSWER)
    unknown = ["[x] [y] [ERROR][com.freerdp.core] - [f]: something odd happened"]
    assert launch.session_error("rdp", 200, unknown) == "Подключение не удалось: [f]: something odd happened"


def test_a_normal_end_of_session_is_not_an_error():
    # Ниже 128 -- отключение, выход из системы или простой клиента.
    assert launch.session_error("rdp", 0, NO_ANSWER) == ""
    assert launch.session_error("rdp", 12, []) == ""


def test_systemd_start_failure_is_not_reported_as_a_normal_rdp_disconnect():
    output = ["Failed to start transient service unit: Connection reset by peer"]
    assert launch.session_error("rdp", 1, output) == "Локальная служба не смогла запустить клиент RDP."
    assert launch.session_error("rdp", 0, output) == ""


def test_own_wrappers_name_the_reason_themselves():
    """Обёртка VNC пишет причину строкой POA-ERROR -- окно показывает её как есть."""
    output = ["(poa_vnc.py): Gtk-WARNING: …", "POA-ERROR: Неверный пользователь или пароль."]
    assert launch.session_error("vnc", 2, output) == "Неверный пользователь или пароль."
    assert launch.session_error("vnc", 0, ["обычный вывод"]) == ""


def test_gvalue_arrays_are_read_without_iteration():
    """PyGObject в Debian 13 не итерирует GValueArray из gtk-vnc."""
    vnc_source = (RUNTIME / "poa_vnc.py").read_text(encoding="utf-8")
    namespace = {}
    start = vnc_source.index("def items(array)")
    exec(vnc_source[start:vnc_source.index("\n\n\n", start)], namespace)

    class ValueArray:
        n_values = 2

        def __iter__(self):
            raise TypeError("'ValueArray' object is not iterable")

        def get_nth(self, i):
            return [19, 262][i]

    assert namespace["items"](ValueArray()) == [19, 262]
    assert namespace["items"]([1, 2]) == [1, 2]


def test_rudesktop_launches_only_the_fixed_graphical_command():
    for peer, argv in [("", ["/usr/bin/rudesktop"]), ("234567891", ["/usr/bin/rudesktop", "--connect", "234567891"])]:
        assert launch.client_command({"type": "rudesktop", "peer_id": peer}) == (argv, False)
    with pytest.raises(ValueError):
        launch.client_command({"type": "rudesktop", "peer_id": "--file-transfer"})


@pytest.mark.skipif(not os.environ.get("DISPLAY"), reason="нужен экран (xvfb-run)")
def test_rudesktop_disconnect_returns_to_catalog(monkeypatch, connect_module):
    monkeypatch.setattr(launch, "ask", lambda request, timeout=5: {"authorized": True, "activated": True})
    window = connect_module.ConnectWindow()
    calls = []

    def respond(request, done):
        calls.append(request["cmd"])
        done({"authenticated": True})

    monkeypatch.setattr(window, "_background", respond)
    monkeypatch.setattr(window, "_refresh_targets", lambda: calls.append("catalog"))
    try:
        window.working = True
        window._disconnect_rudesktop()
        assert calls == ["disconnect", "catalog"] and not window.working
    finally:
        window.destroy()


@pytest.mark.skipif(not os.environ.get("DISPLAY"), reason="нужен X11")
def test_employee_theme_survives_page_switch_and_keeps_code(monkeypatch, connect_module):
    monkeypatch.setattr(launch, "ask", lambda *a, **k: dict(authorized=True, activated=True))
    window = connect_module.ConnectWindow()
    try:
        initial = window.dark
        window.totp_entry.set_text("123")
        window.theme_button.clicked()
        assert window.dark != initial and window.totp_entry.get_text() == "123"
        window.stack.set_visible_child_name("wifi")
        window.stack.set_visible_child_name("totp")
        assert window.dark != initial and window.theme_button.get_tooltip_text()
        assert not window.exit_button.get_style_context().has_class("destructive-action")
        assert window.power_button.get_style_context().has_class("destructive-action")
        assert window.exit_button.get_label() == "Завершить сеанс"
        assert window.power_button.get_label() == "Завершить работу"
        assert window.exit_button.get_tooltip_text()
    finally:
        window.destroy()


@pytest.mark.skipif(not os.environ.get("DISPLAY"), reason="нужен X11")
def test_resource_lock_confirmation_is_distinct_from_disconnection(monkeypatch, connect_module):
    monkeypatch.setattr(launch, "ask", lambda *a, **k: {"authorized": True, "activated": True})
    window = connect_module.ConnectWindow()
    try:
        window._session_over(lock="confirmed")
        assert window.again_error.get_text() == "Блокировка подтверждена ресурсом."
        window._session_over(lock="unsupported")
        assert "не подтверждена" in window.again_error.get_text()
    finally:
        window.destroy()


@pytest.mark.skipif(not os.environ.get("DISPLAY"), reason="нужен X11")
def test_connection_actions_fit_the_actual_display(monkeypatch, connect_module):
    monkeypatch.setattr(launch, "ask", lambda *a, **k: dict(authorized=False, portal="offline"))
    window = connect_module.ConnectWindow()
    try:
        display = connect_module.Gdk.Display.get_default()
        screen = (display.get_primary_monitor() or display.get_monitor(0)).get_geometry()
        for page in ("wait", "wifi", "totp", "activate", "qr", "targets"):
            window.stack.set_visible_child_name(page)
            window.show_all()
            while connect_module.Gtk.events_pending():
                connect_module.Gtk.main_iteration_do(False)
            width, height = window.get_size()
            assert width <= screen.width and height <= screen.height, (page, width, height, screen)
            assert window.controls.get_allocation().y + window.controls.get_allocated_height() <= screen.height
            if page == "qr":
                done = window.stack.get_visible_child().get_children()[-1]
                pos = done.translate_coordinates(window, 0, done.get_allocated_height())
                assert pos is not None and pos[1] <= window.controls.get_allocation().y
    finally:
        window.destroy()


@pytest.mark.skipif(not os.environ.get("DISPLAY"), reason="нужен X11")
@pytest.mark.parametrize("local,rc", [(True, 0), (False, 0), (True, 1)])
def test_end_session_never_powers_off_and_shutdown_waits_for_local_ack(monkeypatch, connect_module, local, rc):
    import subprocess
    monkeypatch.setattr(launch, "ask", lambda *a, **k: dict(authorized=True, activated=True))
    window = connect_module.ConnectWindow()
    commands, calls = [], []

    def run(argv, **kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, rc)

    def complete(request, done):
        commands.append(request)
        done(dict(local=local, confirmed=local))

    monkeypatch.setattr(connect_module.subprocess, "run", run)
    monkeypatch.setattr(window, "_background", complete)
    try:
        assert not window.exit_button.get_sensitive()
        window._show_targets()
        assert window.exit_button.get_sensitive()
        window.exit_button.clicked()
        assert window.stack.get_visible_child_name() == "totp"
        assert not calls and not window.exit_button.get_sensitive()
        style = window.totp_error.get_style_context()
        assert style.has_class("access-success") == local
        assert style.has_class("access-error") != local
        window._login_message("Ошибка входа")
        assert style.has_class("access-error") and not style.has_class("access-success")
        window.power_button.clicked()
        assert commands == [{"cmd": "logout"}] * 2
        assert calls == ([["/usr/bin/systemctl", "poweroff"]] if local else [])
        assert window.stack.get_visible_child_name() == ("busy" if local and not rc else "power_error")
    finally:
        window.destroy()


@pytest.mark.skipif(not os.environ.get("DISPLAY"), reason="нужен X11")
def test_centered_employee_cards_and_codes(monkeypatch, connect_module):
    monkeypatch.setattr(launch, "ask", lambda *a, **k: dict(authorized=False))
    window = connect_module.ConnectWindow()
    Gtk = connect_module.Gtk
    try:
        assert window.wait_label.get_text() == "Ожидаем ответ сервера"
        for page in ("wait", "targets", "wifi", "activate", "qr", "totp", "busy", "rudesktop", "again", "power_error"):
            card = window.stack.get_child_by_name(page)
            labels = [child for child in card.get_children() if isinstance(child, Gtk.Label)]
            assert labels
            for label in labels:
                assert label.get_xalign() == .5, (page, label.get_text())
                assert label.get_justify() == Gtk.Justification.CENTER
        assert window.qr_area.get_halign() == Gtk.Align.CENTER
        assert window.totp_entry.get_alignment() == window.code_entry.get_alignment() == .5
    finally:
        window.destroy()


@pytest.mark.skipif(not os.environ.get("DISPLAY"), reason="нужен X11")
def test_visible_catalog_refreshes_and_removes_last_button(monkeypatch, connect_module):
    answer = dict(authorized=True, activated=True, authenticated=True, targets=[dict(id="desk", name="Офис")])
    monkeypatch.setattr(launch, "ask", lambda *a, **k: dict(answer))
    monkeypatch.setattr(connect_module.subprocess, "check_output", lambda *a, **kw: b"0")
    window = connect_module.ConnectWindow()
    try:
        assert window.targets_box.get_children()
        answer["targets"] = []
        window._poll_update()
        assert window.stack.get_visible_child_name() == "targets"
        assert not window.targets_box.get_children()
        assert "Нет назначенных" in window.targets_error.get_text()
        answer.update(authenticated=False, reason="session_expired")
        window._poll_update()
        assert window.stack.get_visible_child_name() == "totp"
    finally:
        window.destroy()


@pytest.mark.skipif(not os.environ.get("DISPLAY"), reason="нужен экран (xvfb-run)")
def test_forced_disconnect_returns_to_login_without_requesting_a_stale_catalog(monkeypatch, connect_module):
    status = dict(authorized=True, activated=True, authenticated=False, reason="forbidden", working=False)
    monkeypatch.setattr(launch, "ask", lambda *a, **k: status)
    window = connect_module.ConnectWindow()
    try:
        window.working = True
        window.targets = [dict(id="former")]
        window._poll_update()
        assert window.again_title.get_text() == "Сеанс завершён"
        assert window.again_button.get_label() == "Ко входу"
        assert not window.targets and not window.exit_button.get_sensitive()
        assert "не подтверждена" in window.again_error.get_text()
        window.again_button.clicked()
        assert window.stack.get_visible_child_name() == "totp"
        window._session_over(lock="confirmed", authenticated=True)
        assert window.again_button.get_label() == "К рабочим местам"
        window._poll_update()
        assert window.again_button.get_label() == "Ко входу"
    finally:
        window.destroy()
