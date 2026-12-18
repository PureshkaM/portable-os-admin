#!/usr/bin/env python3
"""Окно «Подключение» (LIVE-2.0, этап Э8): от сети до сеанса на весь экран.

Сценарий согласован 01.10.2026:
1. нет сети -- окно ждёт; сеть выбирается значком в панели;
2. сервер ответил подписанным «ok» (`/run/poa/authorized`) -- появляется поле
   кода; при первом запуске -- активация (код от администратора, затем QR);
3. код TOTP открывает каталог;
4. выбор одного места, проверка допуска и подключение VPN;
5. сеанс на весь экран; после него -- «Подключиться снова» без нового кода,
   пока жив доступ.

Окно не знает ни ключей, ни протокола: всё через `poa-accessd` (`poa_launch`).
"""
from __future__ import annotations

import os
import subprocess
import sys
import threading
import time

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import poa_launch  # noqa: E402
import poa_qr  # noqa: E402
import poa_palette  # noqa: E402

POLL_SECONDS = 2


class ConnectWindow(Gtk.Window):
    def __init__(self) -> None:
        super().__init__(title="Подключение к рабочему месту")
        display = Gdk.Display.get_default()
        monitor = display.get_primary_monitor() or display.get_monitor(0)
        bounds = monitor.get_geometry()
        self.compact = bounds.width < 850 or bounds.height < 580
        self.set_decorated(False)
        self.move(bounds.x, bounds.y)
        self.set_default_size(bounds.width, bounds.height)
        self.fullscreen()
        self.stack = Gtk.Stack()
        self.stack.set_homogeneous(False)
        if self.compact:
            self.get_style_context().add_class("compact")
        # Строка об обновлении системы (Э9) -- над любым экраном окна.
        self.update_label = Gtk.Label(xalign=.5, justify=Gtk.Justification.CENTER, wrap=True, margin=12)
        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        outer.pack_start(self.update_label, False, False, 0)
        viewport = Gtk.ScrolledWindow()
        viewport.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        viewport.add(self.stack)
        outer.pack_start(viewport, True, True, 0)
        self.controls = Gtk.Box(spacing=12 if self.compact else 20)
        self.tools = Gtk.Box(spacing=10 if self.compact else 14)
        self.session_actions = Gtk.Box(spacing=14 if self.compact else 20)
        self.controls.pack_start(self.tools, False, False, 0)
        self.controls.pack_end(self.session_actions, False, False, 0)
        self.controls.get_style_context().add_class("access-footer")
        self.theme_provider = Gtk.CssProvider()
        Gtk.StyleContext.add_provider_for_screen(Gdk.Screen.get_default(), self.theme_provider,
                                                  Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        self.theme_button = Gtk.Button()
        self.tools.pack_end(self.theme_button, False, False, 0)
        self._theme(poa_palette.system_mode(Gtk.Settings.get_default()))
        self.theme_button.connect("clicked", lambda *_: self._theme("light" if self.dark else "dark"))
        self.exit_button = Gtk.Button(label="Завершить сеанс")
        poa_palette.action_icon(self.exit_button)
        self.exit_button.set_tooltip_text("Закрыть доступ и вернуться ко входу. Компьютер останется включён.")
        self.exit_button.set_sensitive(False)
        self.exit_button.connect("clicked", self._logout)
        self.session_actions.pack_start(self.exit_button, False, False, 0)
        self.power_button = Gtk.Button(label="Завершить работу")
        self.power_button.get_style_context().add_class("destructive-action")
        poa_palette.action_icon(self.power_button)
        self.power_button.set_tooltip_text("Завершить сеанс и выключить компьютер")
        self.power_button.connect("clicked", self._power)
        self.session_actions.pack_end(self.power_button, False, False, 0)
        outer.pack_end(self.controls, False, False, 0)
        self.add(outer)
        self.generation = None
        self.working = False
        self.awaiting_logout = False
        self.targets: list[dict] = []
        self.qr_modules = None
        self.connect("delete-event", self._close_window)
        self.connect("destroy", Gtk.main_quit)
        self._build()
        self.controls.show_all()
        # При крупном шрифте обе группы должны оставаться видимыми целиком.
        needed = sum(group.get_preferred_width()[1] for group in (self.tools, self.session_actions))
        if needed + (24 if self.compact else 56) > bounds.width:
            self.controls.set_orientation(Gtk.Orientation.VERTICAL)
            self.tools.set_halign(Gtk.Align.CENTER)
            self.session_actions.set_halign(Gtk.Align.CENTER)
        # Gtk.Stack не переключается на страницу, чьё содержимое ещё не
        # показано, а первый опрос идёт до show_all() окна: без этой строки
        # окно открывалось пустым (найдено тестом под Xvfb 01.10.2026).
        self.stack.show_all()
        self.stack.set_visible_child_name("wait")
        GLib.timeout_add_seconds(POLL_SECONDS, self._poll)
        GLib.timeout_add_seconds(POLL_SECONDS, self._poll_update)
        self._poll()

    # -- экраны -------------------------------------------------------------
    def _theme(self, mode):
        self.dark = mode == "dark"
        self.theme_button.set_tooltip_text("Сменить оформление без отключения")
        self.theme_button.set_label("Светлая тема" if self.dark else "Тёмная тема")
        poa_palette.action_icon(self.theme_button)
        self.theme_provider.load_from_data(poa_palette.css(poa_palette.colours(mode)).encode())

    def _page(self, name: str, *widgets) -> None:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12 if self.compact else 16,
                      margin=8 if self.compact else 32,
                      halign=Gtk.Align.CENTER, valign=Gtk.Align.CENTER)
        box.set_size_request(400 if self.compact else 460, -1)
        box.get_style_context().add_class("access-card")
        if name == "totp":
            caption = self._label("Подключение к рабочему месту")
            caption.get_style_context().add_class("access-caption")
            box.pack_start(caption, False, False, 0)
        for widget in widgets:
            box.pack_start(widget, False, False, 0)
        self.stack.add_named(box, name)

    def _label(self, text: str = "", big: bool = False, *, centered: bool = True) -> Gtk.Label:
        label = Gtk.Label(label=text, wrap=True, xalign=.5 if centered else 0,
                          justify=Gtk.Justification.CENTER if centered else Gtk.Justification.LEFT)
        if big:
            label.get_style_context().add_class("access-heading")
        return label

    def _build(self) -> None:
        self.wait_label = self._label("Ожидаем ответ сервера", big=True)
        for text, action in (("Wi-Fi", self._wifi), ("РУ / EN", self._layout)):
            button = Gtk.Button(label=text)
            button.set_tooltip_text("Выбрать беспроводную сеть" if text == "Wi-Fi" else "Сменить раскладку клавиатуры")
            button.connect("clicked", action)
            self.tools.pack_start(button, False, False, 0)
        self.networks = Gtk.ComboBoxText()
        self.wifi_key = Gtk.Entry(placeholder_text="Пароль Wi-Fi", visibility=False)
        self.wifi_error = self._label()
        join = Gtk.Button(label="Подключиться")
        join.connect("clicked", self._join)
        cancel = Gtk.Button(label="Отмена")
        cancel.connect("clicked", self._cancel_wifi)
        self._page("wifi", self._label("Подключитесь к сети", True), self.networks,
                   self.wifi_key, self.wifi_error, join, cancel)
        # Только когда проба нашла портал (Э14): гостиничная или аэропортовая
        # сеть пускает в интернет после своей страницы входа.
        self.portal_button = Gtk.Button(label="Войти в сеть")
        self.portal_button.connect("clicked", lambda *_: self._open_portal())
        self.portal_button.set_no_show_all(True)
        self._page("wait", self.wait_label, self.portal_button)
        self._page("power_error", self._label("Выключение не подтверждено. Повторите попытку."))

        self.code_entry = Gtk.Entry(placeholder_text="XXXXX-XXXXX")
        self.code_entry.set_alignment(.5)
        self.code_entry.connect("activate", self._on_activate)
        activate_button = Gtk.Button(label="Активировать")
        activate_button.connect("clicked", self._on_activate)
        self.activate_error = self._label()
        self._page("activate", self._label("Код активации от администратора", big=True),
                   self.code_entry, activate_button, self.activate_error)

        self.qr_area = Gtk.DrawingArea()
        size = 195 if self.compact else 260
        self.qr_area.set_size_request(size, size)
        self.qr_area.set_halign(Gtk.Align.CENTER)
        self.qr_area.connect("draw", self._draw_qr)
        qr_done = Gtk.Button(label="Отсканировал")
        qr_done.connect("clicked", lambda *_: self.stack.set_visible_child_name("totp"))
        self._page("qr", self._label("Отсканируйте QR-код. Он показывается один раз.", big=True),
                   self.qr_area, qr_done)

        self.totp_entry = Gtk.Entry(placeholder_text="123456", max_length=6)
        self.totp_entry.set_alignment(.5)
        self.totp_entry.connect("activate", self._on_login)
        login_button = Gtk.Button(label="Войти")
        login_button.get_style_context().add_class("suggested-action")
        activate_button.get_style_context().add_class("suggested-action")
        login_button.connect("clicked", self._on_login)
        self.totp_error = self._label()
        self.totp_error.get_style_context().add_class("access-error")
        self.activate_error.get_style_context().add_class("access-error")
        replace = Gtk.Button(label="Сменить аутентификатор")
        replace.connect("clicked", lambda *_: self.stack.set_visible_child_name("activate"))
        self._page("totp", self._label("Код из приложения-аутентификатора", big=True),
                   self.totp_entry, login_button, replace, self.totp_error)

        self.busy_label = self._label("Получаем доступ…", big=True)
        spinner = Gtk.Spinner(active=True)
        self._page("busy", self.busy_label, spinner)

        self.targets_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        self.targets_error = self._label()
        # Место могли включить позже, чем пользователь вошёл: перепроверка
        # без нового TOTP, пока жив доступ к VPN.
        recheck = Gtk.Button(label="Обновить список")
        recheck.connect("clicked", lambda *_: self._refresh_targets())
        self._page("targets", self._label("Рабочее место", big=True), self.targets_box,
                   self.targets_error, recheck)

        finish = Gtk.Button(label="Отключиться")
        finish.connect("clicked", self._disconnect_rudesktop)
        self.rd_status = self._label()
        self._page("rudesktop", self._label("Работа в RuDesktop", big=True), self.rd_status, finish)

        self.again_button = again = Gtk.Button(label="К рабочим местам")
        self.can_return = True
        again.connect("clicked", self._return_from_work)
        self.again_title = self._label("Подключение завершено.", big=True)
        self.again_error = self._label()
        self._page("again", self.again_title, self.again_error, again)
        for button, tip in (
            (join, "Подключиться к выбранной сети"), (cancel, "Вернуться к подключению"),
            (self.portal_button, "Пройти авторизацию в этой сети"),
            (activate_button, "Проверить код, полученный от администратора"),
            (qr_done, "Перейти к вводу одноразового кода"), (login_button, "Получить список рабочих мест"),
            (replace, "Привязать новый аутентификатор"), (recheck, "Запросить актуальные назначения"),
            (finish, "Закрыть соединения RuDesktop и вернуться к списку"),
            (again, "Проверить доступные рабочие места"),
        ):
            button.set_tooltip_text(tip)

    # -- опрос службы ---------------------------------------------------------
    def _poll(self) -> bool:
        current = self.stack.get_visible_child_name()
        if current not in (None, "wait"):
            return True
        status = poa_launch.ask({"cmd": "status"}, timeout=5)
        if status.get("error"):
            self.wait_label.set_text(poa_launch.explain(status))
        elif not status.get("authorized"):
            portal = status.get("portal") == "portal"
            self.wait_label.set_text(
                "Войдите в сеть" if portal else "Подключитесь к сети" if status.get("portal") == "offline"
                else "Ожидаем ответ сервера")
            self.portal_button.set_visible(portal)
        elif status.get("authenticated"):
            self.targets = status["targets"]
            self._show_targets()
        elif status.get("activation_pending"):
            self.busy_label.set_text("Проверяем привязку…")
            self.stack.set_visible_child_name("busy")
            self._background({"cmd": "activation_status"}, self._activation_result)
        else:
            self.stack.set_visible_child_name("totp" if status.get("activated") else "activate")
        return True

    def _activation_result(self, answer):
        if self.stack.get_visible_child_name() != "busy" or not self.power_button.get_sensitive():
            return
        if answer.get("error"):
            self.wait_label.set_text("Не удалось проверить привязку. Повторяем…")
            self.stack.set_visible_child_name("wait")
        elif answer.get("state") == "invalid":
            self.activate_error.set_text("Введите действующий код активации.")
            self.stack.set_visible_child_name("activate")
        else:
            confirmed = answer.get("state") == "confirmed"
            self._login_message("Привязка подтверждена." if confirmed else
                                "Завершите привязку кодом из приложения.", confirmed=confirmed)
            self.stack.set_visible_child_name("totp")

    def _close_window(self, *_):
        self._logout()
        return True

    def _power(self, *_):
        self._logout(poweroff=True)

    def _layout(self, button):
        layout = "ru" if button.get_label() != "РУ" else "us"
        if subprocess.run(["/usr/bin/setxkbmap", "-layout", layout], check=False).returncode == 0:
            button.set_label("РУ" if layout == "ru" else "EN")

    def _cancel_wifi(self, *_):
        self.wifi_key.set_text("")
        self.stack.set_visible_child_name("wait")
        self._poll()

    def _wifi(self, *_):
        if self.working:
            return
        self.stack.set_visible_child_name("wifi")
        self.networks.remove_all()
        self.wifi_error.set_text("Поиск сетей…")

        def found(reply):
            for item in reply.get("networks", []):
                self.networks.append(item["id"], item["name"])
            self.networks.set_active(0)
            self.wifi_error.set_text("" if reply.get("networks") else "Нет доступных сетей. Повторите поиск.")
        self._background({"cmd": "wifi"}, found)

    def _join(self, *_):
        network = self.networks.get_active_id()
        if not network:
            return
        password = self.wifi_key.get_text()
        self.wifi_key.set_text("")

        def done(reply):
            if reply.get("requested"):
                self._cancel_wifi()
            else:
                self.wifi_error.set_text("Не удалось подключиться. Проверьте сеть и пароль.")
        self._background({"cmd": "join_wifi", "id": network, "password": password}, done)

    def _login_message(self, text, *, confirmed=False):
        context = self.totp_error.get_style_context()
        context.remove_class("access-error" if confirmed else "access-success")
        context.add_class("access-success" if confirmed else "access-error")
        self.totp_error.set_text(text)

    def _logout(self, *_, poweroff=False):
        if not self.power_button.get_sensitive():
            return
        self.power_button.set_sensitive(False)
        self.exit_button.set_sensitive(False)
        self.working = False
        self.targets = []
        self.qr_modules = None
        self.totp_entry.set_text("")
        self.code_entry.set_text("")
        self.stack.set_visible_child_name("busy")
        self.busy_label.set_text("Закрываем доступ…")

        def done(reply):
            self.awaiting_logout = bool(reply.get("local") and not reply.get("confirmed") and not poweroff)
            self.power_button.set_sensitive(True)
            if poweroff:
                if reply.get("local"):
                    try:
                        if subprocess.run(["/usr/bin/systemctl", "poweroff"], check=False, timeout=5).returncode == 0:
                            self.busy_label.set_text("Выключаем компьютер…")
                            return
                    except (OSError, subprocess.SubprocessError):
                        pass
                self.stack.set_visible_child_name("power_error")
                return
            if reply.get("confirmed") and reply.get("local"):
                self._login_message("Выход подтверждён.", confirmed=True)
            elif reply.get("local"):
                self._login_message("Локальный доступ закрыт. Сервер не подтвердил выход.")
            else:
                self._login_message("Служба не подтвердила закрытие. Выключите компьютер.")
            self.stack.set_visible_child_name("totp")
        self._background({"cmd": "logout"}, done)

    def _poll_update(self) -> bool:
        request = {"cmd": "status", "page": self.stack.get_visible_child_name(),
                   "appearance": "dark" if self.dark else "light"}
        try:
            request["idle_ms"] = int(subprocess.check_output(["/usr/bin/xprintidle"], timeout=1))
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        status = poa_launch.ask(request, timeout=5)
        self.exit_button.set_sensitive(self.power_button.get_sensitive() and bool(status.get("authenticated") or self.working))
        if self.awaiting_logout and status.get("logout_confirmed") is True:
            self.awaiting_logout = False
            if self.stack.get_visible_child_name() == "totp" and not status.get("authenticated"):
                self._login_message("Выход подтверждён.", confirmed=True)
        if self.stack.get_visible_child_name() == "targets" and not status.get("error"):
            if not status.get("authenticated"):
                self.targets = []
                self._login_message(poa_launch.explain({"error": status.get("reason") or "session_expired"}))
                self.stack.set_visible_child_name("totp")
            elif "targets" in status and status["targets"] != self.targets:
                self.targets = status["targets"]
                self._show_targets()
        if status.get("reason") == "idle" and not status.get("authenticated") and (
                self.working or self.stack.get_visible_child_name() in ("targets", "again", "rudesktop")):
            self.working = False
            self.show_all()
            self._login_message(poa_launch.explain({"error": "idle"}))
            self.stack.set_visible_child_name("totp")
        if self.working and status.get("working") is False:
            self.working = False
            reason = status.get("reason")
            message = status.get("result") or (poa_launch.explain({"error": reason}) if reason else "")
            self._session_over(message, status.get("lock"), authenticated=status.get("authenticated") is True)
        elif (self.stack.get_visible_child_name() == "again" and self.can_return
              and status.get("authenticated") is False):
            self._return_action(False)
        text = poa_launch.update_text(status.get("update") or {})
        self.update_label.set_text(text)
        self.update_label.set_visible(bool(text))
        return True

    # -- действия ---------------------------------------------------------------
    def _background(self, request: dict, done) -> None:
        def work():
            answer = poa_launch.ask(request)
            GLib.idle_add(done, answer)
        threading.Thread(target=work, daemon=True).start()

    def _on_activate(self, *_):
        code = self.code_entry.get_text().strip()
        if not code:
            return
        self.code_entry.set_text("")
        self.stack.set_visible_child_name("busy")

        def done(answer):
            if answer.get("error"):
                self.activate_error.set_text(poa_launch.explain(answer))
                self.stack.set_visible_child_name("activate")
                return
            self.qr_modules = poa_qr.encode(answer["otpauth"])
            self.stack.set_visible_child_name("qr")
            self.qr_area.queue_draw()
        self._background({"cmd": "activate", "code": code}, done)

    def _on_login(self, *_):
        code = self.totp_entry.get_text().strip()
        if len(code) != 6:
            return
        self.totp_entry.set_text("")
        self.qr_modules = None
        self.busy_label.set_text("Проверяем код…")
        self.stack.set_visible_child_name("busy")

        def done(answer):
            if answer.get("error"):
                self._login_message(poa_launch.explain(answer))
                self.stack.set_visible_child_name("totp")
                return
            self.targets = answer.get("targets", [])
            self._show_targets()
        self._background({"cmd": "login", "totp": code}, done)

    def _refresh_targets(self) -> None:
        self.busy_label.set_text("Получаем список рабочих мест…")
        self.stack.set_visible_child_name("busy")

        def done(answer):
            if answer.get("error"):
                self._login_message(poa_launch.explain(answer))
                self.stack.set_visible_child_name("totp")
                return
            self.targets = answer["targets"]
            self._show_targets()
        self._background({"cmd": "catalog"}, done)

    def _show_targets(self) -> None:
        self.exit_button.set_sensitive(True)
        for child in self.targets_box.get_children():
            self.targets_box.remove(child)
        self.targets_error.set_text(getattr(self, "_protection_message", "") if self.targets
                                    else "Нет назначенных рабочих мест.")
        self._protection_message = ""
        for entry in self.targets:
            button = Gtk.Button(label=entry["name"] or entry["id"])
            button.set_tooltip_text("Запросить допуск и открыть рабочее место")
            button.connect("clicked", lambda _b, i=entry["id"]: self._select(i))
            self.targets_box.pack_start(button, False, False, 0)
        self.targets_box.show_all()
        self.stack.set_visible_child_name("targets")

    def _select(self, target_id: str) -> None:
        self.busy_label.set_text("Подключаемся к выбранному месту…")
        self.stack.set_visible_child_name("busy")

        def done(answer):
            if answer.get("error") == "assignment_changed":
                self._refresh_targets()
                return
            if answer.get("error"):
                self._login_message(poa_launch.explain(answer))
                self.stack.set_visible_child_name("totp")
                return
            self.generation = answer["generation"]
            self._wait_for_target(answer["target"], time.monotonic() + 60)
        self._background({"cmd": "select", "id": target_id}, done)

    def _wait_for_target(self, target: dict, deadline: float) -> bool:
        status = poa_launch.ask({"cmd": "status"}, timeout=5)
        if status.get("active") != target["id"] or status.get("generation") != self.generation:
            self._session_over(poa_launch.explain({"error": status.get("reason") or "selection_changed"}),
                               authenticated=status.get("authenticated") is True)
        elif status.get("route_ready"):
            password = self._ask_password(target) if target["type"] == "rdp" else ""
            if password is None:
                poa_launch.ask({"cmd": "disconnect"})
                self._refresh_targets()
                return False
            def done(answer):
                if not answer.get("started"):
                    poa_launch.ask({"cmd": "disconnect"})
                    self._session_over(poa_launch.explain(answer))
                    return
                self.working = True
                if target["type"] == "rudesktop":
                    self.rd_status.set_text("")
                    self.stack.set_visible_child_name("rudesktop")
                else:
                    self.hide()
            self._background({"cmd": "start", "generation": self.generation,
                              "display": os.environ.get("DISPLAY", ":0"), "password": password}, done)
        elif time.monotonic() >= deadline:
            poa_launch.ask({"cmd": "disconnect"})
            self._session_over("Не удалось подключиться к сети рабочего места.")
        else:
            GLib.timeout_add_seconds(2, self._wait_for_target, target, deadline)
        return False

    def _disconnect_rudesktop(self, *_):
        self.working = False
        self.busy_label.set_text("Закрываем соединения RuDesktop…")
        self.stack.set_visible_child_name("busy")

        def done(answer):
            if answer.get("error"):
                self.working = True
                self.rd_status.set_text(poa_launch.explain(answer))
                self.stack.set_visible_child_name("rudesktop")
            elif answer.get("authenticated"):
                self._protection_message = ("Блокировка подтверждена ресурсом." if answer.get("lock") == "confirmed"
                                            else "Блокировка не подтверждена.")
                self._refresh_targets()
            else:
                self._session_over(poa_launch.explain({"error": "session_expired"}), authenticated=False)
        self._background({"cmd": "disconnect"}, done)

    def _open_portal(self) -> None:
        # Окно портала работает под другим пользователем -- ему нужен доступ
        # к этому экрану. Даётся только ему и только локально (SI:localuser).
        subprocess.run(["xhost", "+SI:localuser:poa-portal"], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        answer = poa_launch.ask({"cmd": "portal", "display": os.environ.get("DISPLAY", ":0")})
        if answer.get("error"):
            self.wait_label.set_text(poa_launch.explain(answer))

    def _return_action(self, authenticated):
        self.can_return = authenticated
        self.again_button.set_label("К рабочим местам" if authenticated else "Ко входу")
        self.again_button.set_tooltip_text("Проверить доступные рабочие места" if authenticated
                                           else "Проверить доступ и вернуться к окну входа")
        if not authenticated:
            self.targets = []
            self.exit_button.set_sensitive(False)
            self.again_title.set_markup("<big>Сеанс завершён</big>")

    def _return_from_work(self, *_):
        if self.can_return:
            self._refresh_targets()
            return
        self.totp_entry.set_text("")
        self._login_message("")
        self.stack.set_visible_child_name("wait")
        self._poll()

    def _session_over(self, reason: str = "", lock=None, *, authenticated=True) -> None:
        self.again_title.set_markup(
            f"<big>{'Подключение не удалось.' if reason else 'Подключение завершено.'}</big>")
        self._return_action(authenticated)
        protection = ("Блокировка подтверждена ресурсом." if lock == "confirmed"
                      else "Блокировка удалённого рабочего места не подтверждена.")
        self.again_error.set_text((reason + "\n" if reason else "") + protection)
        self.show_all()
        self.stack.set_visible_child_name("again")

    def _ask_password(self, target: dict) -> str | None:
        dialog = Gtk.Dialog(title="Пароль", transient_for=self, modal=True)
        dialog.add_buttons("Отмена", Gtk.ResponseType.CANCEL, "Подключиться", Gtk.ResponseType.OK)
        dialog.set_default_response(Gtk.ResponseType.OK)
        box = dialog.get_content_area()
        box.set_border_width(16)
        box.set_spacing(12)
        dialog.get_widget_for_response(Gtk.ResponseType.OK).set_margin_start(10)
        who = target.get("user", "")
        if target.get("domain"):
            who = f"{target['domain']}\\{who}"
        box.add(self._label(f"Пароль рабочего места {who}".strip(), centered=False))
        entry = Gtk.Entry(visibility=False, activates_default=True)
        box.add(entry)
        exit_hint = self._label(
            "Перед отключением заблокируйте сеанс средствами удалённой системы. "
            "Когда появится экран разблокировки, нажмите × на верхней панели FreeRDP.",
            centered=False,
        )
        exit_hint.set_max_width_chars(45)
        exit_hint.set_margin_top(8)
        box.add(exit_hint)
        dialog.show_all()
        ok = dialog.run() == Gtk.ResponseType.OK
        value = entry.get_text()
        dialog.destroy()
        return value if ok and value else None

    def _draw_qr(self, area, cr) -> None:
        if not self.qr_modules:
            return
        size = len(self.qr_modules) + 8
        width, height = area.get_allocated_width(), area.get_allocated_height()
        scale = min(width, height) // size
        # Целые пиксели модулей и одинаковые поля сохраняют читаемость QR.
        cr.translate((width - scale * size) // 2, (height - scale * size) // 2)
        cr.set_source_rgb(1, 1, 1)
        cr.paint()
        cr.set_source_rgb(0, 0, 0)
        for y, row in enumerate(self.qr_modules):
            for x, dark in enumerate(row):
                if dark:
                    cr.rectangle((x + 4) * scale, (y + 4) * scale, scale, scale)
        cr.fill()


def main() -> int:
    window = ConnectWindow()
    window.show_all()
    Gtk.main()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
