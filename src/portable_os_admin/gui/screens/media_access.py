"""Вкладка «Доступ» окна свойств носителя (LIVE-2.0, этап Э7).

Что администратор делает с доступом одного носителя на сервере:

* выдаёт код активации -- он показывается один раз и передаётся пользователю
  другим каналом, не вместе с носителем;
* задаёт параметры RDP/VNC и профиль VPN либо сервер RuDesktop и начальный ID;
* снимает блокировку (после клона или исчерпанных попыток TOTP);
* видит события носителя с сервера, уже расшифрованные.

Всё -- через `admin.access_actions`, сеть -- в фоне.
"""
from __future__ import annotations

from secrets import token_hex

from ..ui import tk
from ..ui import filedialog, ttk

from ...admin import access_actions
from .. import theme
from ..widgets import Column, data_table, run_in_background

from ...install.access.runtime.poa_assignment import (
    DIRECT, EXTERNAL_OPENVPN, PUBLIC_RUDESKTOP, AssignmentError, rudesktop_server,
)

LEGACY_LABEL = "Ранее настроенный VPN"
ROUTES = {None: LEGACY_LABEL, EXTERNAL_OPENVPN: "OpenVPN организации", DIRECT: "Без VPN"}
TYPES = ("rdp", "vnc", "rudesktop")
CLIENT_NAMES = {"rdp": "RDP", "vnc": "VNC", "rudesktop": "RuDesktop"}
DEFAULT_PORTS = {"rdp": 3389, "vnc": 5900}
COLUMNS = (
    Column("name", "Имя", 160, 100, stretch=True),
    Column("type", "Тип", 50, 45),
    Column("route", "Маршрут", 145, 95),
    Column("host", "Адрес / ID", 140, 100),
    Column("port", "Порт", 55, 50, numeric=True),
    Column("user", "Пользователь", 110, 90),
    Column("smartcard", "Карта", 55, 50),
)


class AccessTab:
    def __init__(self, window, page: ttk.Frame) -> None:
        self.window = window
        self.container = window.app.session.container
        self.media_id = window.media_id
        self.targets: list[dict] = []
        if not access_actions.is_connected(self.container):
            ttk.Label(page, text="Сервер доступа не подключён (Обслуживание → Подключиться).",
                      style="Card.TLabel").pack(anchor="w")
            return

        activation = ttk.LabelFrame(page, text="Активация", padding=theme.SPACE_SM)
        activation.pack(fill="x")
        ttk.Button(activation, text="Выдать код активации", command=self._issue).pack(anchor="w")
        self.code_var = tk.StringVar()
        ttk.Entry(activation, textvariable=self.code_var, state="readonly", width=16,
                  font=theme.FONT_SECTION).pack(anchor="w", pady=(theme.SPACE_XS, 0))
        ttk.Label(activation, style="Hint.TLabel", wraplength=theme.TEXT_WRAP,
                  text="Код действует 72 часа и один раз. Передайте его другим каналом, "
                       "не вместе с носителем.").pack(anchor="w")

        places = ttk.LabelFrame(page, text="Рабочие места", padding=theme.SPACE_SM)
        places.pack(fill="both", expand=True, pady=(theme.SPACE_SM, 0))
        self.tree, self.placeholder = data_table(places, COLUMNS, height=5,
                                                 empty_text="Рабочих мест нет.")
        row = ttk.Frame(places)
        row.pack(fill="x", pady=(theme.SPACE_XS, 0))
        ttk.Button(row, text="Добавить…", command=self._add).pack(side="left")
        ttk.Button(row, text="Изменить…", command=self._edit).pack(side="left", padx=theme.SPACE_XS)
        ttk.Button(row, text="Удалить", command=self._remove).pack(side="left")
        ttk.Button(row, text="Сохранить на сервере", command=self._save).pack(side="right")

        service = ttk.Frame(page)
        service.pack(fill="x", pady=(theme.SPACE_SM, 0))
        ttk.Label(service, text="Группа").pack(side="left")
        self.group_var = tk.StringVar()
        self.group_box = ttk.Combobox(service, textvariable=self.group_var, state="readonly", width=16)
        self.group_box.pack(side="left", padx=theme.SPACE_XS)
        ttk.Button(service, text="Перенести", command=self._move).pack(side="left")
        ttk.Separator(service, orient="vertical").pack(side="left", fill="y", padx=theme.SPACE_SM)
        ttk.Button(service, text="Снять блокировку", command=self._unblock).pack(side="left")
        ttk.Button(service, text="События с сервера", command=self._load_events).pack(
            side="left", padx=theme.SPACE_XS)
        self.events = tk.Text(page, height=7, state="disabled")
        self.events.pack(fill="both", expand=True, pady=(theme.SPACE_XS, 0))
        run_in_background(
            window, lambda: access_actions.get_targets(self.container, self.media_id),
            on_success=lambda targets: (self.targets.extend(targets), self._render()),
            on_error=lambda exc: window.message_bar.error(f"Рабочие места не получены: {exc}"))
        run_in_background(window, lambda: access_actions.overview(self.container),
                          on_success=self._show_groups,
                          on_error=lambda exc: window.message_bar.error(f"Группы не получены: {exc}"))

    # -- действия ---------------------------------------------------------
    def _show_groups(self, data: dict) -> None:
        self.group_box.configure(values=sorted(g["id"] for g in data["groups"]))
        current = next((m["group"] for m in data["media"] if m["media_id"] == self.media_id), "")
        self.group_var.set(current)

    def _move(self) -> None:
        bar, group = self.window.message_bar, self.group_var.get()
        if not group:
            return
        run_in_background(
            self.window, lambda: access_actions.move_media(self.container, self.media_id, group),
            on_success=lambda _r: (self.window.app.save_container(),
                                   bar.success(f"Носитель в группе {group}.")),
            on_error=lambda exc: bar.error(f"Не перенесён: {exc}"))

    def _issue(self) -> None:
        bar = self.window.message_bar
        run_in_background(
            self.window, lambda: access_actions.issue_activation(self.container, self.media_id),
            on_success=lambda code: (self.code_var.set(code), self.window.app.save_container(),
                                     bar.success("Код выдан. Прежняя привязка телефона погашена.")),
            on_error=lambda exc: bar.error(f"Код не выдан: {exc}"))

    def _render(self) -> None:
        self.tree.delete(*self.tree.get_children())
        for target in self.targets:
            target = {**target, "route": ROUTES[target.get("transport", EXTERNAL_OPENVPN if "openvpn" in target else None)],
                      "host": target.get("peer_id", target.get("host", ""))}
            if target["type"] == "rudesktop" and target.get("server"):
                target["host"] = f'{target["peer_id"]} @ {target["server"]}' if target["peer_id"] else target["server"]
            target["type"] = CLIENT_NAMES.get(target["type"], target["type"])
            self.tree.insert("", "end", values=[
                target.get(c.key, "") if c.key != "smartcard" else ("да" if target.get(c.key) else "")
                for c in COLUMNS])
        self.placeholder.update(not self.targets)

    def _add(self) -> None:
        TargetDialog(self.window, None, self._accept,
                     allow_openvpn=bool(self.window.record.assignment_public_key_b64))

    def _edit(self) -> None:
        selected = self.tree.selection()
        if selected:
            index = self.tree.index(selected[0])
            TargetDialog(self.window, self.targets[index], lambda t: self._accept(t, index),
                         allow_openvpn=bool(self.window.record.assignment_public_key_b64))

    def _accept(self, target: dict, index: int | None = None) -> None:
        if index is None:
            self.targets.append(target)
        else:
            self.targets[index] = target
        self._render()

    def _remove(self) -> None:
        selected = self.tree.selection()
        if selected:
            del self.targets[self.tree.index(selected[0])]
            self._render()

    def _save(self) -> None:
        bar = self.window.message_bar
        targets = [dict(t) for t in self.targets]
        run_in_background(
            self.window, lambda: access_actions.set_targets(self.container, self.media_id, targets),
            on_success=lambda n: (self.window.app.save_container(),
                                  bar.success(f"Рабочих мест на сервере: {n}.")),
            on_error=lambda exc: bar.error(f"Не сохранено: {exc}"))

    def _unblock(self) -> None:
        bar = self.window.message_bar
        run_in_background(
            self.window, lambda: access_actions.unblock(self.container, self.media_id),
            on_success=lambda _r: (self.window.app.save_container(),
                                   bar.success("Блокировка снята.")),
            on_error=lambda exc: bar.error(f"Не снята: {exc}"))

    def _load_events(self) -> None:
        def show(lines):
            self.events.configure(state="normal")
            self.events.delete("1.0", "end")
            self.events.insert("end", "\n".join(lines) or "Событий нет.")
            self.events.configure(state="disabled")
        run_in_background(
            self.window, lambda: access_actions.media_events(self.container, self.media_id),
            on_success=show,
            on_error=lambda exc: self.window.message_bar.error(f"Не получено: {exc}"))


class TargetDialog(tk.Toplevel):
    """Одно рабочее место."""

    def __init__(self, parent, target: dict | None, on_accept, *, allow_openvpn: bool = False) -> None:
        super().__init__(parent)
        self.title("Рабочее место")
        self.transient(parent)
        self.on_accept = on_accept
        new_assignment = target is None
        target = target or {"type": "rdp", "port": 3389}
        self.vars = {key: tk.StringVar(value=str(target.get(key, ""))) for key in
                     ("id", "name", "type", "host", "port", "user", "domain", "pin")}
        self.smartcard = tk.BooleanVar(value=bool(target.get("smartcard")))
        self.tls_only = tk.BooleanVar(value=target.get("security") == "tls")
        self.openvpn = target.get("openvpn")
        default_route = EXTERNAL_OPENVPN if self.openvpn or (allow_openvpn and new_assignment) else None
        self.route = tk.StringVar(value=ROUTES[target.get("transport", default_route)])
        self.fields = {}
        self.peer_id = tk.StringVar(value=target.get("peer_id", ""))
        form = ttk.Frame(self, padding=theme.SPACE_SM)
        form.pack(fill="both", expand=True)
        ttk.Label(form, text="Имя рабочего места").grid(row=0, column=0, sticky="w")
        ttk.Entry(form, textvariable=self.vars["name"], width=48).grid(row=0, column=1, sticky="we")
        ttk.Label(form, text="Рабочий клиент").grid(row=1, column=0, sticky="w")
        self.client_name = tk.StringVar(value=CLIENT_NAMES[self.vars["type"].get()])
        self.client_selector = ttk.Combobox(form, textvariable=self.client_name, state="readonly", width=16,
                                            values=[CLIENT_NAMES[k] for k in (TYPES if allow_openvpn else TYPES[:2])])
        self.client_selector.grid(row=1, column=1, sticky="w")
        self.client_selector.bind("<<ComboboxSelected>>", self._select_client)
        if allow_openvpn:
            ttk.Label(form, text="Маршрут").grid(row=2, column=0, sticky="w")
            self.route_box = ttk.Combobox(form, textvariable=self.route, state="readonly", width=28)
            self.route_box.grid(row=2, column=1, sticky="w")
            self.route_box.bind("<<ComboboxSelected>>", lambda _: self._show_client_fields())

        self.network_fields = ttk.Frame(form)
        for row, (key, label) in enumerate((("host", "Адрес цели"), ("port", "Порт"), ("user", "Пользователь"),
                                            ("domain", "Домен"), ("pin", "Отпечаток RDP / CA для VNC"))):
            ttk.Label(self.network_fields, text=label).grid(row=row, column=0, sticky="w")
            entry = ttk.Entry(self.network_fields, textvariable=self.vars[key], width=48)
            entry.grid(row=row, column=1, sticky="we")
            self.fields[key] = entry
        ttk.Button(self.network_fields, text="Из файла…", command=self._pin_from_file).grid(row=4, column=2)
        self.rdp_options = ttk.Frame(form)
        ttk.Checkbutton(self.rdp_options, text="Вход по смарт-карте", variable=self.smartcard).pack(anchor="w")
        ttk.Checkbutton(self.rdp_options, text="RDP без NLA (сервер xrdp)", variable=self.tls_only).pack(anchor="w")

        if allow_openvpn:
            self.direct_fields = ttk.Frame(form)
            initial_server = "" if target["type"] == "rudesktop" else PUBLIC_RUDESKTOP
            self.server = tk.StringVar(value=target.get("server", initial_server))
            for row, (label, var) in enumerate((("Сервер RuDesktop", self.server), ("Начальный ID (необязательно)", self.peer_id))):
                ttk.Label(self.direct_fields, text=label).grid(row=row, column=0, sticky="w")
                ttk.Entry(self.direct_fields, textvariable=var, width=40).grid(row=row, column=1, sticky="we")
            self.always_relay = tk.BooleanVar(value=bool(target.get("always_relay")))
            self.relay_check = ttk.Checkbutton(self.direct_fields, text="Всегда через ретранслятор RuDesktop",
                                               variable=self.always_relay)
            self.relay_check.grid(row=2, column=1, sticky="w")
            ttk.Label(self.direct_fields, style="Hint.TLabel", wraplength=theme.TEXT_WRAP,
                      text="Без ID откроется окно RuDesktop для входа в аккаунт и выбора устройства. "
                           "Права задаются на сервере RuDesktop. При потере связи с «Якорем» "
                           "весь рабочий обмен закроется в пределах 300 с от последнего допуска. "
                           "В выпуске носителя требуется Linux-клиент RuDesktop.").grid(
                               row=3, column=0, columnspan=2, sticky="w")
            self.vpn_controls = ttk.Frame(form)
            self.openvpn_status = ttk.Label(self.vpn_controls)
            self.openvpn_status.pack(side="left")
            ttk.Button(self.vpn_controls, text="Профиль из файла…", command=self._openvpn_from_file).pack(side="left")
            self.openvpn_remove = ttk.Button(self.vpn_controls, text="Удалить профиль", command=self._remove_openvpn)
            self.openvpn_remove.pack(side="left")
            self._show_openvpn_status()
        self._show_client_fields()
        self.error = ttk.Label(form, foreground=theme.DANGER, wraplength=theme.TEXT_WRAP)
        self.error.grid(row=6, column=0, columnspan=2, sticky="w")
        ttk.Button(form, text="Готово", command=self._ok).grid(row=7, column=1, sticky="e")

    def _select_client(self, _event=None):
        self.vars["type"].set(self.client_name.get().lower())
        self._default_port()

    def _default_port(self, _event=None) -> None:
        kind = self.vars["type"].get()
        self.client_name.set(CLIENT_NAMES[kind])
        self.vars["port"].set(str(DEFAULT_PORTS.get(kind, "")))
        if kind == "rudesktop":
            self.route.set(ROUTES[DIRECT])
        elif self.route.get() == ROUTES[DIRECT]:
            self.route.set(ROUTES[EXTERNAL_OPENVPN] if self.openvpn else LEGACY_LABEL)
        self._show_client_fields()

    def _show_client_fields(self):
        direct = self.vars["type"].get() == "rudesktop"
        for key in ("host", "port", "pin", "domain", "user"):
            self.fields[key].configure(state="disabled" if direct else "normal")
        self.network_fields.grid_remove()
        self.rdp_options.grid_remove()
        if not direct:
            self.network_fields.grid(row=3, column=0, columnspan=2, sticky="we")
            if self.vars["type"].get() == "rdp":
                self.rdp_options.grid(row=4, column=0, columnspan=2, sticky="w")
        if hasattr(self, "route_box"):
            self.route_box.configure(values=[ROUTES[DIRECT]] if direct else [LEGACY_LABEL, ROUTES[EXTERNAL_OPENVPN]])
            self.direct_fields.grid_remove()
            self.vpn_controls.grid_remove()
            if direct:
                self.direct_fields.grid(row=3, column=0, columnspan=2, sticky="we")
            elif self.route.get() == ROUTES[EXTERNAL_OPENVPN]:
                self.vpn_controls.grid(row=5, column=0, columnspan=2, sticky="w")

    def _pin_from_file(self) -> None:
        """Сертификат CA (VNC) читается из файла. PEM
        в однострочное поле не вставить, не потеряв переводы строк."""
        path = filedialog.askopenfilename(parent=self, title="Отпечаток цели")
        if not path:
            return
        try:
            with open(path, encoding="utf-8") as handle:
                self.vars["pin"].set(handle.read(65536).strip())
        except (OSError, UnicodeDecodeError) as exc:
            self.error.configure(text=f"Файл не прочитан: {exc}")

    def _show_openvpn_status(self) -> None:
        self.openvpn_status.configure(text="Профиль загружен" if self.openvpn else "Профиль не задан")
        self.openvpn_remove.configure(state="normal" if self.openvpn else "disabled")

    def _openvpn_from_file(self) -> None:
        from ...install.access.runtime import poa_openvpn

        path = filedialog.askopenfilename(parent=self, title="Профиль OpenVPN организации",
                                          filetypes=(("Профиль OpenVPN", "*.ovpn"),))
        if not path:
            return
        try:
            with open(path, "rb") as handle:
                data = handle.read(poa_openvpn.MAX_PROFILE_BYTES + 1)
            if len(data) > poa_openvpn.MAX_PROFILE_BYTES:
                self.error.configure(text="Профиль OpenVPN слишком большой.")
                return
            self.openvpn = poa_openvpn.import_profile(data.decode("utf-8-sig"))
            if self.vars["type"].get() != "rudesktop":
                self.route.set(ROUTES[EXTERNAL_OPENVPN])
        except (OSError, UnicodeDecodeError):
            self.error.configure(text="Не удалось прочитать файл OpenVPN.")
            return
        except poa_openvpn.ProfileError:
            self.error.configure(text="Нужен профиль .ovpn со встроенными сертификатами, ключом "
                                      "и проверкой имени шлюза. Проверьте профиль у администратора VPN.")
            return
        self.error.configure(text="")
        self._show_openvpn_status()

    def _remove_openvpn(self) -> None:
        self.openvpn = None
        self.error.configure(text="")
        self._show_openvpn_status()

    def _ok(self) -> None:
        values = {k: v.get().strip() for k, v in self.vars.items()}
        values["id"] = values["id"] or token_hex(8)
        values["name"] = values["name"] or f"Рабочее место {values['id'][-6:]}"
        if values["type"] == "rudesktop":
            peer = self.peer_id.get().strip()
            invalid_peer = peer and (not peer.isascii() or not peer.isdecimal() or len(peer) > 20)
            if invalid_peer or self.route.get() != ROUTES[DIRECT]:
                self.error.configure(text="Укажите числовой ID цели и маршрут без VPN.")
                return
            try:
                server = rudesktop_server(self.server.get().strip())
            except AssignmentError:
                self.error.configure(text="Введите имя сервера или IPv4 и порт от 1 до 65535.")
                return
            direct = {k: values[k] for k in ("id", "name", "type")}
            direct.update(transport=DIRECT, peer_id=peer, server=server)
            if self.always_relay.get():
                direct["always_relay"] = True
            self.on_accept(direct)
            self.destroy()
            return
        if not values["host"] or not values["pin"] or not values["port"].isdigit():
            self.error.configure(text="Нужны адрес, порт и отпечаток.")
            return
        try:
            values["pin"] = access_actions.normalize_pin(values["type"], values["pin"])
        except access_actions.AccessActionError as exc:
            self.error.configure(text=str(exc))
            return
        values["port"] = int(values["port"])
        values["smartcard"] = self.smartcard.get()
        values["security"] = "tls" if self.tls_only.get() and values["type"] == "rdp" else "nla"
        if self.route.get() == ROUTES[EXTERNAL_OPENVPN]:
            if self.openvpn is None:
                self.error.configure(text="Загрузите профиль выбранного VPN организации.")
                return
            values.update(transport=EXTERNAL_OPENVPN, openvpn=self.openvpn)
        self.on_accept(values)
        self.destroy()


def build_access_tab(window) -> AccessTab:
    return AccessTab(window, window.tab("Доступ"))
