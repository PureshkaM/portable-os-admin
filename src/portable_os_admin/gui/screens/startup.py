"""Личный ключ открывает серверный контейнер. Локальный файл доступен только для переноса."""
from __future__ import annotations

from pathlib import Path

from ...admin import vault
from ...errors import PortableOSAdminError
from .. import app_journal, preferences, theme
from ..ui import filedialog, tk, ttk, using_gtk
from ..widgets import MessageBar, add_field, run_in_background


class StartupFrame(ttk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, style="Window.TFrame")
        self.app = app
        self.mode = "open"
        self.busy = False
        self.url = tk.StringVar(value=preferences.get("vault_url", ""))
        self.path_var = tk.StringVar()
        self.token_serial = None
        self.pin_var = tk.StringVar()
        self.password_var = tk.StringVar()
        self.confirm_var = tk.StringVar()
        self.theme_btn = theme.toggle_button(self, self.app)
        self.theme_btn.pack(anchor="e", padx=theme.SPACE_LG, pady=theme.SPACE_MD)
        self.card = ttk.Frame(self, style="Card.TFrame", padding=theme.SPACE_XL)
        self.card.pack(expand=True, padx=theme.SPACE_LG, pady=(0, 64))
        if using_gtk():
            self.card.widget.get_style_context().add_class("login-card")

        self.message_bar = MessageBar(self.card, on_card=True)
        self.message_bar.var.trace_add("write", self._show_message)
        self._render()

    def _show_message(self, *_):
        if self.message_bar.var.get():
            self.message_bar.pack(fill="x", pady=(theme.SPACE_MD, 0))
        else:
            self.message_bar.pack_forget()

    def _render(self) -> None:
        for child in self.card.winfo_children():
            if child is not self.message_bar:
                child.destroy()
        if using_gtk():
            from gi.repository import Gtk
            from ..gtk3.base import Widget
            icon = "changes-prevent-symbolic"
            if Gtk.IconTheme.get_default().has_icon(icon):
                mark = Gtk.Image.new_from_icon_name(icon, Gtk.IconSize.DIALOG)
                mark.set_pixel_size(36)
                mark.get_style_context().add_class("login-emblem")
                Widget(self.card, mark).pack(anchor="center", pady=(0, theme.SPACE_MD))

        titles = {"open": "Контейнер администратора", "create": "Новый контейнер"}
        ttk.Label(self.card, text=titles[self.mode], style="Title.TLabel", anchor="center").pack(
            fill="x", pady=(0, theme.SPACE_MD))
        form = ttk.Frame(self.card, style="Card.TFrame")
        form.pack(anchor="center")
        server, row = add_field(form, 0, "IP сервера", self.url, width=30)
        server.grid(row=0, column=1, columnspan=2, sticky="ew")
        if self.token_serial is None:
            key, row = add_field(form, row, "Личный ключ", self.path_var, width=30)
            ttk.Button(form, text="Выбрать ключ…", command=self._browse).grid(row=1, column=2, padx=(8, 0))
            ttk.Button(form, text="Рутокен", command=self._use_token).grid(row=1, column=3, padx=(8, 0))
        else:
            key, row = add_field(form, row, "PIN · "+self.token_serial, self.pin_var, show="*", width=30)
            ttk.Button(form, text="К файлу ключа", command=self._file_key).grid(row=1, column=2, padx=(8, 0))
            from .token import show_token
            ttk.Button(form, text="Подготовить…", command=lambda: show_token(self, flash=False)).grid(row=1, column=3, padx=(8, 0))
        password, row = add_field(form, row, "Пароль", self.password_var, show="*", width=30)
        password.grid(row=row-1, column=1, columnspan=2, sticky="ew")
        last = password
        if self.mode == "create":
            last, row = add_field(form, row, "Повторите пароль", self.confirm_var, show="*", width=30)
            last.grid(row=row-1, column=1, columnspan=2, sticky="ew")
            ttk.Label(form, text="Не менее 12 знаков, буквы и цифры.", style="Hint.TLabel").grid(
                row=row, column=1, sticky="w")
        self.fields = (server, key, password) + ((last,) if last is not password else ())
        last.bind("<Return>", lambda *_: self._submit())
        action = "Войти" if self.mode == "open" else "Создать на сервере"
        self.open_btn = ttk.Button(self.card, text=action, style="Accent.TButton", command=self._submit)
        self.open_btn.pack(fill="x", pady=(theme.SPACE_MD, 0))
        if self.mode == "open":
            self.create_btn = ttk.Button(self.card, text="Создать контейнер…", command=lambda: self._switch("create"))
            self.create_btn.pack(fill="x", pady=(10, 0))
            if using_gtk():
                self.create_btn.widget.get_style_context().add_class("login-secondary")
        else:
            ttk.Button(self.card, text="Назад", command=lambda: self._switch("open")).pack(fill="x", pady=(8, 0))
        if self.token_serial:
            key.focus_set()
        elif self.path_var.get():
            password.focus_set()
        elif not self.url.get():
            server.focus_set()

    def _switch(self, mode):
        if self.busy:
            return
        self._clear()
        self.message_bar.clear()
        self.mode = mode
        self._render()

    def _clear(self):
        for var in (self.password_var, self.confirm_var, self.pin_var):
            var.set("")

    def _use_token(self):
        if self.busy:
            return
        from ...admin.token_tool import inventory
        from ...rutoken import TokenError
        try:
            self.token_serial, _ = inventory(False)
        except (TokenError, OSError) as exc:
            self.message_bar.error(str(exc))
            return
        self.path_var.set("")
        self._switch(self.mode)

    def _file_key(self):
        if not self.busy:
            self.token_serial = None
            self._switch(self.mode)

    def _browse(self):
        if not self.busy:
            path = filedialog.askopenfilename(parent=self, title="Личный ключ Ed25519",
                                               filetypes=(("PEM", "*.pem"),))
            if path:
                self.path_var.set(path)

    def _submit(self):
        if self.busy:
            return
        url, path = self.url.get().strip(), self.path_var.get().strip()
        password = self.password_var.get()
        mode = self.mode
        if mode == "create" and password != self.confirm_var.get():
            self.message_bar.error("Пароли не совпадают.")
            return
        serial, pin = self.token_serial, self.pin_var.get()
        if serial and not pin:
            self.message_bar.error("Введите PIN личного токена.")
            return
        if not url or not (path or serial) or not password:
            self.message_bar.error("Укажите сервер, личный ключ и пароль.")
            return
        try:
            url = vault.server_address(url)
        except PortableOSAdminError as exc:
            self.message_bar.error(str(exc))
            return
        self._clear()
        self.busy = True
        self.open_btn.configure(state="disabled")
        for entry in self.fields:
            entry.configure(state="disabled")
        self.message_bar.info("Обращение к серверу…")

        def work():
            return vault.connect(url, None if serial else Path(path).expanduser(), password, mode=mode,
                                 token_serial=serial, pin=pin,
                                 minimum=lambda ident: preferences.get("vault."+ident, 0),
                                 remember=lambda ident, v: preferences.set_value("vault."+ident, v))

        def done(container):
            self.busy = False
            preferences.set_value("vault_url", url.removeprefix("https://"))
            action = app_journal.CONTAINER_CREATED if mode == "create" else app_journal.CONTAINER_OPENED
            app_journal.record(action, details="Серверный контейнер")
            self.app.open_session(container, None)

        def failed(exc):
            self.busy = False
            self.open_btn.configure(state="normal")
            for entry in self.fields:
                entry.configure(state="normal")
            self.message_bar.error(str(exc) if isinstance(exc, PortableOSAdminError)
                                   else "Вход не выполнен. Проверьте адрес сервера и личный ключ.")

        run_in_background(self, work, on_success=done, on_error=failed)
