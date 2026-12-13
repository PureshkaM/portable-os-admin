"""Явная публикация и получение зашифрованного контейнера по ключу входа."""
from __future__ import annotations

import os
from pathlib import Path

from ...admin import access_client
from .. import preferences, theme
from ..ui import filedialog, tk, ttk
from ..widgets import MessageBar, add_field, run_in_background


class VaultDialog(tk.Toplevel):
    def __init__(self, parent, app, *, uploading=False):
        super().__init__(parent)
        self.app = app
        self.container = app.container if uploading else None
        self.title("Сохранить контейнер на сервере" if uploading else "Открыть с сервера")
        self.transient(parent.winfo_toplevel())
        self.grab_set()
        self.busy = False
        self.protocol("WM_DELETE_WINDOW", self._close)
        form = ttk.Frame(self, padding=theme.SPACE_MD)
        form.pack(fill="both", expand=True)
        self.url = tk.StringVar(value=self.container.data.revocation_server_url if self.container else "")
        self.path = tk.StringVar()
        self.key_password = tk.StringVar()
        self.password = tk.StringVar()
        _, row = add_field(form, 0, "Сервер HTTPS", self.url, width=34)
        _, row = add_field(form, row, "Ключ входа", self.path, width=34)
        ttk.Button(form, text="Выбрать ключ…", command=self._browse).grid(row=1, column=2, padx=6)
        _, row = add_field(form, row, "Пароль ключа", self.key_password, show="*", width=34)
        if not uploading:
            _, row = add_field(form, row, "Пароль контейнера", self.password, show="*", width=34)
        self.bar = MessageBar(self)
        self.bar.pack(fill="x", padx=theme.SPACE_MD)
        buttons = ttk.Frame(self, padding=theme.SPACE_MD)
        buttons.pack(fill="x")
        ttk.Button(buttons, text="Отмена", command=self._close).pack(side="left")
        self.send = ttk.Button(buttons, text="Сохранить версию" if uploading else "Получить и открыть",
                               style="Accent.TButton", command=self._submit)
        self.send.pack(side="right")

    def _browse(self):
        path = filedialog.askopenfilename(parent=self, title="Ключ входа Ed25519",
                                          filetypes=(("PEM", "*.pem"),))
        if path:
            self.path.set(path)

    def _close(self):
        if not self.busy:
            self.password.set("")
            self.key_password.set("")
            self.destroy()

    def _submit(self):
        if self.busy:
            return
        local = None
        if self.container is None:
            dest = filedialog.asksaveasfilename(parent=self, title="Новая зашифрованная локальная копия",
                                                 defaultextension=".container", confirmoverwrite=False)
            if not dest:
                return
            local = Path(dest)
            if local.exists():
                self.bar.error("Укажите новое имя файла.")
                return
        url, path = self.url.get().strip(), self.path.get().strip()
        key_password, password = self.key_password.get(), self.password.get()
        self.key_password.set("")
        self.password.set("")
        self.send.configure(state="disabled")
        self.busy = True
        self.bar.info("Проверка ключа входа…")

        def work():
            login = access_client.vault_login(url, path, key_password)
            marker = "vault." + login.identity()
            minimum = int(preferences.get(marker, 0))
            if self.container is not None:
                version = self.container.data.vault_version
                if minimum > version:
                    raise access_client.AccessServerError("Локальная версия устарела. Получите актуальную.")
                return marker, access_client.save_vault(login, self.container, version), None
            opened, version = access_client.load_vault(login, password, local, minimum)
            try:
                envelope = self.app.container_manager.envelope(opened)
                with os.fdopen(os.open(local, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as stream:
                    stream.write(envelope)
                    stream.flush()
                    os.fsync(stream.fileno())
            except Exception:
                opened.scrub()
                raise
            return marker, version, opened

        def done(result):
            marker, version, opened = result
            preferences.set_value(marker, version)
            self.busy = False
            if opened is not None:
                self.destroy()
                self.app.open_session(opened, local)
            else:
                self.app.save_container()
                self.master.message_bar.success(f"На сервере сохранена версия {version}.")
                self.destroy()

        def failed(exc):
            self.busy = False
            self.send.configure(state="normal")
            self.bar.error(str(exc) if isinstance(exc, access_client.AccessServerError)
                           else "Не удалось открыть контейнер. Проверьте пароль и путь.")

        run_in_background(self, work, on_success=done, on_error=failed)
