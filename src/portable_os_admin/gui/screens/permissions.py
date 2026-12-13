"""Полномочия командного ключа. Авторизация каждой операции остаётся на сервере."""
from __future__ import annotations

from .. import theme
from ..ui import messagebox, tk, ttk
from ..widgets import MessageBar, add_field, run_in_background
from ...admin import access_actions, revocation_client

ROLES = {"chief":"Главный администратор", "system":"Системный администратор",
         "media":"Администратор носителей", "assign":"Назначение ресурсов",
         "reader":"Чтение журнала", "vault":"Вход в хранилище"}


class PermissionsDialog(tk.Toplevel):
    def __init__(self, parent, app):
        super().__init__(parent)
        self.title("Полномочия")
        self.transient(app)
        self.grab_set()
        self.api = access_actions.client(app.container)
        self.loaded = ""
        body = ttk.Frame(self, padding=theme.SPACE_MD)
        body.pack(fill="both", expand=True)
        self.identity = tk.StringVar(value=revocation_client.key_id(app.container.admin_authority_secret))
        self.objects, self.read, self.signer = tk.StringVar(), tk.StringVar(), tk.StringVar()
        _, row = add_field(body, 0, "ID ключа", self.identity, width=36)
        ttk.Button(body, text="Получить права", command=self._load).grid(row=0, column=2, padx=4)
        roles = ttk.Frame(body)
        roles.grid(row=row, column=0, columnspan=3, sticky="w", pady=theme.SPACE_SM)
        self.roles = {}
        for i, (name, label) in enumerate(ROLES.items()):
            flag = self.roles[name] = tk.BooleanVar(value=False)
            ttk.Checkbutton(roles, text=label, variable=flag).grid(row=i//2, column=i%2, sticky="w", padx=6)
        _, row = add_field(body, row+1, "Объекты", self.objects, width=36)
        _, row = add_field(body, row, "Журнал носителей", self.read, width=36)
        _, row = add_field(body, row, "Открытый ключ выпуска", self.signer, width=36)
        self.bar = MessageBar(self)
        self.bar.pack(fill="x", padx=theme.SPACE_MD)
        actions = ttk.Frame(self, padding=theme.SPACE_MD)
        actions.pack(fill="x")
        ttk.Button(actions, text="Отозвать ключ", style="Danger.TButton",
                   command=lambda: self._apply(True)).pack(side="left")
        ttk.Button(actions, text="Применить права", style="Accent.TButton",
                   command=lambda: self._apply(False)).pack(side="right")

    def _load(self):
        key = self.identity.get().strip()
        self.loaded = ""

        def done(reply):
            if key != self.identity.get().strip():
                return
            rights = reply["rights"]
            for name, flag in self.roles.items():
                flag.set(name in rights.get("roles", ()))
            self.objects.set(", ".join(rights.get("objects", ())))
            self.read.set(", ".join(rights.get("read", ())))
            self.signer.set(next(iter(reply["signers"]), ""))
            if reply["revoked"]:
                self.bar.error("Этот ключ отозван.")
            else:
                self.loaded = key
                self.bar.info("Полномочия получены.")

        run_in_background(self, lambda: self.api.command("get_permissions", key=key), on_success=done,
                          on_error=lambda error: self.bar.error(str(error)))

    def _apply(self, revoke):
        key = self.identity.get().strip()
        if not self.loaded or key != self.loaded:
            self.bar.error("Сначала получите текущие права этого ключа.")
            return
        roles = [k for k, v in self.roles.items() if v.get()]
        objects = self.objects.get().replace(",", " ").split()
        read = self.read.get().replace(",", " ").split()
        if not revoke and "assign" in roles and "media" not in roles:
            self.bar.error("Право назначений требует роли администратора носителей.")
            return
        if key == self.api.identity() and (revoke or "chief" not in roles or "*" not in objects):
            self.bar.error("Лишить вас главной роли может другой главный администратор.")
            return
        question = (f"Необратимо отозвать ключ {key} и заблокировать все его носители?" if revoke else
                    f"Заменить полномочия ключа {key}?")
        if not revoke and ("*" in objects or "*" in read):
            question += "\nЗвёздочка открывает всю соответствующую область."
        if not messagebox.askyesno("Полномочия", question, parent=self):
            return
        changes = dict(key=key, revoke=revoke)
        if not revoke:
            changes.update(roles=roles, objects=objects, read=read, signer=self.signer.get().strip() or None)
        self.loaded = ""
        run_in_background(self, lambda: self.api.command("permissions", **changes),
                          on_success=lambda _: self.bar.success("Ключ отозван." if revoke else "Права сохранены."),
                          on_error=lambda exc: self.bar.error(str(exc)))
