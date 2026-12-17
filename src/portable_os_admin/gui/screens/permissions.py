"""Полномочия командного ключа. Авторизация каждой операции остаётся на сервере."""
from __future__ import annotations

from .. import theme
from ..ui import filedialog, messagebox, tk, ttk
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
        self.builds = tk.StringVar()
        self.objects, self.read, self.signer = tk.StringVar(), tk.StringVar(), tk.StringVar()
        _, row = add_field(body, 0, "ID ключа", self.identity, width=36)
        ttk.Button(body, text="Показать права", command=self._load).grid(row=0, column=2, padx=4)
        roles = ttk.Frame(body)
        roles.grid(row=row, column=0, columnspan=3, sticky="w", pady=theme.SPACE_SM)
        self.roles = {}
        self.login_only = False
        for i, (name, label) in enumerate(ROLES.items()):
            flag = self.roles[name] = tk.BooleanVar(value=False)
            ttk.Checkbutton(roles, text=label, variable=flag).grid(row=i//2, column=i%2, sticky="w", padx=6)
        _, row = add_field(body, row+1, "Объекты", self.objects, width=36)
        _, row = add_field(body, row, "Журнал носителей", self.read, width=36)
        _, row = add_field(body, row, "Открытый ключ выпуска", self.signer, width=36)
        _, row = add_field(body, row, "Составы (SHA-256)", self.builds, width=36)
        self.bar = MessageBar(self)
        self.bar.pack(fill="x", padx=theme.SPACE_MD)
        actions = ttk.Frame(self, padding=theme.SPACE_MD)
        actions.pack(fill="x", pady=(8, 0))
        ttk.Button(actions, text="Добавить ключ…", command=self._register_login).pack(side="left", padx=4)
        ttk.Button(actions, text="Отозвать ключ", style="Danger.TButton",
                   command=lambda: self._apply(True)).pack(side="left", padx=(24, 16))
        ttk.Button(actions, text="Сохранить права", style="Accent.TButton",
                   command=lambda: self._apply(False)).pack(side="right")

    def _register_login(self):
        from ...admin.vault import public_login
        filename = filedialog.askopenfilename(parent=self, title="Открытый ключ входа администратора",
                                              filetypes=(("PEM", "*.pem"),))
        if not filename:
            return
        try:
            fingerprint, raw = public_login(filename)
        except Exception:
            self.bar.error("Выберите открытый PEM Ed25519 или RSA-2048 Рутокена.")
            return
        if not messagebox.askyesno("Сверка открытого ключа",
                f"SHA-256\n{fingerprint[:32]}\n{fingerprint[32:]}\n\nРазрешить доступ к личному контейнеру?",
                parent=self, default="no"):
            return

        def done(reply):
            self.identity.set(reply["key"])
            self._load()

        run_in_background(self, lambda: self.api.command("permissions", key=fingerprint[:16], login_public=raw),
                          on_success=done, on_error=lambda exc: self.bar.error(str(exc)))

    def _load(self):
        key = self.identity.get().strip()
        self.loaded = ""

        def done(reply):
            if key != self.identity.get().strip():
                return
            rights = reply.get("previous") if reply["revoked"] and reply.get("previous") else reply["rights"]
            self.login_only = bool(rights.get("login_public"))
            for name, flag in self.roles.items():
                flag.set(name in rights.get("roles", ()))
            self.objects.set(", ".join(rights.get("objects", ())))
            self.read.set(", ".join(rights.get("read", ())))
            self.builds.set(", ".join(rights.get("builds", ())))
            self.signer.set(next(iter(reply["signers"]), ""))
            if reply["revoked"]:
                self.bar.error("Ключ отозван. Показаны прежние права." if reply.get("previous") else "Ключ отозван.")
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
        if self.login_only and not revoke:
            self.bar.error("Личный ключ служит только для входа. Для ролей выберите ключ команд.")
            return
        roles = [k for k, v in self.roles.items() if v.get()]
        objects = self.objects.get().replace(",", " ").split()
        read = self.read.get().replace(",", " ").split()
        import re
        builds = self.builds.get().replace(",", " ").lower().split()
        if not revoke and (len(builds) > 64 or any(not re.fullmatch("[0-9a-f]{64}", s) for s in builds)):
            self.bar.error("Укажите SHA-256 проверенных описей через запятую.")
            return
        if not revoke and "assign" in roles and "media" not in roles:
            self.bar.error("Право назначений требует роли администратора носителей.")
            return
        if key == self.api.identity() and (revoke or "chief" not in roles or "*" not in objects):
            self.bar.error("Лишить вас главной роли может другой главный администратор.")
            return
        question = (f"Необратимо отозвать ключ {key} и заблокировать все его носители?" if revoke else
                    f"Заменить полномочия ключа {key}?")
        if self.login_only and revoke:
            question = f"Необратимо отозвать личный ключ {key} и закрыть доступ к его контейнеру?"
        if not revoke and builds:
            question += f"\nУтвердить проверенные составы выпуска ({len(builds)})?"
        if not revoke and ("*" in objects or "*" in read):
            question += "\nЗвёздочка открывает всю соответствующую область."
        if not messagebox.askyesno("Полномочия", question, parent=self):
            return
        changes = dict(key=key, revoke=revoke)
        if not revoke:
            changes.update(builds=builds, roles=roles, objects=objects, read=read, signer=self.signer.get().strip() or None)
        self.loaded = ""
        run_in_background(self, lambda: self.api.command("permissions", **changes),
                          on_success=lambda _: self.bar.success("Ключ отозван." if revoke else "Права сохранены."),
                          on_error=lambda exc: self.bar.error(str(exc)))
