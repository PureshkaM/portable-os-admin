"""Одна форма управления личным ключом и PIN Рутокен Flash."""
from .. import theme
from ..ui import filedialog, messagebox, tk, ttk
from ..widgets import MessageBar, add_field, run_in_background
from ...admin import token_tool, access_actions
from ...rutoken import TokenError

OPS = {"Смена PIN администратора": "change-so", "Смена PIN пользователя": "change-pin",
       "Создание ключа": "provision", "Экспорт открытого ключа": "export",
       "Разблокировка PIN": "unblock", "Сброс PIN пользователя": "reset-pin"}


def show_token(parent, *, flash, recovery=False):
    try:
        serial, info = token_tool.inventory(flash)
        record = None
        if recovery:
            records = [r for r in parent.app.container.data.media_records
                       if r.token_serial == serial and not r.is_revoked and r.employee_id]
            if len(records) != 1:
                raise TokenError("Не найдена единственная действующая выдача этого токена.")
            record = records[0]
        TokenDialog(parent, serial, info, flash, record)
    except (TokenError, OSError) as exc:
        parent.message_bar.error(str(exc))


class TokenDialog(tk.Toplevel):
    def __init__(self, parent, serial, info, flash, record=None):
        super().__init__(parent)
        self.title("Рутокен Flash" if flash else "Личный Рутокен")
        self.transient(parent.winfo_toplevel())
        self.grab_set()
        self.serial, self.flash, self.record = serial, flash, record
        self.busy = False
        self.protocol("WM_DELETE_WINDOW", self._close)
        self.current, self.new, self.repeat = (tk.StringVar() for _ in range(3))
        body = ttk.Frame(self, padding=theme.SPACE_MD)
        body.pack(fill="both", expand=True)
        title = ("Рутокен Flash" if flash else "Личный Рутокен") + " · " + serial
        ttk.Label(body, text=title, style="Title.TLabel").pack()
        ttk.Label(body, text=f"Осталось попыток   ·   пользователь {info.ulUserRetryCountLeft}"
                  f"   ·   администратор {info.ulAdminRetryCountLeft}").pack(pady=8)
        if record:
            ttk.Label(body, text=f"{record.owner} · {record.employee_id}").pack()
        ops = [k for k,v in OPS.items() if not flash or (v in ("unblock","reset-pin")) == bool(record)]
        self.operation = tk.StringVar(value=ops[0])
        self.choose = ttk.Combobox(body, textvariable=self.operation, values=ops, state="readonly", width=33)
        self.choose.pack(fill="x", pady=(12, 16))
        self.choose.bind("<<ComboboxSelected>>", self._render)
        self.form = ttk.Frame(body)
        self.form.pack()
        self.bar = MessageBar(body)
        self.bar.pack(fill="x", pady=6)
        self.apply = ttk.Button(body, text="Применить", command=self._apply, style="Accent.TButton")
        self.apply.pack(side="right")
        ttk.Button(body, text="Закрыть", command=self._close).pack(side="left")
        self._render()

    def _clear(self):
        for value in (self.current, self.new, self.repeat):
            value.set("")

    def _close(self):
        if not self.busy:
            self._clear()
            self.destroy()

    def _render(self, *_):
        self._clear()
        for w in self.form.winfo_children():
            w.destroy()
        op = OPS[self.operation.get()]
        so = op in ("reset-pin", "unblock", "change-so")
        label = {"provision": "Создать ключ", "export": "Экспортировать", "unblock": "Разблокировать",
                 "reset-pin": "Сбросить PIN"}.get(op, "Сменить PIN")
        self.apply.configure(text=label)
        add_field(self.form, 0, "PIN администратора" if so else "PIN пользователя", self.current, show="*")
        if op in ("change-pin","change-so","reset-pin"):
            add_field(self.form, 1, "Новый PIN", self.new, show="*")
            add_field(self.form, 2, "Повторите PIN", self.repeat, show="*")

    def _apply(self):
        if self.busy:
            return
        name = self.operation.get()
        op = OPS[name]
        path = None
        if op == "export" or (op == "provision" and not self.flash):
            path = filedialog.asksaveasfilename(parent=self, title="Открытый ключ", defaultextension=".pem")
            if not path:
                return
        text = f"{name} · {self.serial}"
        if self.record:
            text += f"\nЛичность владельца {self.record.employee_id} проверена?"
        if not messagebox.askyesno("Рутокен", text, parent=self, default="no"):
            return
        values = self.current.get(), self.new.get(), self.repeat.get()
        self._clear()
        self.busy = True
        self.apply.configure(state="disabled")
        self.choose.configure(state="disabled")
        self.bar.info("Операция с токеном…")
        container = self.master.app.container if self.record else None

        def work():
            if self.record:
                if self.record.is_revoked or not container.data.revocation_server_url.startswith("https://"):
                    raise TokenError("Нужны действующая выдача и защищённое соединение с сервером.")
                reply = access_actions.client(container).command(
                    "recovery", media=self.record.media_id, pin_action=op,
                    employee=self.record.employee_id, device=self.record.device_public_key_b64)
                if reply.get("authorized") is not True:
                    raise TokenError("Действующая выдача не подтверждена сервером.")
            token_tool.operate(op, self.serial, self.flash, *values, public=path)

        def finish(error):
            self.busy = False
            message = str(error) if error else "Операция завершена."
            if not error and self.record:
                container.record_event("token_pin", self.record.media_id, name)
                try:
                    self.master.app.save_container()
                except Exception:
                    error = True
                    message = "PIN обслужен. Сохранение записи на сервере не подтверждено."
            if error:
                self.master.message_bar.error(message)
            else:
                self.master.message_bar.success(message)
            self._close()

        run_in_background(self, work, on_success=lambda _:finish(None), on_error=finish)
