"""Редактор действий в конфигурации выпуска. Импорт ничего не исполняет."""
from __future__ import annotations

import hashlib
from copy import deepcopy
from pathlib import Path

from ..ui import filedialog, tk, ttk
from .. import theme
from ...install.access.runtime import poa_program

STAGES = {"До запуска": "prepare", "После запуска": "ready", "После остановки": "cleanup"}


class ProgramEditor(tk.Toplevel):
    def __init__(self, parent, config, saved):
        super().__init__(parent)
        self.title("Поведение программы")
        self.transient(parent)
        self.config_data, self.saved = config, saved
        self.profiles = deepcopy(config.programs)
        self.form = ttk.Frame(self, padding=18)
        self.form.pack(fill="both", expand=True)
        self.current = tk.StringVar(value="Новая программа")
        header = ttk.Frame(self.form)
        header.pack(fill="x")
        self.theme_btn = theme.toggle_button(header, parent.winfo_toplevel())
        self.theme_btn.pack(side="right")
        picker = ttk.Combobox(header, state="readonly", textvariable=self.current, width=38,
                              values=["Новая программа", *[p["name"] for p in self.profiles]])
        picker.pack(anchor="w")
        picker.bind("<<ComboboxSelected>>", self._load)
        fields = ttk.Frame(self.form)
        fields.pack(fill="x", pady=8)
        self.variables = {}
        for i, (key, label) in enumerate((("package", "Пакет"), ("name", "Имя профиля"),
                                         ("binary", "Программа в /usr/bin"), ("version", "Версия профиля"))):
            ttk.Label(fields, text=label).grid(row=i, column=0, sticky="w", padx=(0, theme.SPACE_MD))
            var = self.variables[key] = tk.StringVar()
            if key == "package":
                field = ttk.Combobox(fields, textvariable=var, values=config.packages, state="readonly", width=33)
            else:
                field = ttk.Entry(fields, textvariable=var, width=35)
            field.grid(row=i, column=1, sticky="we", pady=theme.SPACE_XS)
        ttk.Label(self.form, text="Не включайте в скрипты пароли, ключи и коды.",
                  style="Warning.TLabel").pack(anchor="w", pady=theme.SPACE_XS)
        self.items = tk.Listbox(self.form, height=5, width=70, exportselection=False)
        self.items.pack(fill="both", expand=True, pady=8)
        row = ttk.Frame(self.form)
        row.pack(fill="x")
        self.stage = tk.StringVar(value="До запуска")
        ttk.Combobox(row, textvariable=self.stage, values=list(STAGES), state="readonly", width=17).pack(side="left")
        self.timeout = tk.StringVar(value="5")
        self.version = tk.StringVar(value="1")
        for label, variable in (("Версия", self.version), ("Секунды", self.timeout)):
            ttk.Label(row, text=label).pack(side="left", padx=4)
            ttk.Entry(row, textvariable=variable, width=5).pack(side="left")
        ttk.Button(row, text="Добавить скрипт…", command=self._add).pack(side="left", padx=4)
        row = ttk.Frame(self.form)
        row.pack(fill="x", pady=(14, 8))
        self.step_buttons = {}
        for label, op in (("Выше", -1), ("Ниже", 1), ("Отключить", 0), ("Убрать шаг", None)):
            button = ttk.Button(row, text=label, command=lambda n=op: self._edit(n))
            button.pack(side="right" if op is None else "left", padx=2)
            self.step_buttons[op] = button
        self.items.bind("<<ListboxSelect>>", self._sync_step)
        self.error = ttk.Label(self.form, foreground=theme.DANGER, wraplength=540)
        self.error.pack(fill="x")
        ttk.Button(self.form, text="Сохранить профиль", style="Accent.TButton", command=self._save).pack(side="right")
        self.remove = ttk.Button(self.form, text="Удалить профиль", style="Danger.TButton", command=lambda: self._save(True))
        self.remove.pack(side="left")
        self._load()

    def _load(self, *_):
        old = next((p for p in self.profiles if p["name"] == self.current.get()), {})
        for key, var in self.variables.items():
            var.set(old.get(key, "1" if key == "version" else ""))
        self.remove.configure(state="normal" if old else "disabled")
        self.actions = old.get("actions", [])
        self._render()

    def _render(self):
        self.items.delete(0, "end")
        for a in self.actions:
            stage = next(label for label, code in STAGES.items() if code == a["event"])
            self.items.insert("end", f"{stage}   v{a['version']}   {a['timeout']} с   {a['sha256'][:12]}   "
                                     + ("включено" if a["enabled"] else "выключено"))

        self._sync_step()

    def _sync_step(self, *_):
        selection = self.items.curselection()
        i = selection[0] if selection else -1
        selected = 0 <= i < len(self.actions)
        for op, button in self.step_buttons.items():
            allowed = selected and 0 <= i + (op or 0) < len(self.actions)
            button.configure(state="normal" if allowed else "disabled")
        can_enable = selected and not self.actions[i]["enabled"]
        self.step_buttons[0].configure(text="Включить" if can_enable else "Отключить")

    def _edit(self, op):
        if not self.items.curselection():
            return
        i = self.items.curselection()[0]
        if op is None:
            del self.actions[i]
        elif not op:
            self.actions[i]["enabled"] = not self.actions[i]["enabled"]
        elif 0 <= i + op < len(self.actions):
            self.actions.insert(i + op, self.actions.pop(i))
            i += op
        self._render()
        if self.actions:
            self.items.selection_set(min(i, len(self.actions)-1))
            self._sync_step()

    def _add(self):
        path = filedialog.askopenfilename(parent=self, title="Действие Python", filetypes=(("Python", "*.py"),))
        if not path:
            return
        try:
            with Path(path).open("rb") as stream:
                raw = stream.read(32769)
            seconds = int(self.timeout.get())
            if not 0 < len(raw) <= 32768 or not 1 <= seconds <= 30:
                raise ValueError
            self.actions.append(dict(event=STAGES[self.stage.get()], enabled=True, timeout=seconds,
                                     version=self.version.get(), sha256=hashlib.sha256(raw).hexdigest(),
                                     python=raw.decode()))
        except (ValueError, OSError):
            self.error.configure(text="Нужен файл UTF-8 до 32 КиБ и время от 1 до 30 секунд.")
            return
        self._render()
        self.items.selection_set(len(self.actions) - 1)
        self._sync_step()

    def _save(self, remove=False):
        items = [p for p in self.profiles if p["name"] != self.current.get()]
        if not remove:
            items.append(dict(actions=self.actions, **{k: v.get().strip() for k, v in self.variables.items()}))
        try:
            poa_program.validate(items, self.config_data.packages)
        except ValueError as exc:
            self.error.configure(text=str(exc))
            return
        self.config_data.programs = items
        self.config_data.validation_status = "unchecked"
        self.saved()
        self.destroy()
