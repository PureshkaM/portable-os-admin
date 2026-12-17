"""Смена пароля без изменения секретов выданных носителей."""
from __future__ import annotations

from ..ui import tk
from ..ui import filedialog, ttk

from ...errors import WeakPasswordError
from .. import theme
from ..widgets import MessageBar, add_field, error_guard


class PasswordFrame(ttk.Frame):
    def __init__(self, parent: tk.Widget, app):
        super().__init__(parent)
        self.app = app

        ttk.Label(
            self,
            text="Смена пароля контейнера",
            font=theme.FONT_TITLE, anchor="center",
        ).pack(fill="x", padx=16, pady=(16, 8))

        form = ttk.Frame(self)
        form.pack(anchor="center", padx=16)
        self.password_var = tk.StringVar()
        self.repeat_var = tk.StringVar()
        # Старый пароль не спрашивается: контейнер открыт, то есть он уже
        # предъявлен в этом сеансе, и другого способа сюда попасть нет.
        add_field(form, 0, "Новый пароль:", self.password_var, show="*", width=30)
        add_field(form, 1, "Повторите пароль:", self.repeat_var, show="*", width=30)

        actions = ttk.Frame(self)
        actions.pack(anchor="center", padx=16, pady=8)
        ttk.Button(actions, text="Сменить пароль", command=self._change).pack(side="left")
        ttk.Button(actions, text="Назад", command=lambda: self.app.show_section("settings")).pack(
            side="left", padx=(8, 0)
        )

        self.theme_btn = theme.toggle_button(actions, app)
        self.theme_btn.pack(side="left")
        self.message_bar = MessageBar(self)
        self.message_bar.pack(fill="x", padx=16)

    def _change(self) -> None:
        password = self.password_var.get()
        repeat = self.repeat_var.get()
        if not password:
            self.message_bar.error("Введите новый пароль.")
            return
        if password != repeat:
            self.message_bar.error("Пароли не совпали.")
            return

        # error_guard, а не голый вызов: правило проекта -- пользователю не
        # показывают traceback. Слабый пароль ловится отдельно, потому что это
        # не ошибка программы, а ответ ей.
        with error_guard(self.message_bar):
            try:
                container = self.app.session.container
                if container.remote and container.remote.hardware:
                    container.remote.change_password(container, password)
                elif container.remote:
                    path = filedialog.asksaveasfilename(parent=self, title="Новый файл личного ключа",
                                                       defaultextension=".pem", confirmoverwrite=False)
                    if not path:
                        return
                    container.remote.change_password(container, password, path)
                else:
                    self.app.container_manager.change_password(container, password)
            except WeakPasswordError as exc:
                self.message_bar.error(str(exc))
                return
            self.password_var.set("")
            self.repeat_var.set("")
            self.message_bar.success("Пароль изменён. Используйте новый файл ключа."
                                     if container.remote and not container.remote.hardware else "Пароль изменён.")
