"""Настройки приложения, контейнера и доверенных служб."""
from __future__ import annotations

from ..ui import tk
from ..ui import messagebox, ttk

from ...install import leftovers
from .. import theme
from ..widgets import (
    MessageBar,
    add_field,
    error_guard,
    run_in_background,
    section_card,
    section_header,
)


class MaintenanceFrame(ttk.Frame):
    def __init__(self, parent: tk.Widget, app, tab="admin"):
        super().__init__(parent, style="Window.TFrame")
        self.app = app

        self.message_bar = MessageBar(self)
        self.message_bar.pack(side="bottom", fill="x", padx=theme.SPACE_LG, pady=(0, theme.SPACE_MD))

        section_header(self, "Настройки")
        outer = section_card(self, grow=True)
        self.notebook = notebook = ttk.Notebook(outer)
        notebook.pack(fill="both", expand=True)

        admin = ttk.Frame(notebook, style="Card.TFrame", padding=theme.SPACE_MD)
        notebook.add(admin, text="Администратор")
        ttk.Label(admin, text="Контейнер", style="Section.TLabel").pack(anchor="w")
        container = self.app.container
        caption = (f"{container.remote.login.url}  ·  Версия {container.data.vault_version}"
                   if container.remote else container.path.name)
        ttk.Label(admin, text=caption, style="Card.TLabel",
                  wraplength=theme.TEXT_WRAP).pack(anchor="w", pady=theme.SPACE_SM)
        buttons = ttk.Frame(admin, style="Card.TFrame")
        buttons.pack(anchor="w", pady=(0, theme.SPACE_MD))
        ttk.Button(buttons, text="Сменить пароль…", command=self._open_password).pack(side="left")
        self.code_btn = ttk.Button(buttons, text="Мой код обмена", command=self._show_my_code)
        self.code_btn.pack(side="left", padx=theme.SPACE_SM)
        from .permissions import PermissionsDialog
        self.rights_btn = ttk.Button(admin, text="Полномочия…", command=lambda: PermissionsDialog(self, app))
        self.rights_btn.pack(anchor="w", pady=(0, theme.SPACE_SM))
        ttk.Separator(admin).pack(fill="x", pady=theme.SPACE_SM)
        ttk.Label(admin, text="Оформление", style="Section.TLabel").pack(anchor="w")
        theme.switcher(admin, app)

        revocation_page = ttk.Frame(notebook, style="Card.TFrame", padding=theme.SPACE_MD)
        notebook.add(revocation_page, text="Сервер")
        self.revocation_state = ttk.Label(
            revocation_page, text="", style="Card.TLabel", wraplength=theme.TEXT_WRAP
        )
        self.revocation_state.pack(anchor="w", pady=(0, theme.SPACE_SM))

        form = ttk.Frame(revocation_page, style="Card.TFrame")
        form.pack(anchor="w", fill="x")
        self.revocation_url = tk.StringVar(
            value=(container.data.revocation_server_url or (container.remote.login.url if container.remote else ""))
        )
        self.revocation_code = tk.StringVar()
        _, row = add_field(form, 0, "Адрес", self.revocation_url)
        add_field(
            form,
            row,
            "Код знакомства",
            self.revocation_code,
        )
        ttk.Button(
            revocation_page, text="Подключиться", command=self._connect_revocation
        ).pack(anchor="w", pady=(theme.SPACE_SM, 0))
        self._show_revocation_state()

        # Описатель сервера (Э18): адреса узлов, отпечатки TLS и ключ сервера,
        # подписанные рабочим ключом. Носитель берёт его при входе -- так
        # смена адреса или ключей доезжает без перезаписи носителей.
        descriptor = ttk.LabelFrame(revocation_page, text="Описатель сервера",
                                    padding=theme.SPACE_SM)
        descriptor.pack(anchor="w", fill="x", pady=(theme.SPACE_MD, 0))
        self.descriptor_nodes = tk.StringVar(
            value=self.app.session.container.data.revocation_server_url)
        self.descriptor_fallback = tk.StringVar()
        _, row = add_field(descriptor, 0, "Адреса узлов", self.descriptor_nodes)
        _, row = add_field(descriptor, row, "Резервные места", self.descriptor_fallback)
        ttk.Button(descriptor, text="Опубликовать описатель",
                   command=self._publish_descriptor).grid(
            row=row, column=0, columnspan=2, sticky="w", pady=(theme.SPACE_SM, 0))

        from .org_root_tab import build_org_root_tab
        self.org_root_tab = build_org_root_tab(notebook, self)
        leftovers_page = ttk.Frame(notebook, style="Card.TFrame", padding=theme.SPACE_MD)
        notebook.add(leftovers_page, text="Диагностика")
        ttk.Label(leftovers_page, text="Прерванные установки", style="Section.TLabel").pack(anchor="w")
        ttk.Button(leftovers_page, text="Проверить состояние", command=self._check_leftovers).pack(
            anchor="w", pady=theme.SPACE_SM)
        if tab == "server":
            notebook.select(revocation_page)

    def _show_my_code(self):
        from ...config import exchange
        with error_guard(self.message_bar):
            identity = exchange.identity_of(self.app.container)
            self.app.save_container()
            self.clipboard_clear()
            self.clipboard_append(identity.code)
            messagebox.showinfo("Мой код обмена",
                                f"Отпечаток  {identity.fingerprint}\n\n{identity.code}\n\nКод скопирован.",
                                parent=self)

    def _open_password(self) -> None:
        from .password import PasswordFrame

        self.app.show_frame(PasswordFrame)

    def _check_leftovers(self) -> None:
        """Сообщает, что осталось от прерванной установки, и предлагает убрать."""
        found = leftovers.find()
        if not found:
            self.message_bar.success("Незавершённых установок нет, носители не заняты.")
            return
        if not messagebox.askyesno(
            "Найдена незавершённая установка",
            "От прерванной установки остались занятые ресурсы:\n\n"
            + found.describe()
            + "\n\nОсвободить их? Носитель после этого придётся размечать заново — "
            "установка, которую прервали, всё равно не может быть продолжена.",
            icon="warning",
            parent=self,
        ):
            self.message_bar.info("Ресурсы оставлены как есть.")
            return
        remaining = leftovers.clear()
        if remaining:
            self.message_bar.error("Освободить удалось не всё:\n" + remaining.describe())
        else:
            self.message_bar.success(
                "Всё освобождено, носитель можно извлекать или размечать заново."
            )

    def _publish_descriptor(self) -> None:
        from ...admin import access_actions

        container = self.app.session.container
        nodes = self.descriptor_nodes.get().replace(",", " ").split()
        fallback = self.descriptor_fallback.get().replace(",", " ").split()
        if not nodes:
            self.message_bar.error("Нужен хотя бы один адрес узла.")
            return

        def done(serial) -> None:
            self.app.save_container()
            self.message_bar.success(f"Описатель № {serial} опубликован: узлов {len(nodes)}.")

        run_in_background(
            self, lambda: access_actions.publish_descriptor(container, nodes, fallback),
            on_success=done,
            on_error=lambda exc: self.message_bar.error(f"Описатель не опубликован: {exc}"))

    def _show_revocation_state(self) -> None:
        data = self.app.session.container.data
        if data.revocation_public_key_pem.strip():
            self.revocation_state.config(text=f"Адрес сохранён. Связь не проверена. {data.revocation_server_url}")
        else:
            self.revocation_state.config(
                text="Не подключён. Удалённый отзыв носителей недоступен."
            )

    def _connect_revocation(self) -> None:
        """Знакомство с ресурсом отзыва: забрать его ключ и отдать свой.

        Ключ сервера запоминается в контейнере и уезжает на каждый выпускаемый
        носитель. Адрес можно спросить заново в любой момент, а ключ должен
        быть один и тот же у всех носителей организации -- поэтому он здесь, а
        не в конфигурации установки.
        """
        from ...admin import revocation_client

        url = self.revocation_url.get().strip()
        code = self.revocation_code.get().strip()
        if not url.lower().startswith("https://"):
            self.message_bar.error(
                "Адрес сервера должен начинаться с https://"
            )
            return

        container = self.app.session.container
        # Семя ключа полномочий заводится здесь же, если контейнер создан до
        # появления отзыва; сохраняется вместе с остальным ниже.
        seed = container.admin_authority_secret

        def work():
            pem = revocation_client.fetch_public_key(url)
            return pem, revocation_client.enroll(url, seed, code) if code else ""

        def done(result) -> None:
            pem, said = result
            known = container.data.revocation_public_key_pem.strip()
            if known and known != pem.strip():
                # Смена ключа -- это не «переподключение», а другой сервер: все
                # выпущенные носители доверяют прежнему и ответы нового не
                # примут. Молча перезаписать значило бы тихо выключить отзыв.
                self.message_bar.error(
                    "Этот ресурс подписывает не тем ключом, что записан в контейнере. "
                    "Выпущенные носители ответов нового ключа не примут — сначала "
                    "убедитесь, что это тот самый сервер."
                )
                return
            container.data.revocation_server_url = url
            container.data.revocation_public_key_pem = pem
            self.app.save_container()
            self.revocation_code.set("")
            self.revocation_state.config(text=f"Связь подтверждена · {url}")
            self.message_bar.success(said or "Сервер отвечает.")

        self.message_bar.info("Соединяюсь с ресурсом отзыва…")
        run_in_background(
            self, work, done, lambda exc: self.message_bar.error(str(exc))
        )
