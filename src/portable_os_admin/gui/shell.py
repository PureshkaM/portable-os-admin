"""Операции с носителями и отдельная группа действий администратора."""
from __future__ import annotations

from . import theme
from .ui import ttk, using_gtk
from .hints import HINTS

SECTIONS = tuple((key, title, HINTS[title]) for key, title in (
    ("media", "Носители"),
    ("configs", "Конфигурации"),
    ("releases", "Выпуски и группы"),
    ("recovery", "Восстановление"),
    ("settings", "Настройки"),
))


class NavigationShell(ttk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, style="Window.TFrame")
        self.app = app
        self._buttons = {}
        self._active = ""
        sidebar = ttk.Frame(self, style="Sidebar.TFrame", padding=(0, theme.SPACE_MD))
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)
        sidebar.configure(width=228)
        ttk.Label(sidebar, text="Управление", style="SidebarTitle.TLabel").pack(
            anchor="w", padx=theme.SPACE_MD, pady=(0, theme.SPACE_MD))

        actions = ttk.Frame(sidebar, style="Sidebar.TFrame")
        actions.pack(side="bottom", fill="x", padx=theme.SPACE_SM)
        for key, title, _ in SECTIONS:
            target = actions if key == "settings" else sidebar
            item = ttk.Button(target, text=title, style="SidebarItem.TButton",
                              command=lambda k=key: app.show_section(k))
            item.pack(fill="x", padx=0 if target is actions else theme.SPACE_SM, pady=3)
            if using_gtk() and key != "settings":
                item.widget.get_child().set_xalign(0)
            self._buttons[key] = item
        self.theme_btn = theme.toggle_button(actions, app)
        self.theme_btn.pack(fill="x", pady=(theme.SPACE_SM, theme.SPACE_SM))
        self.close_btn = ttk.Button(actions, text="Закрыть сеанс", style="Danger.TButton",
                                    command=app.close_session)
        self.close_btn.pack(fill="x")
        self.content = ttk.Frame(self, style="Window.TFrame")
        self.content.pack(side="left", fill="both", expand=True)

    def mark_active(self, key: str) -> None:
        self._active = key
        for name, widget in self._buttons.items():
            widget.configure(style="SidebarItemActive.TButton" if name == key else "SidebarItem.TButton")


__all__ = ["NavigationShell", "SECTIONS"]
