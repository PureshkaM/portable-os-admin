"""Общие цвета GTK 3 и Tk, без импорта административного приложения."""
from types import SimpleNamespace

_NAMES = ("BACKGROUND SURFACE SURFACE_SUNKEN TEXT TEXT_MUTED SIDEBAR_ACTIVE SELECTED_TEXT "
          "ACCENT ACCENT_ACTIVE PRESSED BORDER FOCUS SUCCESS WARNING DANGER").split()
_THEMES = {
    "dark": "080811 10101C 171727 F5F4FB B6B3C9 2C1C55 B69AFF 7338DB 8144E6 612BB9 817B98 B69AFF 49D4A6 FFC56B FF8A93",
    "light": "F6F5FB FFFFFF F0EEF7 191728 59546D ECE5FF 5C2DBF 6730CC 5825B7 481D99 817990 5C2DBF 087354 8A4B08 B32642",
}


def colours(mode):
    p = SimpleNamespace(**dict(zip(_NAMES, ("#" + c for c in _THEMES[mode].split()))))
    p.TEXT_ON_ACCENT = "#FFFFFF"
    p.EXIT_BG, p.EXIT_HOVER, p.EXIT_DOWN = ("#C32943", "#AC2038", "#90162E")
    p.SIDEBAR = p.SURFACE
    p.INFO = p.FOCUS
    p.TEXT_DISABLED = p.TEXT_MUTED
    return p


def system_mode(settings):
    dark = settings.get_property("gtk-application-prefer-dark-theme")
    name = settings.get_property("gtk-theme-name") or ""
    return "dark" if dark or "dark" in name.lower() else "light"


def action_icon(button):
    """Системный значок дополняет текст, если он доступен в теме GTK."""
    from gi.repository import Gtk
    icon = {"Настройки": "emblem-system-symbolic", "Закрыть сеанс": "system-log-out-symbolic",
            "Светлая тема": "weather-clear-symbolic", "Тёмная тема": "weather-clear-night-symbolic",
            "Завершить сеанс": "system-log-out-symbolic", "Завершить работу": "system-shutdown-symbolic"}.get(button.get_label())
    if icon and Gtk.IconTheme.get_default().has_icon(icon):
        image = Gtk.Image.new_from_icon_name(icon, Gtk.IconSize.BUTTON)
        image.set_margin_end(6)
        button.set_image(image)
        button.set_always_show_image(True)


def css(p):
    return f"""
    window, dialog, .background, stack {{ background-color: {p.BACKGROUND}; color: {p.TEXT}; }}
    label, checkbutton, radiobutton, textview, treeview, menuitem {{
        color: {p.TEXT}; text-shadow: none;
    }}
    button, combobox button, headerbar, notebook > header, treeview header button {{
        color: {p.TEXT}; background: {p.SURFACE}; border: 1px solid {p.BORDER};
        box-shadow: none; text-shadow: none; border-radius: 6px; padding: 6px 12px;
    }}
    button label, button:hover label, button:disabled label {{ color: inherit; }}
    button:hover, menuitem:hover, row:selected, treeview:selected, selection {{
        background: {p.SIDEBAR_ACTIVE}; color: {p.SELECTED_TEXT};
    }}
    entry, spinbutton, textview text {{
        color: {p.TEXT}; background: {p.SURFACE_SUNKEN}; box-shadow: none; caret-color: {p.TEXT};
    }}
    entry, spinbutton {{ border: 1px solid {p.BORDER}; border-radius: 6px; padding: 5px 9px; }}
    entry:focus, button:focus, checkbutton:focus, combobox:focus {{
        outline: 2px solid {p.FOCUS}; outline-offset: -2px; border-color: {p.FOCUS};
    }}
    button.suggested-action, button.Accent-TButton {{
        color: {p.TEXT_ON_ACCENT}; background: {p.ACCENT}; border-color: {p.ACCENT}; font-weight: bold;
    }}
    button.suggested-action:hover, button.Accent-TButton:hover {{ background: {p.ACCENT_ACTIVE}; }}
    button.suggested-action:active, button.Accent-TButton:active {{ background: {p.PRESSED}; }}
    button.Danger-TButton, button.destructive-action {{
        color: {p.TEXT_ON_ACCENT}; background: {p.EXIT_BG}; border-color: {p.EXIT_BG}; font-weight: bold;
    }}
    button.Danger-TButton:hover, button.destructive-action:hover {{ background: {p.EXIT_HOVER}; }}
    button.Danger-TButton:active, button.destructive-action:active {{ background: {p.EXIT_DOWN}; }}
    tooltip, tooltip.background {{ background: {p.TEXT}; border-radius: 6px; }}
    tooltip label {{ color: {p.SURFACE}; padding: 3px 6px; }}
    button.Danger-TButton:focus, button.destructive-action:focus,
    button.suggested-action:focus, button.Accent-TButton:focus {{ outline-color: {p.TEXT_ON_ACCENT}; outline-offset: -4px; }}
    button:disabled, button.Accent-TButton:disabled, button.Danger-TButton:disabled, button.destructive-action:disabled {{
        color: {p.TEXT_MUTED}; background: {p.SURFACE_SUNKEN}; border-color: {p.BORDER};
    }}
    treeview, notebook, menu, list, popover {{ background: {p.SURFACE}; color: {p.TEXT}; }}
    .access-card, .login-card {{ background: {p.SURFACE}; border-radius: 14px; padding: 32px; }}
    .access-heading, .Title-TLabel {{ font-size: 16pt; font-weight: bold; }}
    .compact .access-footer {{ padding: 6px; }}
    .compact .access-card {{ padding: 14px; }}
    .compact .access-heading {{ font-size: 13pt; }}
    .compact button {{ padding: 5px 7px; }}
    .access-caption {{ color: {p.TEXT_MUTED}; }}
    .access-error {{ color: {p.DANGER}; }}
    .access-success {{ color: {p.SUCCESS}; }}
    .access-footer {{ background: {p.SURFACE}; padding: 12px 20px; }}
    """
