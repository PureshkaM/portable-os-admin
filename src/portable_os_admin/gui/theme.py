"""One place that decides how the interface looks.

Before this existed, colours and font sizes were written inline wherever a
widget was created -- "#777777" here, ("TkDefaultFont", 13, "bold") there --
so the same idea (a hint, a heading, a warning) was spelled slightly
differently on each screen, and changing any of it meant hunting through five
files.

Three rules the values below follow, and the reasons, since they are what
makes an interface readable rather than merely colourful:

**A scale, not arbitrary numbers.** Spacing comes from a 4-pixel step and font
sizes from four fixed roles. Two elements are either the same distance apart or
visibly different, never three pixels off -- the near-miss is what reads as
sloppy.

**Contrast carries meaning.** Body text is nearly black on near-white; muted
text is grey enough to recede but still passes contrast for reading; the accent
colour appears on exactly one thing per screen -- the button that continues the
work. A second accent would mean neither is the answer.

**Surfaces separate content from chrome.** The step content sits on a white
card against a grey window, so where the form begins and ends is visible
without drawing a single border.

Everything is plain ttk, since the packaging constraint (see
README, раздел «Архитектура» "Упаковка") rules out any widget toolkit from PyPI.
"""
from __future__ import annotations


from .ui import tk
from .ui import ttk
from .ui import using_gtk

# ----------------------------------------------------------------------
# Palette
# ----------------------------------------------------------------------
from ..install.access.runtime import poa_palette
from . import preferences

MODES = {"Как в системе": "system", "Светлая": "light", "Тёмная": "dark"}
_palette = poa_palette.colours("light")


def __getattr__(name):
    return getattr(_palette, name)


def select(root, option):
    while root.master is not None:
        root = root.master
    previous = _palette
    preferences.set_value("theme", MODES[option])
    apply(root, MODES[option])
    mapping = {getattr(previous, key): getattr(_palette, key) for key in
               ("BACKGROUND", "SURFACE", "SURFACE_SUNKEN", "TEXT", "TEXT_MUTED", "BORDER",
                "ACCENT", "SUCCESS", "DANGER", "WARNING", "FOCUS")}
    _sync_controls(root, mapping)


def _sync_controls(parent, mapping):
    for widget in parent.winfo_children():
        if getattr(widget, "_theme_switch", False):
            widget.configure(text=_toggle_text())
        # Цвета, заданные непосредственно элементу, имеют приоритет над CSS.
        for option in ("background", "foreground", "highlightbackground"):
            try:
                value = widget.cget(option)
            except (tk.TclError, KeyError):
                continue
            if isinstance(value, str) and value in mapping:
                widget.configure(**{option: mapping[value]})
        if hasattr(widget, "_theme_tags"):
            for name, colour in widget._theme_tags.items():
                widget.tag_configure(name, foreground=getattr(_palette, colour))
        if hasattr(widget, "_theme_preference"):
            widget._theme_preference.set(_mode_label())
        _sync_controls(widget, mapping)


def _next_theme():
    return "Светлая" if _active_mode == "dark" else "Тёмная"


def _toggle_text():
    return _next_theme() + " тема"


def toggle_button(parent, root):
    button = ttk.Button(parent, text=_toggle_text(), command=lambda: select(root, _next_theme()))
    button._theme_switch = True
    return button


def _mode_label():
    current = preferences.get("theme", "system")
    return next((k for k, v in MODES.items() if v == current), "Как в системе")


_active_mode = "light"


# ----------------------------------------------------------------------
# Spacing, on a 4px step
# ----------------------------------------------------------------------
SPACE_XS = 4
SPACE_SM = 8
SPACE_MD = 16
SPACE_LG = 24
SPACE_XL = 32

#: Longest line of body text, in pixels. Beyond roughly this width the eye
#: loses the start of the next line, which is why prose here wraps well before
#: the window edge instead of filling it.
TEXT_WRAP = 620
#: For text in the second column of a form, which already starts well to the
#: right of the card's edge. Using the full width there pushed the last words
#: of a long hint off the card entirely.
# 440, а не 520: на экранах с длинными подписями («Мин. длина пароля
# пользователя:», «Разных машин на носитель:») колонка полей начинается
# примерно с x=510, и подсказка шириной 520 уезжала за правый край карточки --
# обрезанными оказывались все длинные подсказки шага «Диск и шифрование», а не
# какая-то одна. Замерено на окне 1040x700, том самом, которым приложение
# открывается.
HINT_WRAP = 440

# ----------------------------------------------------------------------
# Type scale: four roles, no more
# ----------------------------------------------------------------------
FONT_TITLE = ("TkDefaultFont", 15, "bold")
FONT_SECTION = ("TkDefaultFont", 10, "bold")
FONT_BODY = ("TkDefaultFont", 10)
FONT_SMALL = ("TkDefaultFont", 9)
FONT_MONO = ("TkFixedFont", 10)


def apply(root: tk.Misc, mode=None):
    """Apply the desktop theme for the selected interface."""
    mode = mode or preferences.get("theme", "system")
    if mode not in ("light", "dark"):
        if using_gtk():
            from gi.repository import Gtk
            mode = poa_palette.system_mode(Gtk.Settings.get_default())
        else:
            mode = "light"
    global _active_mode, _palette
    _active_mode = mode
    _palette = poa_palette.colours(mode)
    if using_gtk():
        from .gtk3 import theme as gtk_theme

        return gtk_theme.apply(root, _palette)

    p = _palette
    style = ttk.Style(root)
    style.theme_use("clam")

    try:
        root.configure(background=p.BACKGROUND)
    except tk.TclError:
        # A frame, not a toplevel. Harmless: its own background is set below.
        pass

    # The default is the *content* surface, not the window's.
    #
    # Deliberately this way round. Almost every widget in this application is
    # drawn inside a card -- forms, tables, checkboxes, the lot -- while only
    # the wizard's own chrome sits on the window behind it. Defaulting to the
    # window colour meant every one of those had to name a style, and the ones
    # that were missed showed as grey rectangles on white. Now the exceptions
    # are the few pieces of chrome, which are named explicitly and are all in
    # one file.
    style.configure(".", background=p.SURFACE, foreground=p.TEXT, font=FONT_BODY)

    style.configure("TFrame", background=p.SURFACE)
    style.configure("TLabel", background=p.SURFACE, foreground=p.TEXT, font=FONT_BODY)
    style.configure("TCheckbutton", background=p.SURFACE, foreground=p.TEXT, font=FONT_BODY)
    style.configure("TRadiobutton", background=p.SURFACE, foreground=p.TEXT, font=FONT_BODY)

    # The chrome around the content: the window itself, the step rail, the
    # footer holding the navigation buttons.
    style.configure("Window.TFrame", background=p.BACKGROUND)
    style.configure("Window.TLabel", background=p.BACKGROUND, foreground=p.TEXT)

    # -- боковая навигация --------------------------------------------
    #
    # Своя поверхность, темнее содержимого: так видно, где кончается «где я» и
    # начинается «над чем я работаю», без единой разделительной линии. Активный
    # раздел отмечен не цветом текста, а заливкой -- цвет текста в списке уже
    # занят различием «раздел» и «выход из сеанса».
    style.configure("Sidebar.TFrame", background=p.SIDEBAR)
    style.configure(
        "SidebarTitle.TLabel", background=p.SIDEBAR, foreground=p.TEXT, font=FONT_SECTION
    )
    for style_name, bg, fg in (("SidebarItem.TButton", p.SIDEBAR, p.TEXT),
                               ("SidebarItemActive.TButton", p.SIDEBAR_ACTIVE, p.SELECTED_TEXT)):
        style.configure(style_name, anchor="center", background=bg, bordercolor=bg, lightcolor=bg,
                        darkcolor=bg, foreground=fg, padding=(SPACE_MD, SPACE_SM))
        style.map(style_name, background=[("active", p.SIDEBAR_ACTIVE)], foreground=[("active", p.SELECTED_TEXT)])
    style.configure("Danger.TButton", background=p.EXIT_BG, foreground=p.TEXT_ON_ACCENT,
                    focuscolor=p.TEXT_ON_ACCENT, bordercolor=p.EXIT_BG, font=FONT_SECTION)
    style.map("Danger.TButton", background=[("disabled", p.SURFACE_SUNKEN), ("pressed", p.EXIT_DOWN),
                                           ("active", p.EXIT_HOVER)],
              bordercolor=[("disabled", p.BORDER)],
              foreground=[("disabled", p.TEXT_MUTED), ("active", p.TEXT_ON_ACCENT)])
    style.configure("Tip.TLabel", background=p.TEXT, foreground=p.SURFACE, padding=SPACE_SM)

    # -- вкладки -------------------------------------------------------
    #
    # Заведены вместе с окном свойств (17.09.2026). Без своего стиля «clam»
    # рисует вкладки в собственных серо-клетчатых тонах поверх нашей темы --
    # окно выглядело бы вставленным из другой программы.
    style.configure("TNotebook", tabposition="n", background=p.BACKGROUND, borderwidth=0, tabmargins=(0, 0, 0, 0))
    style.configure(
        "TNotebook.Tab",
        background=p.BACKGROUND,
        foreground=p.TEXT_MUTED,
        padding=(SPACE_MD, SPACE_SM),
        font=FONT_BODY,
        borderwidth=0,
    )
    style.map(
        "TNotebook.Tab",
        background=[("selected", p.SURFACE)],
        foreground=[("selected", p.TEXT)],
        expand=[("selected", (0, 0, 0, 0))],
    )

    # -- surfaces ------------------------------------------------------
    for suffix, colour in (("Card", p.SURFACE), ("Sunken", p.SURFACE_SUNKEN)):
        style.configure(f"{suffix}.TFrame", background=colour)
        style.configure(f"{suffix}.TLabel", background=colour, foreground=p.TEXT)
        style.configure(f"{suffix}.TCheckbutton", background=colour, foreground=p.TEXT)
        style.configure(f"{suffix}.TRadiobutton", background=colour, foreground=p.TEXT)

    # Disabled controls keep their surface and only lose contrast.
    #
    # clam substitutes its own grey background when a widget goes disabled,
    # which on a white card drew a grey block behind every greyed-out label --
    # so a section switched off (the kiosk options on a console system) looked
    # like a rendering fault rather than like something inactive.
    disabled_bg = [("disabled", p.SURFACE)]
    disabled_fg = [("disabled", p.TEXT_DISABLED)]
    for name in ("TLabel", "TCheckbutton", "TRadiobutton"):
        style.map(name, background=disabled_bg, foreground=disabled_fg)
        style.map(f"Card.{name}", background=disabled_bg, foreground=disabled_fg)
    for name in ("Hint.TLabel", "Muted.TLabel", "Section.TLabel"):
        style.map(name, background=disabled_bg, foreground=disabled_fg)
    style.map(
        "Sunken.TLabel",
        background=[("disabled", p.SURFACE_SUNKEN)],
        foreground=disabled_fg,
    )
    for name in ("Sunken.TCheckbutton", "Sunken.TRadiobutton", "HintSunken.TLabel"):
        style.map(
            name, background=[("disabled", p.SURFACE_SUNKEN)], foreground=disabled_fg
        )

    # -- text roles ----------------------------------------------------
    style.configure("Title.TLabel", font=FONT_TITLE, background=p.SURFACE)
    style.configure("Section.TLabel", font=FONT_SECTION, background=p.SURFACE)
    style.configure("SectionSunken.TLabel", font=FONT_SECTION, background=p.SURFACE_SUNKEN)
    style.configure("Hint.TLabel", font=FONT_SMALL, foreground=p.TEXT_MUTED, background=p.SURFACE)
    style.configure(
        "HintSunken.TLabel", font=FONT_SMALL, foreground=p.TEXT_MUTED, background=p.SURFACE_SUNKEN
    )
    style.configure("Muted.TLabel", foreground=p.TEXT_MUTED, background=p.SURFACE)
    style.configure("Warning.TLabel", foreground=p.WARNING, background=p.SURFACE, font=FONT_SMALL)
    style.configure("WarningSunken.TLabel", foreground=p.WARNING, background=p.SURFACE_SUNKEN, font=FONT_SMALL)

    # -- buttons -------------------------------------------------------
    style.configure(
        "TButton",
        background=p.SURFACE,
        foreground=p.TEXT,
        bordercolor=p.BORDER,
        focuscolor=p.ACCENT,
        padding=(SPACE_MD, SPACE_SM),
        font=FONT_BODY,
    )
    style.map(
        "TButton",
        background=[("active", p.SIDEBAR_ACTIVE), ("disabled", p.SURFACE_SUNKEN)],
        foreground=[("disabled", p.TEXT_DISABLED)],
    )

    #: The primary action. Exactly one of these is visible at a time.
    style.configure(
        "Accent.TButton",
        background=p.ACCENT,
        foreground=p.TEXT_ON_ACCENT,
        bordercolor=p.ACCENT,
        # Рамка фокуса -- светлая, иначе её нет вовсе: производные стили
        # наследуют `focuscolor` от `TButton`, а там он равен p.ACCENT, то есть
        # фону этой самой кнопки. Проверено на живом Tk: до правки
        # `lookup("Accent.TButton", "focuscolor")` возвращал тот же #2c5fb8, и
        # пользователь, дошедший до главной кнопки табом, не видел, что стоит
        # на ней.
        focuscolor=p.TEXT_ON_ACCENT,
        padding=(SPACE_MD, SPACE_SM),
        font=FONT_SECTION,
    )
    style.map(
        "Accent.TButton",
        background=[("active", p.ACCENT_ACTIVE), ("disabled", p.SURFACE_SUNKEN)],
        foreground=[("disabled", p.TEXT_MUTED)],
    )

    #: A destructive or leaving action: present, deliberately quiet.
    style.configure(
        "Quiet.TButton", background=p.BACKGROUND, foreground=p.TEXT_MUTED, bordercolor=p.BORDER,
        padding=(SPACE_MD, SPACE_SM),
    )
    style.map("Quiet.TButton", background=[("active", p.SIDEBAR_ACTIVE)], foreground=[("active", p.TEXT)])

    # -- inputs --------------------------------------------------------
    for name in ("TEntry", "TCombobox", "TSpinbox"):
        style.configure(
            name,
            fieldbackground=p.SURFACE,
            background=p.SURFACE,
            foreground=p.TEXT,
            bordercolor=p.BORDER,
            lightcolor=p.BORDER,
            darkcolor=p.BORDER,
            insertcolor=p.TEXT,
            padding=SPACE_XS,
        )
        style.map(
            name,
            bordercolor=[("focus", p.ACCENT)],
            lightcolor=[("focus", p.ACCENT)],
            fieldbackground=[("disabled", p.SURFACE_SUNKEN), ("readonly", p.SURFACE_SUNKEN)],
            foreground=[("disabled", p.TEXT_DISABLED)],
        )

    style.configure(
        "Treeview",
        background=p.SURFACE,
        fieldbackground=p.SURFACE,
        foreground=p.TEXT,
        bordercolor=p.BORDER,
        rowheight=24,
    )
    style.configure("Treeview.Heading", background=p.SURFACE_SUNKEN, foreground=p.TEXT, font=FONT_SECTION)
    style.map("Treeview", background=[("selected", p.ACCENT)], foreground=[("selected", p.TEXT_ON_ACCENT)])

    style.configure("TLabelframe", background=p.SURFACE, bordercolor=p.BORDER)
    style.configure("TLabelframe.Label", background=p.SURFACE, foreground=p.TEXT, font=FONT_SECTION)

    style.configure(
        "TProgressbar", background=p.ACCENT, troughcolor=p.SURFACE_SUNKEN, bordercolor=p.BORDER, thickness=6
    )
    style.configure("TSeparator", background=p.BORDER)
    style.configure("TScrollbar", background=p.SURFACE_SUNKEN, troughcolor=p.BACKGROUND, bordercolor=p.BORDER)

    return style


def fixed_font(size: int = 10):
    """A monospaced font for anything that must line up column by column."""
    if using_gtk():
        return ("TkFixedFont", size)

    from .ui import font as tkfont

    font = tkfont.nametofont("TkFixedFont").copy()
    font.configure(size=size)
    return font


def switcher(parent, root):
    row = ttk.Frame(parent, style="Card.TFrame")
    row.pack(anchor="w", pady=SPACE_MD)
    ttk.Label(row, text="Тема", style="Card.TLabel").pack(side="left", padx=(0, SPACE_SM))
    var = tk.StringVar(value=_mode_label())
    combo = ttk.Combobox(row, textvariable=var, state="readonly", values=list(MODES), width=18)
    combo._theme_preference = var
    combo.pack(side="left")
    combo.bind("<<ComboboxSelected>>", lambda _: select(root, var.get()))
