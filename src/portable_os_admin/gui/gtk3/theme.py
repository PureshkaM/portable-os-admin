"""Semantic colours and text roles for the GTK interface."""
from gi.repository import Gdk, Gtk

_provider = None


def apply(root, colours):
    global _provider
    root.widget.get_style_context().add_class("poa-window")
    from ...install.access.runtime import poa_palette
    css = poa_palette.css(colours) + f"""
    .poa-window, .Window-TFrame, .Window-TLabel {{
        background-color: {colours.BACKGROUND};
    }}
    .Card-TFrame, .Card-TLabel, .Card-TCheckbutton, .Card-TRadiobutton {{
        background-color: {colours.SURFACE};
    }}
    .Sunken-TFrame, .Sunken-TLabel, .Sunken-TCheckbutton, .Sunken-TRadiobutton {{
        background-color: {colours.SURFACE_SUNKEN};
    }}
    .Sidebar-TFrame {{
        background-color: {colours.SIDEBAR};
    }}
    .SidebarTitle-TLabel, .Section-TLabel, .SectionSunken-TLabel {{
        font-weight: bold;
    }}
    button.SidebarItem-TButton, button.SidebarItemActive-TButton {{
        padding: 10px 14px; border: 0; border-radius: 7px;
    }}
    button.SidebarItem-TButton {{ background: {colours.SIDEBAR}; color: {colours.TEXT}; }}
    button.SidebarItem-TButton:hover, button.SidebarItemActive-TButton {{
        background: {colours.SIDEBAR_ACTIVE}; color: {colours.SELECTED_TEXT};
    }}
    .login-card {{
        border: 1px solid {colours.SURFACE_SUNKEN};
        border-radius: 20px;
        box-shadow: 0 8px 24px alpha({colours.BORDER}, .12);
    }}
    .login-card .login-emblem {{
        background: {colours.SIDEBAR_ACTIVE}; color: {colours.SELECTED_TEXT};
        border-radius: 20px; padding: 16px;
    }}
    .login-card button {{ padding: 10px 16px; border-radius: 9px; }}
    .login-card button.login-secondary {{
        background: {colours.SURFACE_SUNKEN}; color: {colours.TEXT};
        border-color: {colours.SURFACE_SUNKEN};
    }}
    .login-card button.login-secondary:hover {{
        background: {colours.SIDEBAR_ACTIVE}; color: {colours.SELECTED_TEXT};
    }}
    .login-card button image {{ color: inherit; }}
    notebook > header {{ padding: 3px; }}
    notebook > header > tabs > tab {{ padding: 8px 10px; margin: 0; }}
    notebook > header > tabs > tab:checked {{ box-shadow: inset 0 -3px {colours.FOCUS}; }}
    notebook > header > tabs > tab:checked label {{ color: {colours.SELECTED_TEXT}; font-weight: bold; }}
    .SidebarTitle-TLabel {{ font-size: 13pt; padding: 6px 0; }}
    treeview header button {{ border-radius: 0; padding: 7px 5px; border-width: 0 0 1px; }}
    .Hint-TLabel, .HintSunken-TLabel, .Muted-TLabel {{
        color: {colours.TEXT_MUTED};
    }}
    .Warning-TLabel, .WarningSunken-TLabel {{
        color: {colours.WARNING};
    }}
    .Title-TLabel {{
        font-size: 15pt;
        font-weight: bold;
    }}
    """
    if _provider is not None:
        _provider.load_from_data(css.encode())
        return _provider
    provider = Gtk.CssProvider()
    provider.load_from_data(css.encode())
    Gtk.StyleContext.add_provider_for_screen(
        Gdk.Screen.get_default(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION,
    )
    _provider = provider
    return provider
