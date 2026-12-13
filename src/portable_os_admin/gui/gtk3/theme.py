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
    notebook > header > tabs > tab {{ padding: 8px 10px; }}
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
