import os
import pytest
from portable_os_admin.install.access.runtime import poa_palette


def lum(colour):
    channels = [int(colour[n:n+2], 16)/255 for n in (1, 3, 5)]
    return sum(k*(x/12.92 if x <= .04045 else ((x+.055)/1.055)**2.4)
               for k, x in zip((.2126, .7152, .0722), channels))


@pytest.mark.parametrize("mode", ["light", "dark"])
def test_contrast(mode):
    p = poa_palette.colours(mode)
    for fg, bg, minimum in [(p.TEXT, p.SURFACE, 4.5), (p.TEXT_MUTED, p.BACKGROUND, 4.5),
                            (p.SELECTED_TEXT, p.SIDEBAR_ACTIVE, 4.5), (p.TEXT_ON_ACCENT, p.ACCENT, 4.5),
                            (p.BORDER, p.SURFACE_SUNKEN, 3), (p.FOCUS, p.SURFACE, 3)]:
        a, b = sorted([lum(fg), lum(bg)])
        assert (b+.05)/(a+.05) >= minimum


@pytest.mark.skipif(not os.environ.get("DISPLAY"), reason="нужен X11")
def test_switch_theme_preserves_input(monkeypatch, tmp_path):
    from portable_os_admin.gui import theme, preferences
    from portable_os_admin.gui.app import PortableOSAdminGUI
    monkeypatch.setattr(preferences, "_path", lambda: tmp_path/"settings")
    app = PortableOSAdminGUI()
    try:
        frame = app._current_frame
        frame.password_var.set("example")
        for label in ("Тёмная", "Светлая"):
            theme.select(app, label)
            app.update()
            assert frame is app._current_frame and frame.password_var.get() == "example"
            assert preferences.get("theme") == theme.MODES[label]
            assert theme.BACKGROUND == poa_palette.colours(theme.MODES[label]).BACKGROUND
    finally:
        app.destroy()


def test_close_button_contrast():
    for mode in ("light", "dark"):
        p = poa_palette.colours(mode)
        for bg in (p.EXIT_BG, p.EXIT_HOVER, p.EXIT_DOWN):
            assert (lum(p.TEXT_ON_ACCENT)+.05)/(lum(bg)+.05) >= 4.5
