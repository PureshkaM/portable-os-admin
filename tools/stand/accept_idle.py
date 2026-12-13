"""Ф2.4 на изолированном дисплее accept_exchange. Читаем XScreenSaver как xprintidle."""
import ctypes as c
import json
import os
import subprocess as sp
import time
from pathlib import Path
from accept_exchange import DATA, RUN, DISPLAY, ask, connect, now

os.environ.update(DISPLAY=DISPLAY, XAUTHORITY=str(RUN/"home/.Xauthority"))
from gi import require_version
require_version("Gdk", "3.0")
from gi.repository import Gdk


class Info(c.Structure):
    _fields_ = [("window", c.c_ulong), ("state", c.c_int), ("kind", c.c_int),
                ("until", c.c_ulong), ("idle", c.c_ulong), ("mask", c.c_ulong)]


def reader():
    x = c.CDLL("libX11.so.6")
    ss = c.CDLL("libXss.so.1")
    x.XOpenDisplay.restype = c.c_void_p
    x.XDefaultRootWindow.restype = c.c_ulong
    display = c.c_void_p(x.XOpenDisplay(None))
    if not display:
        raise RuntimeError("Нет выделенного дисплея")
    root = c.c_ulong(x.XDefaultRootWindow(display))
    info = Info()

    def idle():
        if not ss.XScreenSaverQueryInfo(display, root, c.byref(info)):
            raise RuntimeError("Нет данных XScreenSaver")
        return info.idle

    return idle


def run():
    assert json.loads((DATA/"config.json").read_text())["idle_seconds"] == 900
    idle = reader()
    root = Gdk.get_default_root_window()
    connect("second")
    if sp.run(["systemctl", "is-active", "--quiet", "accept-target-second"]).returncode:
        sp.run(["sh", "tools/stand/accept_target.sh", "second"], check=True)
    time.sleep(3)
    window = sp.check_output(["xdotool", "search", "--onlyvisible", "--class", "xfreerdp"], text=True).splitlines()
    if len(window) != 1:
        raise RuntimeError("Нужен единственный тестовый клиент FreeRDP")
    sp.run(["xdotool", "windowfocus", window[0], "key", "F8"], check=True)
    time.sleep(.2)
    assert idle() < 1500
    start = now()-idle()/1000
    count, previous, last = 0, None, None
    samples = []
    print("start", start, flush=True)
    while now() < start+915:
        ms = idle()
        status = ask("status", idle_ms=ms)
        if not status["working"]:
            end = now()
            if status["authenticated"] or status["reason"] != "idle":
                raise RuntimeError("Сеанс прерван по иной причине: " + status["reason"])
            break
        pix = Gdk.pixbuf_get_from_window(root, 3*root.get_width()//4, root.get_height()//2, 1, 1)
        rgb = pix.get_pixels()[:3]
        if count == 0 and not samples:
            print("pixel", list(rgb), root.get_width(), root.get_height(), flush=True)
        if rgb != previous and any(max(abs(a-b) for a,b in zip(rgb,ref))<=20
                                   for ref in ((30,190,225),(215,45,205),(225,195,35))):
            count += 1
            previous = rgb
            last = now()
        if now()-start >= len(samples)*30:
            samples.append([round(now()-start,3), ms, count])
            print(samples[-1], flush=True)
        if now()-start > 20 and not count:
            raise RuntimeError("Нет контрольных кадров")
        time.sleep(.24)
    else:
        raise RuntimeError("Доступ не закрыт")
    keys = [float(s.split()[1]) for s in Path("target.log").read_text().splitlines() if s.startswith("key ")]
    outcome = dict(last_input=start, observed_closed=end, elapsed=end-start, reason=status["reason"],
                   last_frame=last, transitions=count, samples=samples, last_remote_key=keys[-1])
    (DATA/"idle.json").write_text(json.dumps(outcome,indent=2))
    print("elapsed", end-start, "frames", count, "last", last-start)
    assert start-.5 < keys[-1] < start+2 and count > 900 and last-start>895 and 899.95 <= end-start < 905


if __name__ == "__main__":
    run()
