"""Проба ввода и изображения на двух выделенных графических экранах X11.

На целевом рабочем столе: python3 desktop-exchange.py target
В отдельном X-сеансе оператора: python3 desktop-exchange.py observe --seconds 310
Для наблюдателя нужны Gtk 3 и xdotool. Вывод времени — CLOCK_BOOTTIME данного узла.
"""
import argparse
import subprocess
import time

import gi

gi.require_version("Gdk", "3.0")
gi.require_version("Gtk", "3.0")
from gi.repository import Gdk, GLib, Gtk  # noqa: E402


def timestamp():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def paint(area, rgb):
    color = Gdk.RGBA(*[value / 255 for value in rgb], 1)
    area.override_background_color(Gtk.StateFlags.NORMAL, color)


# Цвета допускают округление видеокодеком. Правый индикатор меняется сам.
INPUT = [(230, 25, 55), (40, 210, 35)]
FRAMES = [(30, 190, 225), (215, 45, 205), (225, 195, 35)]


def target():
    window = Gtk.Window(title="Проверка рабочего обмена")
    window.connect("destroy", Gtk.main_quit)
    window.fullscreen()
    row = Gtk.Box(homogeneous=True)
    left, right = Gtk.EventBox(), Gtk.EventBox()
    row.add(left)
    row.add(right)
    window.add(row)
    phase = frame = 0

    def click(area, event):
        nonlocal phase
        if event.button == 1 and (event.y >= area.get_allocated_height() / 2) == bool(phase):
            print("input", timestamp(), phase, flush=True)
            phase ^= 1
            paint(left, INPUT[phase])

    def tick():
        nonlocal frame
        frame = (frame + 1) % len(FRAMES)
        paint(right, FRAMES[frame])
        print("frame", timestamp(), frame, flush=True)
        return True

    def receive_key(_window, event):
        if event.keyval == Gdk.KEY_F8:
            print("key", timestamp(), flush=True)
            return True
        return False

    window.connect("key-press-event", receive_key)
    left.connect("button-press-event", click)
    paint(left, INPUT[0])
    tick()
    GLib.timeout_add(450, tick)
    window.show_all()
    window.present()
    Gtk.main()


def match(rgb, palette):
    return next((i for i, sample in enumerate(palette)
                 if max(abs(x - y) for x, y in zip(rgb, sample)) <= 20), None)


def observe(seconds):
    root = Gdk.get_default_root_window()
    width, height = root.get_width(), root.get_height()
    end = timestamp() + seconds
    previous = None
    while timestamp() < end:
        pix = Gdk.pixbuf_get_from_window(root, 0, 0, width, height)
        # Берём разреженную сетку точек. Вводим только когда видны оба индикатора.
        data, stride, channels = pix.get_pixels(), pix.get_rowstride(), pix.get_n_channels()
        points = {0: [], 1: []}
        frames = [0] * len(FRAMES)
        for y in range(12, height, 24):
            for x in range(12, width, 24):
                offset = y * stride + x * channels
                rgb = data[offset:offset + 3]
                phase = match(rgb, INPUT)
                if phase is not None:
                    points[phase].append((x, y))
                frame = match(rgb, FRAMES)
                if frame is not None:
                    frames[frame] += 1
        frame = max(range(len(frames)), key=frames.__getitem__)
        phase = max(points, key=lambda p: len(points[p]))
        if frames[frame] > 16 and len(points[phase]) > 16:
            if frame != previous:
                print("received", timestamp(), frame, flush=True)
                previous = frame
            xs, ys = zip(*points[phase])
            y = min(ys) + (max(ys) - min(ys)) * (3 if phase else 1) // 4
            subprocess.run(["xdotool", "mousemove", str((min(xs) + max(xs)) // 2), str(y),
                            "click", "1"], check=True)
        # F8 продолжает проверять ввод, даже когда видеокадр уже исчез.
        subprocess.run(["xdotool", "key", "F8"], check=True)
        print("attempt", timestamp(), flush=True)
        time.sleep(0.1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("target", "observe"))
    parser.add_argument("--seconds", type=int, default=30)
    args = parser.parse_args()
    if args.role == "target":
        target()
    else:
        observe(args.seconds)
