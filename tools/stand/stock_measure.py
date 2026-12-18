"""Два ряда проб QEMU/xrdp, привязанные к решению удалённого сервера."""
from __future__ import annotations

import json
from pathlib import Path
import socket
import subprocess as sp
import sys
import time

from accept_guest import window
from accept_timing import bounds, records

TARGET = Path("/home/poa-qa-second/target.log")


def now():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def offset():
    points = []
    with socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(4)
        channel.connect("bridge/clock")
        with channel.makefile("rb") as stream:
            for _ in range(6):
                before = now()
                channel.sendall(b"time\n")
                remote = float(stream.readline(64))
                after = now()
                points.append([before-remote, after-remote])
    return min(points, key=lambda x: x[1]-x[0])


def observe(folder, seconds):
    folder.mkdir(mode=0o700)
    sp.run(["xdotool", "windowfocus", "--sync", window()], check=True)
    log = folder / "observed"
    start = now()
    with log.open("x") as stream:
        obs = sp.Popen([sys.executable, "-u", "tools/stand/desktop-exchange.py",
                        "observe", "--seconds", str(seconds)], stdout=stream)
    samples = []
    try:
        while obs.poll() is None:
            try:
                samples.append([now(), *offset()])
            except (OSError, ValueError):
                print("Нет данных о смещении часов", flush=True)
            if not (folder/"ready").exists() and TARGET.exists() and len(records(log, "received")) >= 5:
                if len([t for t in records(TARGET, "key") if t >= start]) >= 5:
                    (folder/"ready").write_text(str(now()))
                    print("Подтверждены ввод и кадры", now(), flush=True)
            if (folder/"stop").exists():
                break
            time.sleep(2)
    finally:
        if obs.poll() is None:
            obs.terminate()
            obs.wait(5)
        (folder/"clock.json").write_text(json.dumps(samples))
        for kind in ("key", "frame"):
            (folder/kind).write_text(json.dumps([t for t in records(TARGET, kind) if t >= start]))


def report(folder, begin, end, limit):
    clocks = json.loads((folder/"clock.json").read_text())
    observed = folder / "observed"
    if not clocks or not begin <= end or limit not in (60, 300):
        raise ValueError("Нет сверки времени или неверный предел")
    low = min(row[1] for row in clocks)
    high = max(row[2] for row in clocks)
    earliest = begin + low
    latest = end + high
    if (clocks[0][0] > earliest or clocks[-1][0] < latest + limit
            or any(b[0]-a[0] > 6 for a,b in zip(clocks, clocks[1:]))):
        raise ValueError("Недостаточно контрольных отметок для всего опыта")
    keys = json.loads((folder/"key").read_text())
    generated = json.loads((folder/"frame").read_text())
    frames = records(observed, "received")
    attempts = records(observed, "attempt")
    if min(len(keys),len(frames)) < 5 or min(generated[-1], attempts[-1]) <= latest+limit:
        raise ValueError("Недостаточно независимых проб")
    samples, outcome = bounds(keys, frames, generated, attempts, latest, earliest, limit)
    origin = "decision_saved" if limit == 60 else "last_grant"
    data = {"origin_type":origin, origin:latest, "step":1, "error":latest-earliest+.01, "result":outcome,
            "server_interval":[begin,end], "offset_bounds":[low,high], "last_input":keys[-1],
            "last_frame":frames[-1], "samples":samples}
    (folder/"result.json").write_text(json.dumps(data, ensure_ascii=False, indent=2))
    print(json.dumps(outcome, ensure_ascii=False))


if __name__ == "__main__":
    folder = Path(sys.argv[2])
    if sys.argv[1] == "observe":
        observe(folder, int(sys.argv[3]))
    elif sys.argv[1] == "report":
        report(folder, float(sys.argv[3]), float(sys.argv[4]), int(sys.argv[5]))
