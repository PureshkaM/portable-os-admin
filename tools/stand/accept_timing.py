"""Два ряда на общей шкале CLOCK_BOOTTIME. Запуск на стенде accept_exchange."""
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import time

from accept_exchange import DATA, DISPLAY, NET, RUN, URL, access_client, ask, lab, now
from measure_stop import measure


def records(path, kind):
    return [float(row.split()[1]) for row in Path(path).read_text().splitlines()
            if row.startswith(kind + " ") and len(row.split()) >= 2]


def last_server(kind):
    rows = [r.split() for r in Path("server.log").read_text().splitlines() if r.startswith(kind + " ")]
    return tuple(map(float, rows[-1][-2:])) if rows else (0, 0)


def bounds(clicks, frames, generated, attempts, origin, begin, limit):
    # Для независимого источника кадров используем контрольные окна по 1 с.
    # Ни один пропуск до последнего подтверждённого успеха не является остановкой.
    import math
    if not attempts or not generated or not begin <= origin:
        raise ValueError("Нет независимых проб или неверная отметка сохранения")
    # Учитываем и хвост опыта. Позднее возобновление обмена нельзя
    # отбросить при обрезке рядов по испытательному пределу.
    stop = math.floor(min(attempts[-1], generated[-1]) - origin)
    if stop < limit + 1 or any(x > origin + stop for x in (*clicks, *frames)):
        raise ValueError("Наблюдения оборвались до подтверждения остановки")
    samples = {}
    for direction, successes in (("input", clicks), ("frames", frames)):
        points = []
        for i in range(-1, stop+1):
            t = origin+i
            if not any(t-1 < x <= t for x in attempts) or not any(t-1 < x <= t for x in generated):
                raise RuntimeError("Пропуск в контрольных пробах")
            points.append([t, any(t-1 < x <= t for x in successes)])
        samples[direction] = points
    result = measure(samples, origin=origin, error=origin-begin+.01, step=1, limit=limit)
    return samples, result


def test(mode):
    if mode not in ("revocation", "offline", "delay"):
        raise ValueError(mode)
    online = mode == "revocation"
    limit = 60 if online else 300
    origin_type = "decision_saved" if online else "last_grant"
    os.environ.update(DISPLAY=DISPLAY, XAUTHORITY=str(RUN/"home/.Xauthority"))
    read = DATA / (mode + "-observe.log")
    info = json.loads((DATA / "config.json").read_text())
    owner = lab()
    admin = access_client.AccessClient(URL, owner.admin_authority_secret)
    owner.scrub()
    assert ask("status")["working"]
    before = now()
    observer = sp.Popen([sys.executable, "-u", "tools/stand/desktop-exchange.py", "observe",
                         "--seconds", str(limit+80)], stdout=read.open("w"))
    nft = ["ip", "netns", "exec", NET, "nft"]
    drop = False
    try:
        until = now() + 55
        while now() < until:
            if (len(records(read, "received")) >= 5 and len([t for t in records("target.log", "key") if t>before]) >= 5
                    and last_server("issued")[0] > before):
                break
            time.sleep(.25)
        else:
            raise RuntimeError("Начало рабочего обмена или выдача не подтверждены")
        print("exchange verified", now(), flush=True)
        if online:
            employee = (DATA/"employee").read_text() if (DATA/"employee").exists() else "employee-qa"
            admin.command("decision", employee=employee, resource="first", media=info["media"], allowed=False)
            begin, origin = last_server("commit decision")
            assert origin > before
        elif mode == "delay":
            Path("hold-renew").touch(exist_ok=False)
            begin, origin = last_server("issued")
            assert admin.overview()["groups"]
        else:
            sp.run(nft+["add", "table", "inet", "accept_loss"], check=True)
            drop = True
            sp.run(nft+["-f", "-"], input=b"add chain inet accept_loss out { type filter hook output priority -20; policy accept; }\nadd rule inet accept_loss out ip daddr 10.0.2.2 tcp dport 14443 drop\n",check=True)
            begin, origin = last_server("issued")
        print(origin_type, origin, "uncertainty", origin-begin, flush=True)
        closed = None
        while now() < origin+limit+2:
            if observer.poll() is not None:
                raise RuntimeError("Наблюдатель остановился")
            if closed is None and not ask("status")["working"]:
                closed = now()
                print("noticed closed", closed, flush=True)
            time.sleep(.25)
        assert closed is not None
        received = ask("status").get("decision_received")
        if mode == "delay":
            assert admin.overview()["groups"]
            assert any(r.startswith("delayed renewal ") and float(r.split()[-1]) > origin
                       for r in Path("server.log").read_text().splitlines())
        if not online:
            assert last_server("issued")[1] == origin
        clicks = [t for t in records("target.log", "key") if t >= before]
        frames = records(read, "received")
        generated = records("target.log", "frame")
        attempts = records(read, "attempt")
        assert generated[-1] > origin+limit and attempts[-1] > origin+limit
        samples, result = bounds(clicks, frames, generated, attempts, origin, begin, limit)
        data = {"received":received, "origin_type":origin_type, origin_type:origin, "error":origin-begin+.01, "step":1,
                "samples":samples, "client_observed_closed":closed, "last_input":clicks[-1],
                "last_frame":frames[-1], "result":result}
        (DATA / (mode + ".json")).write_text(json.dumps(data,ensure_ascii=False,indent=2))
        print(json.dumps(result,ensure_ascii=False), flush=True)
    finally:
        if mode == "delay":
            Path("hold-renew").unlink(missing_ok=True)
        if drop:
            sp.run(nft + ["delete", "table", "inet", "accept_loss"], check=True)
        observer.terminate()
        observer.wait(5)


if __name__ == "__main__":
    test(sys.argv[1])
