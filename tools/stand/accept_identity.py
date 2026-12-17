"""Н5 для отзыва самой идентичности одноразового виртуального USB стенда."""
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import time

from accept_guest import lab, window
from accept_timing import bounds, records
from portable_os_admin.admin import revocation_publish
from portable_os_admin.container import ContainerManager


def now():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def measure_guest():
    if os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        raise RuntimeError("Нужна изолированная сеть проверки")
    marker = Path("/home/poa-qa-second/target.log")
    snapshot = Path("lab/guest-path").read_text()
    if not snapshot.startswith("/var/tmp/accept-usb-") or not Path("usb.start.json").is_file():
        raise RuntimeError("Нужен собственный первый запуск виртуального USB")
    owner = lab()
    record = owner.data.media_records[-1]
    if record.employee_id != "demo-qa" or record.is_revoked or record.token_serial:
        raise RuntimeError("Для опыта нужна свежая тестовая идентичность без чипа")
    read = Path("identity-observe.log")
    service = Path("boot-service.log")
    sp.run(["xdotool", "windowfocus", "--sync", window()], check=True)
    with read.open("w") as stream:
        observer = sp.Popen([sys.executable, "-u", "tools/stand/desktop-exchange.py",
                             "observe", "--seconds", "135"], stdout=stream)
    try:
        start = now()
        while now() - start < 45:
            if len(records(read, "received")) >= 5 and len([t for t in records(marker, "key") if t > start]) >= 5:
                break
            time.sleep(.2)
        else:
            raise RuntimeError("Обмен не подтверждён, отзыв не выполнялся")
        time.sleep(2)
        owner.revoke_media(record.media_id, "Испытание Н5")
        revocation_publish.publish_record(owner, record.media_id)
        owner.note_confirmed_revocation(record.media_id)
        ContainerManager().save(owner)
        saved = [line.split() for line in service.read_text().splitlines() if line.startswith("commit identity ")]
        begin, origin = map(float, saved[-1][-2:])
        assert begin > start
        print("identity saved", begin, origin, flush=True)
        while now() < origin + 62:
            if observer.poll() is not None:
                raise RuntimeError("Прерваны наблюдения")
            time.sleep(.2)
        clicks = [t for t in records(marker, "key") if t >= start]
        frames = records(read, "received")
        generated, attempts = records(marker, "frame"), records(read, "attempt")
        assert generated[-1] > origin + 60 and attempts[-1] > origin + 60
        samples, result = bounds(clicks, frames, generated, attempts, origin, begin, 60)
        result_data = dict(origin_type="decision_saved", decision_saved=origin, error=origin-begin+.01,
                           step=1, samples=samples, last_input=clicks[-1], last_frame=frames[-1], result=result)
        Path("identity.json").write_text(json.dumps(result_data, ensure_ascii=False, indent=2))
        print(json.dumps(result, ensure_ascii=False), flush=True)
    finally:
        observer.terminate()
        observer.wait(5)
        owner.scrub()


if __name__ == "__main__":
    measure_guest()
