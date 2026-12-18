"""Два входа из выделенного QEMU и выход только к стендовому RDP.

Обе стороны SSH подключаются к закрытым Unix-сокетам. Гостевой сети
не передаются ни каталог хоста, ни сокет административного управления.
"""
from __future__ import annotations

import asyncio
import contextlib
import os
from pathlib import Path
import time

from accept_roles import database

HERE = Path("e2e")
LIMIT = 16


def now():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


async def bridge(reader, writer, dest, tag):
    async def pump(source, sink):
        while data := await source.read(65536):
            sink.write(data)
            await sink.drain()
        if sink.can_write_eof():
            sink.write_eof()

    if tag in ("rdp", "windows") and not writer.get_extra_info("peername")[0].startswith("10.9.0."):
        writer.close()
        return
    try:
        remote, output = await asyncio.wait_for(dest(), timeout=6)
        try:
            print("open", tag, now(), flush=True)
            tasks = [asyncio.create_task(pump(reader, output)), asyncio.create_task(pump(remote, writer))]
            try:
                if tag == "tls":
                    await asyncio.gather(*tasks)
                else:
                    await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            output.close()
    except (OSError, asyncio.TimeoutError):
        print("unavailable", tag, now(), flush=True)
    finally:
        if tag in ("rdp", "windows"):
            writer.transport.abort()
        else:
            writer.close()
        print("closed", tag, now(), flush=True)


async def clock(reader, writer):
    try:
        for _ in range(60):
            if await asyncio.wait_for(reader.readline(), timeout=4) != b"time\n":
                break
            writer.write(f"{now():.9f}\n".encode())
            await writer.drain()
    except (OSError, asyncio.TimeoutError):
        pass
    finally:
        writer.close()


class GuestLink:
    """Единственный гостевой USB стенда. У каждого туннеля свои подключения."""
    def __init__(self):
        self.active = None

    async def tunnel(self, reader, writer, dest):
        if self.active is not None:
            writer.close()
            return
        connections = set()
        self.active = connections
        try:
            await bridge(reader, writer, dest, "vpn")
        finally:
            self.active = None
            for task in list(connections):
                task.cancel()
            await asyncio.gather(*connections, return_exceptions=True)

    async def target(self, reader, writer, dest, name):
        group = self.active
        if group is None:
            writer.close()
            return
        task = asyncio.current_task()
        group.add(task)
        try:
            await bridge(reader, writer, dest, name)
        finally:
            group.discard(task)


async def run():
    database()
    os.umask(0o077)
    if HERE.stat().st_mode & 0o077:
        raise PermissionError
    guest = GuestLink()
    async with contextlib.AsyncExitStack() as stack:
        for name, port in (("tls", 14443), ("vpn", 443), ("clock", None)):
            path = HERE / (name+".sock")
            if path.exists():
                raise FileExistsError(path)
            async def accept(r, w, p=port, key=name):
                if key == "vpn":
                    return await guest.tunnel(r, w, lambda: asyncio.open_connection("10.0.2.2", p))
                await bridge(r, w, lambda: asyncio.open_connection("10.0.2.2", p), key)
            listener = await asyncio.start_unix_server(accept if port else clock, path, backlog=LIMIT)
            stack.callback(path.unlink, missing_ok=True)
            await stack.enter_async_context(listener)
        for tag, host in (("rdp", "10.99.0.1"), ("windows", "10.99.0.2")):
            if tag == "windows" and not (HERE/"windows.enabled").exists():
                continue
            async def target(r, w, name=tag):
                await guest.target(r, w, lambda: asyncio.open_unix_connection(HERE/(name+".sock")), name)
            listener = await asyncio.start_server(target, host, 3389, backlog=LIMIT)
            await stack.enter_async_context(listener)
        print("READY", flush=True)
        while not (HERE / "stop-gateway").exists():
            await asyncio.sleep(.5)


if __name__ == "__main__":
    asyncio.run(run())
