"""Жизненный цикл тестового узла при потере канала единственного гостя."""
import asyncio
from pathlib import Path


def test_vpn_loss_releases_independent_rdp_even_without_eof(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "tools/stand"))
    import stock_gateway as gateway

    class Stream:
        def __init__(self):
            self.closed = False
            self.transport = self
            self.started = asyncio.Event()
            self.eof = asyncio.Event()

        async def read(self, size):
            self.started.set()
            await self.eof.wait()
            return b""

        async def connect(self):
            return self, self

        def get_extra_info(self, name):
            assert name == "peername"
            return "10.9.0.2", 3389

        def can_write_eof(self):
            return False

        def close(self):
            self.closed = True

        abort = close

    async def verify():
        link = gateway.GuestLink()
        guest, vpn, rdp, office = [Stream() for _ in range(4)]
        unmatched = Stream()
        await link.target(unmatched, unmatched, office.connect, "rdp")
        assert unmatched.closed and not office.started.is_set()
        tunnel = asyncio.create_task(link.tunnel(guest, guest, vpn.connect))
        await vpn.started.wait()
        duplicate = Stream()
        await link.tunnel(duplicate, duplicate, vpn.connect)
        assert duplicate.closed and not guest.closed
        session = asyncio.create_task(link.target(rdp, rdp, office.connect, "rdp"))
        await office.started.wait()
        assert not session.done()
        guest.eof.set()
        await tunnel
        assert session.cancelled() and all(s.closed for s in (guest, vpn, rdp, office))
        assert not office.eof.is_set() and link.active is None

    monkeypatch.setattr(gateway, "now", lambda: 10.0)
    asyncio.run(asyncio.wait_for(verify(), 4))
