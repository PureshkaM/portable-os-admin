"""Тестовый экземпляр с отдельной БД и TLS на loopback-адресе стенда."""
import http.server
from contextlib import contextmanager
import importlib.util
import os
from pathlib import Path
import ssl
import time

from accept_image import lab
from portable_os_admin.admin import revocation_client
from portable_os_admin.install import distribution

ROOT = Path.cwd()
STATE = ROOT / "service"
TLS = Path("/root/e6/tls")
SOURCE = ROOT / "packaging/revocation-server/poa-revocation-server.py"
spec = importlib.util.spec_from_file_location("access_service", SOURCE)
srv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(srv)


def clock():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


class MeasuredRegistry(srv.Database):
    def put(self, media_id, owner, state, *args, **kwargs):
        start = clock()
        result = super().put(media_id, owner, state, *args, **kwargs)
        if state == "revoked" and result in (201, 204):
            print("commit identity", start, clock(), flush=True)
        return result


class MeasuredStore(srv.Store):
    """Отмечаем обе границы COMMIT, не журналируя тело запроса."""
    @contextmanager
    def tx(self):
        changed = []
        with super().tx() as db:
            execute = db.execute
            def measured(sql, params=()):
                if sql.startswith("INSERT INTO decisions"):
                    changed.append("decision")
                if sql.startswith("UPDATE employee_sessions SET target_id = ?"):
                    changed.append("lease")
                return execute(sql, params)
            db.execute = measured
            yield db
            before = clock()
        after = clock()
        for event in changed:
            print("commit", event, before, after, flush=True)


def run():
    os.umask(0o077)
    STATE.mkdir(exist_ok=True)
    owner = lab()
    key = revocation_client.signing_key(owner.admin_authority_secret).public_key()
    key_id = srv.fingerprint(key)
    db = STATE / "stand.sqlite"
    history = None
    if (ROOT/"live-key").is_file():
        from poa_access.history import History
        history = History(ROOT/"independent", (ROOT/"live-key").read_bytes())
    store = MeasuredStore(db, history=history)
    with store.tx() as conn:
        if not conn.execute("SELECT 1 FROM permissions").fetchone():
            srv.authority.configure(conn, key_id, ["chief", "system", "media", "assign", "reader"], ["*"], ["*"])
            from portable_os_admin.install.access.runtime.poa_trust import b64, raw_public
            conn.execute("INSERT INTO release_keys VALUES (?,?)",
                         (b64(raw_public(distribution.signing_key(owner.admin_secret))), key_id))
    owner.scrub()

    signed = srv.v3.signed_grant
    def measure_grant(h, grant):
        before = clock()
        result = signed(h, grant)
        if grant.get("purpose") in ("select", "renew"):
            print("issued", grant["purpose"], before, clock(), flush=True)
        return result
    srv.v3.signed_grant = measure_grant

    class Handler(srv.Handler):
        def do_POST(self):
            if self.path == "/v3/session/renew" and (ROOT/"hold-renew").exists():
                print("delayed renewal", clock(), flush=True)
                # Сервер доступен, а запрос продления ожидает обработки дольше срока допуска.
                time.sleep(310)
            super().do_POST()

        def log_message(self, fmt, *args):
            print("%.6f" % time.clock_gettime(time.CLOCK_BOOTTIME), fmt % args, flush=True)

    Handler.db, Handler.store = MeasuredRegistry(db, history=history), store
    Handler.admins = {key_id: key}
    Handler.admins_dir = STATE / "admins"
    Handler.state_dir = STATE
    Handler.secrets = srv.secrets_store.load(Path("/root/e6/keys"), sign_key_path=ROOT / "lab/server.key")
    Handler.key = Handler.secrets.sign_key
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain(TLS / "srv.crt", TLS / "srv.key")
    with http.server.ThreadingHTTPServer(("10.0.2.2", 14443), Handler) as server:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        print("TLS ready", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    run()
