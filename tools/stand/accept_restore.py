"""Аварийное испытание на изолированном сервере accept_server.py."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import subprocess as sp
import time
from pathlib import Path

from accept_exchange import ROOT, DATA, URL, ask, cmd, lab, now, access_client, revocation_client
from poa_access import checkpoint, history
from poa_access.store import Store

from accept_roles import database, operator as role_client
COPY = ROOT / "recovery/snapshot"
PROOF = ROOT / "lab/acceptance-proof"
ARCHIVE = ROOT / "independent"


def start():
    cmd("systemd-run", "--collect", "--unit=accept-stand-server",
        "--working-directory=" + str(ROOT), "--setenv=PYTHONPATH=src",
        "--setenv=PGHOST="+os.environ["PGHOST"], "--setenv=POA_STAND_POSTGRES=1",
        "-p", f"NetworkNamespacePath=/proc/{os.getpid()}/ns/net",
        "-p", "StandardOutput=append:" + str(ROOT/"server.log"), "-p", "StandardError=inherit",
        "/usr/bin/python3", "-u", "tools/stand/accept_server.py")
    for _ in range(60):
        if not sp.run(["curl", "--max-time", "2", "-fs", URL + "/v3/probe"],
                      stdout=sp.DEVNULL).returncode:
            return
        time.sleep(.5)
    raise RuntimeError("Нет ответа TLS")


def report(db):
    result = {}
    for table in ("device_events", "server_log", "decisions", "activations", "permissions", "receipts"):
        rows = [dict(r) for r in db.execute(f"SELECT * FROM {table}")]
        result[table] = sorted(hashlib.sha256(json.dumps(row,sort_keys=True).encode()).hexdigest() for row in rows)
    return result


def perform():
    os.umask(0o077)
    original = database()
    assert not (ROOT/"live-key").exists() and not COPY.exists()
    assert not ask("status")["working"]
    ask("logout")
    container = lab()
    api = access_client.AccessClient(URL, container.admin_authority_secret)
    operator = revocation_client.signing_key(role_client("system").seed)
    trusted = {a.identity():revocation_client.signing_key(a.seed).public_key()
               for a in [api, role_client("chief"), role_client("system"), role_client("reader")]}
    COPY.parent.mkdir(mode=0o700)
    ARCHIVE.mkdir(mode=0o700)
    key, second = secrets.token_bytes(32), secrets.token_bytes(32)
    (ROOT/"lab/copy-key").write_bytes(key)
    (ROOT/"live-key").write_bytes(second)
    cmd("systemctl","stop","accept-stand-server")
    store = Store(original)
    digest = checkpoint.checkpoint(store, operator, key, COPY)
    ledger = history.History(ARCHIVE, second)
    ledger.initialize(store, [COPY], digest, key, trusted)
    start()
    cfg = json.loads((DATA/"config.json").read_text())
    # Новое решение и отдельная активация входят только в историю после снимка.
    pair = dict(media=cfg["media"], employee="employee-qa",resource="first")
    api.command("decision", **pair, allowed=True)
    api.command("decision", **pair, allowed=False)
    code = api.issue_activation(cfg["media"], replace=True)
    (DATA/"activation").write_text(code)
    (DATA/"factor").rename(DATA/"retired-factor")
    import urllib.parse
    from poa_access import totp
    uri = ask("activate", code=code)["otpauth"]
    secret = urllib.parse.parse_qs(urllib.parse.urlsplit(uri).query)["secret"][0]
    (DATA/"factor").write_text(secret)
    (DATA/"activation").unlink()
    current = int(time.time() // totp.PERIOD)
    used = totp.code_at(secret,current)
    login = ask("login", totp=used)
    assert [r["id"] for r in login["targets"]] == ["second"]
    ask("logout")
    with store.tx() as db:
        records = report(db)
    tip = ledger.token()
    PROOF.write_text(json.dumps(dict(base=digest, expected=tip)))
    # Оператор обнаружил отказ. От этой точки считаем простой, включая новый шаг TOTP.
    begin = now()
    cmd("systemctl","stop","accept-stand-server")
    schema = "recovery_" + secrets.token_hex(12)
    with store.database.connect() as conn:
        conn.execute(f"CREATE SCHEMA {schema}")
    destination = original.split("?")[0] + "?options=-csearch_path%3D" + schema
    restored = ledger.reconcile([COPY], digest, key, trusted, operator, destination, tip)
    try:
        Store(original, history=ledger)
    except history.HistoryError:
        pass
    else:
        raise AssertionError("Старое поколение доступно")
    for file in ("lab/server.key", "exchange/config.json"):
        assert Path(file).is_file()
    ledger.resume(restored.database, trusted, operator, state_dir=ROOT / "service")
    (ROOT/"lab/active-schema").write_text(schema)
    with restored.tx() as db:
        assert db.execute("SELECT 1 FROM service_settings WHERE name='vpn'").fetchone()
        recovered = report(db)
        assert not db.execute("SELECT 1 FROM employee_sessions").fetchone()
        assert db.execute("SELECT last_step FROM access WHERE media_id=?", (cfg["media"],)).fetchone()[0] == current
    missing = {t:len(set(records[t])-set(recovered[t])) for t in records}
    assert not any(missing.values())
    start()
    if ask_status := ask("status").get("authenticated"):
        raise AssertionError(ask_status)
    try:
        ask("login", totp=used)
    except RuntimeError as err:
        assert "totp" in str(err)
    else:
        raise AssertionError("TOTP принят повторно")
    while int(time.time() // totp.PERIOD) <= current:
        time.sleep(.2)
    result = ask("login", totp=totp.code_at(secret,int(time.time() // totp.PERIOD)))
    assert [r["id"] for r in result["targets"]] == ["second"]
    assert ask("select", id="second")["target"]["id"] == "second"
    elapsed = now() - begin
    evidence = dict(seconds=elapsed, before={k:len(v) for k,v in records.items()}, missing=missing,
                    replay_refused=True, unconfirmed_sessions=0, permitted_after=["second"])
    (ROOT/"n8.json").write_text(json.dumps(evidence,indent=2))
    print(evidence,flush=True)
    ask("logout")
    container.scrub()


if __name__ == "__main__":
    perform()
