#!/usr/bin/env python3
"""poa-accessd: служба доступа на носителе (LIVE-2.0, этап Э8).

Работает от root и одна владеет ключом носителя, звеном и ключом VPN. Окно
«Подключение» (пользователь киоска) говорит с ней через сокет
`/run/poa/access.sock` строками JSON; служба проверяет, что на том конце
именно пользователь киоска (`SO_PEERCRED`), -- выход из киоска не даёт ни
ключей, ни права поднимать VPN.

Почему VPN поднимает служба, а не окно. Служба и так root: ей не нужно
никакого правила polkit, чтобы запустить `poa-vpn@<сеанс>.service`, а окну
не нужно никаких прав вовсе. Правило polkit из плана упразднено этим.

После MFA окно получает каталог. Команда select принимает только идентификатор
места. Служба открывает подтверждённое направление до истечения допуска
и запускает клиент от имени пользователя киоска. Менять цель и продлевать
правила может только служба.
"""
from __future__ import annotations

import base64
import collections
import http.client
import json
import os
import pwd
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import poa_client  # noqa: E402
import poa_firewall  # noqa: E402
import poa_launch  # noqa: E402
import poa_rudesktop  # noqa: E402
import poa_routes  # noqa: E402
import poa_trust  # noqa: E402

CONFIG = os.environ.get("POA_ACCESS_CONFIG", "/etc/poa/access.json")
SOCKET = os.environ.get("POA_ACCESS_SOCKET", "/run/poa/access.sock")
#: Под /run/openvpn: политика SELinux РЕД ОС даёт openvpn читать только
#: openvpn_var_run_t, а /run/poa -- var_run_t (AVC denied, живая загрузка
#: 02.10.2026). Метку ставит restorecon после записи.
VPN_RUN = "/run/openvpn/poa"
#: Принятый описатель сервера -- в постоянном состоянии (state/poa).
DESCRIPTOR = "/var/lib/poa/descriptor.json"
TLS_PIN = "/var/lib/poa/tls-pin"
#: Якоря после замены корня (Э18) -- постоянное состояние.
ROOTS = "/var/lib/poa/roots.json"
#: Обновление образа (Э9): запрос службе и её прогресс.
UPDATE_REQUEST = "/run/poa/update-request.json"
UPDATE_STATE = "/run/poa/update.json"
#: Последний подлинный список отзыва рабочих ключей (Э18).
REVOKED = "/var/lib/poa/revoked.json"
#: Признак «проверка отзыва ответила» (её ставит poa-revocation-check).
AUTHORIZED = "/run/poa/authorized"
#: Проба портала (Э14): ответ сервера на `GET /v3/probe` по HTTP.
PROBE_BODY = b"poa-probe 1\n"
#: Окно портала -- отдельный пользователь, отдельный юнит, ограниченное время:
#: пока оно живо, этому пользователю открыт веб (правило в poa_firewall).
PORTAL_UNIT = "poa-portal"
#: Проверка отзыва (её таймер -- раз в 5 мин); запускается сразу, как только
#: сеть открылась, -- иначе после портала человек ждал бы до пяти минут.
REVOCATION_UNIT = "poa-revocation.service"
PORTAL_SECONDS = 600
#: Поправлять часы, если расходятся с сервером больше чем на столько секунд:
#: OpenVPN-клиент проверяет сроки сертификата шлюза.
CLOCK_SKEW = 300


def load_config() -> dict:
    with open(CONFIG, encoding="utf-8") as handle:
        return json.load(handle)


class Service:
    def __init__(self, config: dict, runner=subprocess.run, clock=time.time,
                 firewall: "poa_firewall.Firewall | None" = None) -> None:
        self.config = config
        self.run = runner
        self.firewall = firewall
        self.clock = clock
        self.state = poa_client.State(config["state"])
        self.assignment = None
        if "assignment_owner" in config or "assignment_key" in config:
            self.assignment = poa_client.AssignmentTrust(config["assignment_owner"], config["assignment_key"],
                                                         config["state"] + ".assignment")
        self.lock = threading.Lock()
        self._idle_lock = threading.Lock()
        self._flush_lock = threading.Lock()
        self._next_flush = 0.0
        self._flush_worker = None
        self.catalog: dict | None = None
        self.entry: dict | None = None
        self.grant: dict | None = None
        self.generation = 0
        self.next_renew = self.next_catalog = self._next_logout = 0.0
        self._catalog_worker = self._logout_worker = None
        self._pending_logout = self.state.load().get("pending_logout")
        self._logout_confirmed = False
        self.input_deadline = self.window_deadline = 0.0
        self._renewal: threading.Thread | None = None
        self.route_state = "down"
        self.work_process = None
        self.work_result = ""
        self.lock_status = ""
        self.decision_received = None
        self.last_error = ""
        self.session_id = ""
        #: Последний результат пробы портала: state -- open/portal/offline.
        self.portal: dict = {"state": "unknown", "url": ""}

    # -- клиент -----------------------------------------------------------
    def debug(self, event):
        if not self.config.get("trial_debug"):
            return
        try:
            fd = os.open("/dev/virtio-ports/org.access.events", os.O_WRONLY | os.O_NONBLOCK)
            try:
                os.write(fd, (json.dumps({"event": event}) + "\n").encode())
            finally:
                os.close(fd)
        except OSError:
            pass

    def server(self) -> dict:
        """Где сервер и как его узнать: из принятого описателя, иначе из access.json."""
        descriptor = self.descriptor()
        if descriptor:
            return {"endpoint": descriptor["endpoints"][0], "tls_spki": descriptor["tls_spki"],
                    "server_sign_keys": descriptor["server_sign_keys"]}
        return {k: self.config.get(k) for k in ("endpoint", "tls_spki", "server_sign_keys")}

    def descriptor(self) -> dict | None:
        try:
            with open(self.config.get("descriptor", DESCRIPTOR), encoding="utf-8") as handle:
                return json.load(handle)["descriptor"]
        except (OSError, ValueError, KeyError):
            return None

    def anchors(self) -> list[dict]:
        """Якоря -- корни организации: с записи носителя (`roots` в access.json,
        хранилище LUKS), а после замены корня -- из постоянного состояния."""
        try:
            with open(self.config.get("roots_state", ROOTS), encoding="utf-8") as handle:
                roots = json.load(handle)["roots"]
                return roots if isinstance(roots, list) and all(isinstance(r, dict) for r in roots) else []
        except FileNotFoundError:
            return list(self.config.get("roots") or [])
        except (OSError, ValueError, KeyError, TypeError):
            return []

    def _apply_root_updates(self, updates) -> list[dict]:
        """Замены корня, приехавшие с описателем. Каждую подписывает другой
        корень; принятые ложатся в состояние -- и переживают перезагрузку."""
        anchors = self.anchors()
        changed = False
        for update in updates if isinstance(updates, list) else []:
            try:
                anchors = poa_trust.apply_root_replacement(anchors, update)
                changed = True
            except (poa_trust.TrustError, KeyError, TypeError):
                continue
        if changed:
            poa_client.atomic_write(self.config.get("roots_state", ROOTS),
                                    poa_client.canonical({"roots": anchors}))
        return anchors

    def _revocation(self, anchors, incoming) -> dict | None:
        """Самый свежий подлинный список отзыва: сохранённый или пришедший.
        Запомненный не «забывается», если следующий описатель придёт без него."""
        path = self.config.get("revoked_state", REVOKED)
        try:
            with open(path, encoding="utf-8") as handle:
                stored = json.load(handle)
            poa_trust.check_revocation_list(anchors, stored)
        except FileNotFoundError:
            stored = None
        except (OSError, ValueError, KeyError, TypeError, AttributeError, poa_trust.TrustError) as exc:
            raise poa_client.AccessError(403, "untrusted_boot") from exc
        best = stored
        if isinstance(incoming, dict):
            try:
                body = poa_trust.check_revocation_list(anchors, incoming)
                if stored is None or body["serial"] > stored["list"]["serial"]:
                    best = incoming
                    poa_client.atomic_write(path, poa_client.canonical(incoming))
            except (poa_trust.TrustError, KeyError, TypeError):
                pass
        return best

    def refresh_descriptor(self) -> bool:
        """Забирает описатель у сервера; принимает подлинный и более новый (Э18)."""
        if not self.anchors():
            return False
        try:
            status, data = self.client().endpoint.request("GET", "/v3/descriptor")
            if status != 200:
                return False
            document = json.loads(data)
            anchors = self._apply_root_updates(document.get("root_updates"))
            revoked = self._revocation(anchors, document.get("revoked"))
            accepted = poa_trust.newer_descriptor(anchors, document, self.descriptor(), revoked)
        except (poa_client.AccessError, poa_trust.TrustError, ValueError):
            return False
        if accepted is None:
            return False
        poa_client.atomic_write(self.config.get("descriptor", DESCRIPTOR),
                                poa_client.canonical(document))
        # Проверка отзыва (curl) узнаёт сервер по тем же отпечаткам.
        pins = ";".join("sha256//" + base64.b64encode(bytes.fromhex(h)).decode("ascii")
                        for h in accepted.get("tls_spki", []))
        if pins:
            poa_client.atomic_write(self.config.get("tls_pin", TLS_PIN), (pins + "\n").encode(), 0o644)
        return True

    def client(self) -> poa_client.Client:
        import base64

        server = self.server()
        keys = tuple(base64.b64decode(k) for k in server["server_sign_keys"])
        endpoint = poa_client.Endpoint(server["endpoint"], tuple(server.get("tls_spki") or ()))
        return poa_client.Client(endpoint, self.config["media"],
                                 poa_client.FileSigner(self.config["device_key"]), keys, self.assignment,
                                 (self.catalog or {}).get("employee", ""))

    # -- команды ----------------------------------------------------------
    def _revoked(self) -> bool:
        return any(os.path.exists(path) for path in (
            "/run/poa/media-revoked", "/var/lib/poa/media-revoked"))

    def _may_work(self) -> None:
        if self._revoked():
            raise poa_client.AccessError(403, "blocked")
        if self.config.get("verify_slot"):
            import poa_update
            anchors = self.anchors()
            if (not os.path.exists(self.config.get("authorized", AUTHORIZED))
                    or poa_update.check_running_slot(anchors, revoked=self._revocation(anchors, None),
                                                      profile=self.config)):
                raise poa_client.AccessError(403, "untrusted_boot")

    def status(self) -> dict:
        self.enforce()
        data = self.state.load()
        return {
            "activated": bool(data.get("activated")),
            "activation_pending": bool(data.get("link") and not data.get("activated")),
            "logout_pending": bool(self._pending_logout),
            "logout_confirmed": self._logout_confirmed,
            "authenticated": self.catalog is not None,
            "vpn": self.route_state if self.grant and self.route.uses_vpn else "down",
            "route_ready": self.route_state == "up",
            "active": self.entry["id"] if self.entry else None,
            "generation": self.generation,
            "working": self.work_process is not None,
            "result": self.work_result,
            "lock": self.lock_status,
            "decision_received": self.decision_received,
            "reason": self.last_error,
            "not_after": (self.grant or {}).get("not_after"),
            "targets": (self.catalog or {}).get("targets", []),
            "authorized": not self._revoked() and os.path.exists(self.config.get("authorized", AUTHORIZED)),
            "update": self.update_state(),
            "portal": self.portal.get("state", "unknown"),
        }

    def activate(self, code: str) -> dict:
        self._may_work()
        grant = self.client().activate(code, self._info())
        data = self.state.load()
        # Семя TOTP на носителе не хранится: TOTP -- фактор телефона, а копия
        # носителя с семенем перестала бы требовать телефон.
        self.state.save({**data, "link": grant["link"], "employee": grant["employee"], "activated": False})
        secret = grant["totp"]["secret"]
        label = self.config.get("label", self.config["media"])
        uri = (f"otpauth://totp/POA:{label}?secret={secret}&issuer=POA"
               f"&digits={grant['totp']['digits']}&period={grant['totp']['period']}")
        return {"otpauth": uri}

    def activation_status(self) -> dict:
        data = self.state.load()
        if not data.get("link"):
            return {"state": "invalid"}
        state = self.client().activation_status(data["link"], data.get("employee", ""))
        if state == "invalid":
            self._invalidate("activation_expired")
            data.pop("link", None)
        data["activated"] = state == "confirmed"
        self.state.save(data)
        return {"state": state}

    def login(self, totp_code: str) -> dict:
        self._invalidate("")
        self._may_work()
        try:
            catalog = self.client().login(self.state, totp_code, self._status())
        except poa_client.AccessError as exc:
            if exc.code == 426:
                self.start_update((exc.body or {}).get("release"))
            raise
        self._may_work()
        self.start_update(self.state.load().get("release"))
        data = self.state.load()
        if not data.get("activated"):
            self.state.save({**data, "activated": True})
        self._fix_clock(catalog.get("server_time"))
        with self._idle_lock:
            self.catalog = catalog
            now = poa_client.boottime()
            self.next_catalog = now + 15
            self.input_deadline = now + self.config.get("idle_seconds", 900)
            self.window_deadline = now + 15
        self.generation = 0
        self.flush_events()
        self.refresh_descriptor()
        return {"targets": catalog["targets"]}

    def refresh_catalog(self) -> dict:
        self._may_work()
        if not self.catalog:
            raise poa_client.AccessError(401, "session_expired")
        try:
            result = self.client().catalog(self.catalog["session"])
        except poa_client.AccessError as exc:
            if 400 <= exc.code < 500:
                self._invalidate(exc.reason)
            raise
        if self.entry and not any(entry["id"] == self.entry["id"] and entry["revision"] == self.entry["revision"]
                                  for entry in result["targets"]):
            self._invalidate("assignment_changed")
            raise poa_client.AccessError(409, "assignment_changed")
        self.catalog["targets"] = result["targets"]
        return {"targets": result["targets"]}

    def select(self, target_id: str) -> dict:
        self.enforce()
        self._may_work()
        if not self.catalog:
            raise poa_client.AccessError(401, "session_expired")
        if self.entry and not self.disconnect()["authenticated"]:
            raise poa_client.AccessError(401, "session_expired")
        if getattr(self, "_dirty", False) or getattr(self, "_cleaning", False):
            raise poa_client.AccessError(409, "program_failed")
        entry = next((e for e in self.catalog["targets"] if e["id"] == target_id), None)
        if entry is None:
            raise poa_client.AccessError(403, "unknown_target")
        self.generation += 1
        try:
            route = poa_routes.ROUTES[entry.get("transport")]
            key_pem, request = route.request(self)
            token = self.firewall.begin_request() if self.firewall else None
            grant = self.client().select(self.catalog["session"], entry, self.generation, request)
            self._may_work()
            # Параметры из подписанного ответа проверяются до открытия сети.
            self.session_id = os.urandom(6).hex()
            if "program" in grant["target"]:
                import poa_program
                try:
                    grant["_program"] = poa_program.resolve(grant["target"])
                except (ValueError, KeyError, OSError):
                    raise poa_client.AccessError(409, "program_missing") from None
            else:
                poa_launch.client_command(grant["target"])
            config = route.prepare(self, grant, key_pem)
            self.entry, self.grant = entry, grant
            self.catalog["targets"] = grant["targets"]
            self._apply_grant(grant, token)
            self.debug("granted")
            route.start(self, config)
            self._may_work()
            if poa_client.boottime() >= grant["_deadline"]:
                raise poa_client.AccessError(401, "session_expired")
        except poa_client.AccessError as exc:
            if exc.reason == "assignment_changed" and not self.grant:
                self.refresh_catalog()
            else:
                self._invalidate(exc.reason)
            raise
        except Exception:
            self._invalidate("selection_failed")
            raise
        self.work_result = self.last_error = self.lock_status = ""
        self.decision_received = None
        visible = {k: grant["target"].get(k, "") for k in ("id", "name", "type", "user", "domain")}
        if "_program" in grant:
            visible["type"] = "program"
        return {"target": visible,
                "generation": self.generation}

    @property
    def interface(self) -> str:
        return "tun" + self.session_id

    @property
    def route(self):
        return poa_routes.ROUTES[self.entry.get("transport")]

    @property
    def vpn_run(self):
        return VPN_RUN

    def _apply_grant(self, answer: dict, token: int | None) -> None:
        self._may_work()
        if self.firewall:
            self.route.open_network(self, answer["_deadline"], token)
        self.grant.update(_deadline=answer["_deadline"], not_after=answer["not_after"])
        self.next_renew = poa_client.boottime() + min(30, self.config.get("renew_seconds", 30))

    def observe_idle(self, milliseconds):
        # Опрос приходит от проверенного процесса киоска до ожидания общей
        # блокировки. Время проверки подписи не превращается во время ввода.
        if type(milliseconds) is not int or not 0 <= milliseconds <= 0xffffffff:
            return
        with self._idle_lock:
            now = poa_client.boottime()
            if not self.catalog or (self.window_deadline and now >= min(
                    self.window_deadline, self.input_deadline)):
                return
            self.window_deadline = now + 15
            self.input_deadline = now + self.config.get("idle_seconds", 900) - milliseconds / 1000

    def _event(self, code, *, catalog=None, occurred_at=None, **fields):
        try:
            import poa_events
            params = dict(generation=self.generation, **fields)
            if self.entry:
                params["resource"] = self.entry["id"]
            session = catalog if catalog is not None else self.catalog
            if session and session.get("employee"):
                params["employee"] = session["employee"]
            if session and session.get("session") and params.get("resource") and self.generation:
                params["connection"] = poa_events.connection_id(session["session"], self.generation)
            poa_events.Queue(self.config.get("events_dir", poa_events.QUEUE_DIR)).append(
                code, params, occurred_at=occurred_at)
        except Exception:
            pass

    def _record_logout(self, session):
        self._pending_logout = session
        try:
            data = self.state.load()
            if session:
                data["pending_logout"] = session
            else:
                data.pop("pending_logout", None)
            self.state.save(data)
        except OSError:
            # Сбой записи на носитель не препятствует ни закрытию, ни запросу.
            pass

    def _send_logout(self, session):
        try:
            return self.client().logout(session) is True
        except Exception:
            return False

    def _ack_logout(self, session):
        if self._pending_logout == session:
            self._record_logout(None)
            self._logout_confirmed = True
            self._event("W05")

    def logout(self, reason="logout"):
        session = (self.catalog or {}).get("session")
        self._logout_confirmed = False
        self._invalidate(reason)
        self._event("W04", reason=reason)
        if not session:
            return {"local": True, "confirmed": False}
        # На носитель приходится один сеанс. Успешный новый вход на сервере
        # прекращает прежний. Каждый повтор адресуется конкретному сеансу.
        self._record_logout(session)
        confirmed = self._send_logout(session)
        if confirmed:
            self._ack_logout(session)
        return {"local": True, "confirmed": confirmed}

    def _retry_logout(self, session):
        if self._send_logout(session):
            with self.lock:
                self._ack_logout(session)

    def _poll_catalog(self, catalog, targets, generation):
        try:
            answer = self.client().catalog(catalog["session"])
        except (poa_client.AccessError, OSError, http.client.HTTPException) as exc:
            answer = exc
        with self.lock:
            if (self.catalog is not catalog or self.entry or self.generation != generation
                    or catalog["targets"] is not targets):
                return
            if isinstance(answer, poa_client.AccessError) and 400 <= answer.code < 500:
                self._invalidate(answer.reason)
            elif isinstance(answer, dict):
                catalog["targets"] = answer["targets"]

    def enforce(self) -> None:
        with self._idle_lock:
            expired = self.catalog and self.config.get("idle_seconds") and poa_client.boottime() >= min(
                self.window_deadline, self.input_deadline)
        if expired:
            self.logout("idle")
            return
        if self.catalog and self._revoked():
            self._invalidate("blocked")
            return
        if not self.grant:
            return
        # Наблюдатель опрашивает раз в секунду, nft округляет оставшийся
        # срок вниз. Начинаем остановку диспетчера в том же граничном окне.
        reserve = 0 if self.route.uses_vpn else 2
        if poa_client.boottime() >= self.grant["_deadline"] - reserve:
            self._invalidate("session_expired")
            return
        state = self.route.state(self)
        if self.route_state == "up" and state != "up":
            self._invalidate("tunnel_lost" if self.route.uses_vpn else "rudesktop_stopped")
        else:
            self.route_state = state

    def maintain(self) -> None:
        self.enforce()
        now = poa_client.boottime()
        if (self.catalog and now >= self._next_flush
                and not (self._flush_worker and self._flush_worker.is_alive())):
            self._next_flush = now + 30
            self._flush_worker = threading.Thread(target=self.flush_events, daemon=True)
            self._flush_worker.start()
        if (self._pending_logout and now >= self._next_logout
                and not (self._logout_worker and self._logout_worker.is_alive())):
            self._next_logout = now + 10
            self._logout_worker = threading.Thread(target=self._retry_logout,
                                                   args=(self._pending_logout,), daemon=True)
            self._logout_worker.start()
        if (self.catalog and not self.entry and now >= self.next_catalog
                and not (self._catalog_worker and self._catalog_worker.is_alive())):
            self.next_catalog = now + 15
            self._catalog_worker = threading.Thread(target=self._poll_catalog, daemon=True,
                args=(self.catalog, self.catalog["targets"], self.generation))
            self._catalog_worker.start()
        if (not self.grant or not self.work_process or poa_client.boottime() < self.next_renew
                or (self._renewal is not None and self._renewal.is_alive())):
            return
        try:
            client = self.client()
            token = self.firewall.begin_request() if self.firewall else None
            self._renewal = threading.Thread(target=self._renew,
                                             args=(client, self.catalog, self.entry, self.grant,
                                                   self.generation, token), daemon=True)
            self._renewal.start()
        except Exception as exc:
            self._renewal_failed(exc)

    def _renew(self, client, catalog, entry, grant, generation, token) -> None:
        # Ожидание сети не удерживает блокировку. Контроль срока и отзыв
        # продолжаются, пока запрос в полёте.
        targets = catalog["targets"]
        try:
            answer = client.renew(catalog["session"], entry, generation)
        except Exception as exc:
            answer = exc
        received = poa_client.boottime()
        # Фиксируем время до ожидания блокировки и закрытия канала.
        # Запись на диск оставляем после остановки обмена.
        received_at = int(time.time())
        with self.lock:
            self.enforce()
            # Ответ прежнего сеанса не меняет ни допуск, ни список мест.
            if self.grant is not grant or self.catalog is not catalog or self.generation != generation:
                return
            try:
                if isinstance(answer, Exception):
                    raise answer
                self._apply_grant(answer, token)
                if catalog["targets"] is targets:
                    catalog["targets"] = answer["targets"]
            except Exception as exc:
                if isinstance(exc, poa_client.AccessError) and 400 <= exc.code < 500:
                    self.decision_received = received
                    self.debug("denied")
                self._renewal_failed(exc)
                if self.decision_received is not None:
                    self._event("W08", catalog=catalog, resource=entry["id"], reason="denied",
                                occurred_at=received_at)

    def _renewal_failed(self, error: Exception) -> None:
        if isinstance(error, poa_client.AccessError):
            if error.code < 500 and not error.reason.startswith("network"):
                self._invalidate(error.reason)
                return
        elif not isinstance(error, (OSError, http.client.HTTPException)):
            self._invalidate("selection_failed")
            return
        self.next_renew = poa_client.boottime() + 5

    def watch_session(self) -> None:
        while True:
            with self.lock:
                self.maintain()
            time.sleep(1)

    def flush_events(self) -> None:
        """Одна порция при входе и затем в фоне, без удержания блокировки сеанса."""
        if not self._flush_lock.acquire(blocking=False):
            return
        try:
            import poa_events
            queue = poa_events.Queue(self.config.get("events_dir", poa_events.QUEUE_DIR))
            queue.recoveries(self.config["state"], self.config["media"])
            batch = []
            size = 0
            for event in queue.pending():
                size += len(poa_client.canonical(event)) + 1
                if size > 192 * 1024:
                    break
                batch.append(event)
            if batch:
                ack = self.client().send_events(1, batch)
                if type(ack) is int and batch[0]["seq"] <= ack <= batch[-1]["seq"]:
                    queue.ack(ack)
        except Exception:
            pass
        finally:
            self._flush_lock.release()

    def start_work(self, generation, display: str, password: str) -> dict:
        self.enforce()
        self._may_work()
        if (type(generation) is not int or not isinstance(password, str)
                or len(password) > 4096 or any(c in password for c in ("\n", "\r", "\0"))):
            raise poa_client.AccessError(400, "bad_request")
        if (not self.grant or generation != self.generation or self.work_process
                or self.route_state != "up"):
            raise poa_client.AccessError(409, "selection_changed")
        account = pwd.getpwnam(self.config["kiosk_user"])
        if not account.pw_uid or not re.fullmatch(r":[0-9]+(\.[0-9]+)?", display):
            raise poa_client.AccessError(403, "forbidden")
        target = self.grant["target"]
        if self.grant.get("work_addresses"):
            field = "host" if target["type"] == "rdp" else "_address"
            target = {**target, field: self.grant["work_addresses"][0]}
        profile = self.grant.get("_program")
        if profile:
            import poa_program
            if getattr(self, "_preparing", False):
                raise poa_client.AccessError(409, "selection_changed")
            self._preparing = True
            try:
                self._actions("prepare", self.grant)
            finally:
                self._preparing = False
            argv, needs_password = ["/usr/bin/" + profile["binary"]], False
        else:
            argv, needs_password = poa_launch.client_command(target)
        unit = f"poa-work-{self.session_id}"
        command = ["systemd-run", "--collect", "--wait",
                   "--service-type=exec", f"--unit={unit}", f"--uid={account.pw_uid}",
                   "-p", "BindsTo=poa-accessd.service", "-p", "After=poa-accessd.service",
                   "-p", "NoNewPrivileges=yes", f"--setenv=DISPLAY={display}",
                   f"--setenv=XAUTHORITY={account.pw_dir}/.Xauthority"]
        channel = None
        try:
            if needs_password:
                # FreeRDP допускает также системные CA и ранее принятые
                # сертификаты. Для одного закреплённого отпечатка изолируем
                # хранилища клиента и OpenSSL внутри рабочего юнита.
                private_home = "/run/poa-rdp-home"
                command.extend(("-p", f"TemporaryFileSystem={private_home}:uid={account.pw_uid},mode=0700",
                                f"--setenv=HOME={private_home}", f"--setenv=XDG_CONFIG_HOME={private_home}/.config",
                                "--setenv=SSL_CERT_FILE=/dev/null", f"--setenv=SSL_CERT_DIR={private_home}/ca"))
                channel = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                name = "poa-rdp-" + self.session_id
                channel.bind("\0" + name)
                channel.listen(4)
                argv = ["/usr/bin/python3", "-I", poa_launch.__file__, name, *argv]
            elif profile:
                command.extend(["-p", "PrivateTmp=yes", "-p", "KillMode=control-group",
                                "-p", "ProtectSystem=strict", "-p", "InaccessiblePaths=/etc/poa /var/lib/poa",
                                "-p", "TemporaryFileSystem=/run/poa-client:mode=0700,uid=" + str(account.pw_uid),
                                "--setenv=HOME=/run/poa-client", "--setenv=POA_TARGET_JSON=" + poa_program.context(target)])
            elif target["type"] == "rudesktop":
                command.extend(poa_rudesktop.work_options(target["server"], account.pw_uid))
                argv = ["/usr/bin/python3", "-I", poa_rudesktop.__file__, "--operator", target["server"],
                        "Y" if target.get("always_relay") else "N", target["peer_id"]]
            else:
                command.append(f"--setenv=HOME={account.pw_dir}")
            output = "null" if target["type"] == "rudesktop" else "journal"
            command.extend(("-p", f"StandardOutput={output}",
                            "-p", "StandardError=inherit", "--", *argv))
            proc = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, env={**os.environ, "LC_ALL": "C"})
        except Exception:
            if channel is not None:
                channel.close()
            raise
        self.work_process = proc
        if profile:
            self._actions("ready", self.grant)
        self.debug("started")
        self._event("W01")

        def finish():
            nonlocal password
            lines = collections.deque(maxlen=50)
            try:
                if channel is not None:
                    with channel:
                        try:
                            self._send_password(channel, unit, proc, account.pw_uid, password)
                        finally:
                            password = ""
                with proc.stdout:
                    for raw in proc.stdout:
                        line = raw.decode("utf-8", "replace").rstrip()
                        lines.append(line)
                result = proc.wait()
            except OSError:
                lines.append("Failed to start transient service unit: local I/O error")
                result = 1
            details = list(lines)
            if result not in (0, 12):
                try:
                    report = self.run(["journalctl", "--no-pager", "-o", "cat", "-n", "50",
                                       "-u", f"{unit}.service"], check=False, capture_output=True,
                                      encoding="utf-8", errors="replace", timeout=5)
                    details.extend(report.stdout.splitlines())
                except (OSError, subprocess.TimeoutExpired):
                    pass
            with self.lock:
                if self.work_process is proc:
                    self.work_result = poa_launch.session_error(target["type"], result, details)
                    if result in (0, 12) and not self.work_result:
                        self.work_process = None
                    self.disconnect()

        threading.Thread(target=finish, daemon=True).start()
        return {"started": True}

    def _send_password(self, channel, unit, proc, uid, password):
        """Единственный получатель — процесс заданного UID и рабочего юнита."""
        end = poa_client.boottime() + 10
        channel.settimeout(0.2)
        while proc.poll() is None and poa_client.boottime() < end:
            try:
                connection, _ = channel.accept()
            except socket.timeout:
                continue
            with connection:
                creds = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                pid, peer, _ = struct.unpack("3i", creds)
                if peer != uid or not in_work_unit(pid, unit):
                    continue
                with self.lock:
                    if (self.work_process is proc and self.grant and not self._revoked()
                            and poa_client.boottime() < self.grant["_deadline"]):
                        connection.sendall(password.encode("utf-8") + b"\n")
                return

    def _actions(self, stage, grant):
        import poa_program
        def active():
            return (self.grant is grant and not self._revoked()
                    and poa_client.boottime() < grant["_deadline"])
        try:
            self.lock.release()
            try:
                poa_program.execute(grant["_program"], stage, grant["target"], active, self.debug)
            finally:
                self.lock.acquire()
            self.enforce()
            if not active() or stage == "ready" and self.work_process.poll() is not None:
                raise ValueError
        except (ValueError, OSError, subprocess.SubprocessError):
            if self.grant is grant:
                self.disconnect()
            raise poa_client.AccessError(409, "program_failed") from None

    def _cleanup_program(self, previous):
        import poa_program
        try:
            poa_program.execute(previous["_program"], "cleanup", previous["target"], lambda: True, self.debug)
        except Exception:
            self._dirty = True
        finally:
            self._cleaning = False

    def _close_local(self) -> None:
        previous = self.grant
        try:
            if self.firewall:
                try:
                    if self.entry and self.route.uses_vpn and self.work_process:
                        self.firewall.finish_tunnel(self.interface)
                finally:
                    self.firewall.close_session()
        finally:
            route = self.route if self.entry else None
            self.entry = self.grant = None
            self.route_state = "down"
            if self.session_id:
                if self.work_process:
                    self.run(["systemctl", "stop", f"poa-work-{self.session_id}.service"], check=False)
                self.work_process = None
                if route:
                    route.stop(self)
                self.session_id = ""
            if previous and previous.get("_program"):
                self._cleaning = True
                threading.Thread(target=self._cleanup_program, args=(previous,), daemon=True).start()

    def _invalidate(self, reason: str) -> None:
        active = self.entry
        previous, self.catalog = self.catalog, None
        self.last_error = reason
        self._close_local()
        if active:
            self._event("W02", catalog=previous, resource=active["id"], reason=reason)
            self.debug("closed")

    def disconnect(self) -> dict:
        active = self.entry
        self._close_local()
        if active:
            self.lock_status = "unconfirmed"
            self._event("W06", resource=active["id"])
            self._event("W02", resource=active["id"], reason="disconnect")
            self.debug("closed")
        if active and self.catalog:
            try:
                result = self.client().release(self.catalog["session"], self.generation)
                self.catalog["targets"] = result["targets"]
                if result.get("released") == active["id"] and result.get("lock") in ("confirmed", "unsupported"):
                    self.lock_status = result["lock"]
            except (poa_client.AccessError, OSError, http.client.HTTPException):
                # Без подтверждения выхода состояние сеанса на сервере неизвестно.
                self.catalog = None
                self.last_error = "session_expired"
        if active:
            self._event("W07" if self.lock_status == "confirmed" else "W03",
                        resource=active["id"], result=self.lock_status)
        return {"authenticated": self.catalog is not None, "lock": self.lock_status}

    # -- внутреннее -------------------------------------------------------
    def _info(self) -> dict:
        return {"version": self.config.get("version", ""), "virt": detect_virt(self.run)}

    def _status(self) -> dict:
        # Номер работающего выпуска -- из командной строки ядра (его ставит
        # GRUB из slot.cfg слота): по нему сервер решает про обновление и 426.
        import poa_update

        try:
            serial = int(poa_update.cmdline_value("poa.serial") or 0)
        except (OSError, ValueError):
            serial = 0
        return {"virt": detect_virt(self.run), "serial": serial,
                "distribution": self.config.get("release", {}).get("distribution", ""),
                "version": self.config.get("version", ""), "medium": "flash"}

    # -- обновление образа (Э9) -------------------------------------------
    # -- портал (Э14) ------------------------------------------------------
    def probe_url(self) -> str:
        """Проба -- по HTTP на порт 80 того же сервера (сервер слушает там
        `/v3/`); сервер, заданный как http://, -- по его же адресу и порту."""
        parts = urllib.parse.urlsplit(self.server()["endpoint"])
        netloc = parts.netloc if parts.scheme == "http" else (parts.hostname or "")
        return f"http://{netloc}/v3/probe"

    def open_portal(self, display: str) -> dict:
        """Окно страницы входа сети -- под пользователем poa-portal.

        `systemd-run`: свой юнит (не запустить второе окно), предел времени
        (веб для этого пользователя не остаётся открытым), свой /tmp. Ссылка
        -- из перенаправления, которое вернула проба, иначе сама проба:
        портал перехватит и её.
        """
        if self.portal.get("state") != "portal":
            return {"error": "no_portal"}
        if not display.startswith(":") or not display[1:].replace(".", "").isdigit():
            return {"error": "bad_display"}
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "poa_portal.py")
        argv = ["systemd-run", f"--unit={PORTAL_UNIT}", "--collect", "--quiet",
                f"--uid={poa_firewall.PORTAL_USER}", f"--gid={poa_firewall.PORTAL_USER}",
                "-p", f"RuntimeMaxSec={PORTAL_SECONDS}", "-p", "PrivateTmp=yes",
                f"--setenv=DISPLAY={display}", "--setenv=HOME=/tmp",
                "/usr/bin/python3", script, self.portal.get("url") or self.probe_url(), self.probe_url()]
        result = self.run(argv, check=False)
        return {"ok": getattr(result, "returncode", 0) == 0}

    def watch_portal(self, stop=None, sleep=time.sleep) -> None:
        """Проба портала, пока сервер не ответил: раз в 5 с при портале,
        раз в 10 с без сети; после ответа сервера -- раз в 30 с."""
        while not (stop and stop.is_set()):
            if os.path.exists(self.config.get("authorized", AUTHORIZED)):
                self.portal = {"state": "open", "url": ""}
                sleep(30)
                continue
            before = self.portal.get("state")
            try:
                self.portal = portal_probe(self.probe_url())
            except Exception:  # noqa: BLE001 - проба не должна ронять службу
                self.portal = {"state": "offline", "url": ""}
            if self.portal["state"] == "open" and before != "open":
                # Сеть только что открылась (портал пройден, Wi-Fi подключён) --
                # проверку отзыва не ждём по таймеру (живая проверка 03.10.2026).
                self.run(["systemctl", "start", "--no-block", REVOCATION_UNIT], check=False)
            sleep(5 if self.portal["state"] == "portal" else 10)

    def start_update(self, info: dict | None) -> None:
        """Назначенный сервером выпуск новее работающего -- запустить загрузку
        в неактивный слот (служба poa-image-update, под systemd-inhibit)."""
        if not info:
            return
        try:
            if int(info.get("serial", 0)) <= self._status()["serial"]:
                return
        except (TypeError, ValueError):
            return
        os.makedirs(os.path.dirname(UPDATE_REQUEST), exist_ok=True)
        poa_client.atomic_write(self.config.get("update_request", UPDATE_REQUEST),
                                json.dumps(info).encode(), 0o600)
        self.run(["systemctl", "start", "--no-block", "poa-image-update.service"], check=False)

    def update_state(self) -> dict:
        try:
            with open(self.config.get("update_state", UPDATE_STATE), encoding="utf-8") as handle:
                return json.load(handle)
        except (OSError, ValueError):
            return {}

    def _vpn_key(self) -> tuple[bytes, dict]:
        """Ключ VPN рождается здесь и живёт только в RAM (/run -- tmpfs)."""
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        key = ec.generate_private_key(ec.SECP256R1())
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
        public = key.public_key().public_bytes(serialization.Encoding.PEM,
                                               serialization.PublicFormat.SubjectPublicKeyInfo)
        return pem, {"provider": "openvpn", "public_key": public.decode("ascii")}

    def _fix_clock(self, server_time) -> None:
        if isinstance(server_time, int) and abs(self.clock() - server_time) > CLOCK_SKEW:
            self.run(["date", "-u", "-s", f"@{server_time}"], check=False)

    def _vpn_up(self, config: str) -> None:
        directory = os.path.join(VPN_RUN, self.session_id)
        os.makedirs(directory, mode=0o700)
        os.chmod(VPN_RUN, 0o700)
        poa_client.atomic_write(os.path.join(directory, "client.conf"), config.encode("ascii"))
        if shutil.which("restorecon"):
            self.run(["restorecon", os.path.dirname(VPN_RUN)], check=False)
            self.run(["restorecon", "-R", VPN_RUN], check=False)
        self.run(["systemctl", "start", f"poa-vpn@{self.session_id}.service"], check=True)

    def vpn_state(self) -> str:
        if not self.session_id:
            return "down"
        result = self.run(["systemctl", "is-active", f"poa-vpn@{self.session_id}.service"],
                          check=False, capture_output=True, text=True)
        if result.stdout.strip() != "active":
            return "down"
        # Юнит активен сразу после запуска openvpn, задолго до туннеля; окно,
        # поверив этому, проверяло цели в пустоту («не отвечает», живая
        # загрузка 02.10.2026). Поднят -- когда путь к цели лежит через tun.
        addresses = self.grant.get("work_addresses")
        if addresses is None:
            addresses = poa_firewall.resolve4(self.grant["target"]["host"])
        if not addresses:
            return "connecting"
        for address in addresses:
            route = self.run(["ip", "-o", "route", "get", address],
                             check=False, capture_output=True, text=True)
            fields = (route.stdout or "").split()
            if route.returncode or not any(a == "dev" and b == self.interface for a, b in zip(fields, fields[1:])):
                return "connecting"
        return "up"


def probe(host: str, port: int, timeout: float = 4.0) -> str:
    """«up», «refused» (машина ответила отказом) или «silent» (не отвечает)."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return "up"
    except ConnectionRefusedError:
        return "refused"
    except OSError:
        return "silent"


def portal_probe(url: str, timeout: float = 5.0) -> dict:
    """Перехватывает ли сеть веб: {"state": open|portal|offline, "url": куда}.

    HTTP и без следования перенаправлениям: портал отвечает за сервер своим
    перенаправлением или своей страницей. Ответ сервера сверяется побайтно --
    иначе страница портала с кодом 200 сошла бы за «сеть открыта».
    """
    parts = urllib.parse.urlsplit(url)
    connection = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=timeout)
    try:
        connection.request("GET", parts.path or "/", headers={"Cache-Control": "no-cache"})
        response = connection.getresponse()
        body = response.read(4096)
    except (OSError, http.client.HTTPException):
        return {"state": "offline", "url": ""}
    finally:
        connection.close()
    if response.status == 200 and body == PROBE_BODY:
        return {"state": "open", "url": ""}
    location = response.getheader("Location") or ""
    if 300 <= response.status < 400 and location.startswith(("http://", "https://")):
        return {"state": "portal", "url": location}
    return {"state": "portal", "url": url}


def detect_virt(runner=subprocess.run) -> str:
    """Признак виртуализации для политики сервера (сценарий V8)."""
    result = runner(["systemd-detect-virt", "--vm"], check=False, capture_output=True, text=True)
    name = (result.stdout or "").strip()
    return "none" if not name or name == "none" else name


def in_work_unit(pid, unit):
    try:
        with open(f"/proc/{pid}/cgroup", encoding="utf-8") as groups:
            for line in groups:
                _, hierarchy, path = line.rstrip().split(":", 2)
                if hierarchy in ("", "name=systemd") and path == f"/system.slice/{unit}.service":
                    return True
    except (OSError, ValueError):
        pass
    return False


def peer_uid(conn: socket.socket) -> int:
    creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", creds)[1]


def serve(service: Service, path: str = SOCKET, allowed_uid: int | None = None) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(path)
    os.chmod(path, 0o666)       # права решает SO_PEERCRED, а не режим файла
    listener.listen(4)
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=handle, args=(service, conn, allowed_uid), daemon=True).start()


def handle(service: Service, conn: socket.socket, allowed_uid: int | None) -> None:
    with conn:
        if allowed_uid is not None and peer_uid(conn) not in (allowed_uid, 0):
            conn.sendall(b'{"error":"forbidden"}\n')
            return
        raw = conn.makefile("rb").readline(1 << 16)
        try:
            request = json.loads(raw)
            command = request.get("cmd")
            if command in ("wifi", "join_wifi"):
                service.debug(command)
                import poa_wifi
                try:
                    answer = poa_wifi.perform(request)
                except Exception:
                    answer = {"error": "wifi_failed"}
                conn.sendall(json.dumps(answer).encode() + b"\n")
                return
            if command == "status":
                service.observe_idle(request.get("idle_ms"))
            with service.lock:
                if command in ("login", "select"):
                    service.debug(command)
                if command == "status":
                    page = request.get("page")
                    if page in ("wait", "wifi", "activate", "totp", "targets", "again"):
                        if not getattr(service, "_window_seen", False):
                            service.debug("window")
                            service._window_seen = True
                        if page != getattr(service, "_page", None):
                            service.debug("page_" + page)
                            service._page = page
                        theme = request.get("appearance")
                        if theme in ("light", "dark") and theme != getattr(service, "_appearance", None):
                            service.debug(theme)
                            service._appearance = theme
                    network = service.portal.get("state")
                    if network != getattr(service, "_last_network", ""):
                        service.debug(network)
                        service._last_network = network
                    answer = service.status()
                elif command == "logout":
                    answer = service.logout()
                elif command == "activation_status":
                    answer = service.activation_status()
                elif command == "activate":
                    answer = service.activate(str(request.get("code", "")))
                elif command == "login":
                    answer = service.login(str(request.get("totp", "")))
                elif command == "catalog":
                    answer = service.refresh_catalog()
                elif command == "select":
                    answer = service.select(request.get("id"))
                elif command == "start":
                    answer = service.start_work(request.get("generation"), request.get("display", ""),
                                                request.get("password", ""))
                elif command == "disconnect":
                    answer = service.disconnect()
                elif command == "portal":
                    answer = service.open_portal(str(request.get("display", "")))
                else:
                    answer = {"error": "unknown_command"}
        except poa_client.AccessError as exc:
            service.debug("failure")
            answer = {"error": exc.reason, "code": exc.code, "detail": exc.body}
        except Exception as exc:  # noqa: BLE001 -- окно должно получить ответ, а не обрыв
            answer = {"error": "internal", "detail": str(exc)[:200]}
        conn.sendall(json.dumps(answer, ensure_ascii=False).encode("utf-8") + b"\n")


def keep_server_open(firewall: "poa_firewall.Firewall", host: str, stop=None) -> None:
    """Адреса сервера в экране: пока не разрешились -- раз в 30 с, потом раз в 5 мин.

    Нужно и проверке отзыва v2 (`/v2/state`): без адресов сервера в наборе её
    запрос не выйдет за пределы носителя.
    """
    import urllib.parse

    parts = urllib.parse.urlsplit(host)
    name = parts.hostname or host
    port = parts.port or (80 if parts.scheme == "http" else 443)
    while not (stop and stop.is_set()):
        resolved = firewall.allow_server(name, port)
        time.sleep(300 if resolved else 30)


def main() -> int:
    config = load_config()
    uid = pwd.getpwnam(config["kiosk_user"]).pw_uid
    if not uid:
        raise ValueError("Пользователь киоска не может быть root")
    firewall = poa_firewall.Firewall()
    threading.Thread(target=keep_server_open, args=(firewall, config["endpoint"]), daemon=True).start()
    service = Service(config, firewall=firewall)
    service.debug("ready")
    firewall.close_session()
    firewall.bind_client(uid)
    threading.Thread(target=service.watch_session, daemon=True).start()
    threading.Thread(target=service.watch_portal, daemon=True).start()
    serve(service, allowed_uid=uid)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
