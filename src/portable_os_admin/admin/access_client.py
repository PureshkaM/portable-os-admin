"""Команды серверу доступа v3 от программы администратора.

Договор -- `docs/ACCESS-PROTOCOL.md`, раздел 9. Ключ тот же, что у команд
отзыва (`revocation_client.signing_key`): ключ полномочий из семени контейнера,
закрытая часть контейнера не покидает.

Номер команды должен строго расти у каждого администратора. Берётся время в
миллисекундах: хранить счётчик в контейнере значило бы ломать команды при
работе с копии контейнера на второй машине, а часам машины администратора
доверять можно (так же считает и запрос `query_media`).

Код активации создаётся здесь, а не на сервере: на сервер уходит только его
SHA-256, сам код видит лишь администратор и передаёт пользователю отдельным
каналом. Взлом сервера не выдаёт действующих кодов.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from copy import deepcopy

from ..errors import PortableOSAdminError
from ..install.access.runtime import poa_assignment
from .revocation_client import key_id, signing_key
from . import transport

TIMEOUT_SECONDS = 30
UPLOAD_TIMEOUT_SECONDS = 3600
#: Алфавит кода активации: без похожих знаков (0/O, 1/I/L, U/V). 30 знаков.
ACTIVATION_ALPHABET = "ABCDEFGHJKMNPQRSTVWXYZ23456789"
ACTIVATION_LENGTH = 10
#: Срок кода активации -- решение 01.10.2026.
ACTIVATION_TTL_SECONDS = 72 * 3600


class AccessServerError(PortableOSAdminError):
    """Сервер доступа не принял команду -- с причиной, понятной человеку."""


_EXPLAIN = {
    400: "сервер не разобрал команду",
    403: "сервер не допустил этот контейнер (ключ не знаком или подпись не сходится)",
    404: "такого объекта на сервере нет",
    409: "команда устарела или противоречит состоянию сервера",
    503: "сервер доступа не настроен (нет ключей v3)",
}


def _canonical(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def fetch_tls_spki(url: str, timeout: int = TIMEOUT_SECONDS) -> str:
    """SHA-256 SPKI TLS-сертификата сервера -- для закрепления на носителе.

    Снимается на машине администратора с **обычной** проверкой цепочки УЦ
    (сертификат сервера -- Let's Encrypt): это и есть момент доверия. Носитель
    дальше УЦ не спрашивает -- только этот отпечаток (`docs/ACCESS-PROTOCOL.md`, 2).
    """
    import socket
    import ssl
    import urllib.parse

    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https":
        raise AccessServerError("отпечаток TLS снимается только с https-адреса сервера")
    context = ssl.create_default_context()
    try:
        with socket.create_connection((parts.hostname, parts.port or 443), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=parts.hostname) as tls:
                der = tls.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError) as error:
        raise AccessServerError(f"не удалось проверить TLS сервера доступа: {error}") from error
    spki = x509.load_der_x509_certificate(der).public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(spki).hexdigest()


def new_activation_code() -> tuple[str, str]:
    """(код для человека «XXXXX-XXXXX», SHA-256 для сервера)."""
    raw = "".join(secrets.choice(ACTIVATION_ALPHABET) for _ in range(ACTIVATION_LENGTH))
    shown = f"{raw[:5]}-{raw[5:]}"
    return shown, hashlib.sha256(raw.encode("ascii")).hexdigest()


#: Последний выданный номер команды -- на процесс, а не на клиента:
#: `access_actions` создаёт клиента на каждое действие, и счётчик в
#: экземпляре давал двум командам одной миллисекунды один номер (сервер:
#: 409 stale_counter; поймано тестом на быстром стенде 03.10.2026).
_LAST_COUNTER = 0
_COUNTER_LOCK = threading.Lock()


@dataclass
class AccessClient:
    url: str
    seed: bytes = field(repr=False)
    opener: object = transport.direct
    sources: dict = field(default_factory=dict, repr=False)
    records: dict = field(default_factory=dict, repr=False)
    activation_expires: int = 0
    login_key: object = field(default=None, repr=False)

    def identity(self):
        if self.login_key is None:
            return key_id(self.seed)
        raw = getattr(self.login_key, "der", None) or poa_assignment.raw_public(self.login_key.public_key())
        return hashlib.sha256(raw).hexdigest()[:16]

    def _counter(self) -> int:
        global _LAST_COUNTER
        with _COUNTER_LOCK:
            _LAST_COUNTER = max(_LAST_COUNTER + 1, time.time_ns() // 1_000_000)
            return _LAST_COUNTER

    def command(self, name: str, **params) -> dict:
        if self.login_key is not None and name not in ("vault_read", "vault_save", "result"):
            raise AccessServerError("Ключ входа разрешён только для доступа к контейнеру.")
        transport.endpoint(self.url, AccessServerError)
        signer = self.login_key or signing_key(self.seed)
        body = _canonical({"cmd": name, "counter": self._counter(), **params})
        request = urllib.request.Request(
            f"{self.url.rstrip('/')}/admin/v3/{name}", data=body, method="POST",
            headers={
                "Content-Type": "application/json",
                "X-POA-Key-Id": self.identity(),
                "X-POA-Signature": base64.b64encode(signer.sign(body)).decode(),
            },
        )
        try:
            return self._send(request, TIMEOUT_SECONDS)
        except AccessServerError as exc:
            if (name not in {"registry_result", "decision_status", "prepare_release", "read_device", "get_permissions", "result", "log", "get_targets", "overview", "vault_read", "update_allowed"}
                    and (not isinstance(exc.__cause__, urllib.error.HTTPError) or exc.__cause__.code >= 500)):
                try:
                    return self.command("result", request=json.loads(body))
                except AccessServerError:
                    raise AccessServerError("Результат неизвестен. Сверьте операцию со службой.") from exc
            raise

    def _send(self, request, timeout: int) -> dict:
        try:
            with self.opener(request, timeout=timeout) as response:
                raw = response.read(1 << 22)
        except urllib.error.HTTPError as error:
            detail = ""
            try:
                detail = json.loads(error.read(4096) or b"{}").get("error", "")
            except (ValueError, OSError):
                pass
            if detail == "no_decision":
                raise AccessServerError("Нет действующего решения организации для этого ресурса.") from error
            if detail == "build_not_approved":
                raise AccessServerError("Состав выпуска не утверждён для этого ключа. Передайте опись главному администратору.") from error
            if detail == "release_key_not_authorized":
                raise AccessServerError("Главный администратор не подтвердил ключ выпуска.") from error
            if detail == "concurrent_change":
                raise AccessServerError("Версия на сервере изменилась (concurrent_change).") from error
            reason = _EXPLAIN.get(error.code, f"код {error.code}")
            raise AccessServerError(f"{reason}{f' ({detail})' if detail else ''}") from error
        except OSError as error:
            raise AccessServerError(f"сервер доступа недоступен: {error}") from error
        return json.loads(raw) if raw else {}

    # -- носители -------------------------------------------------------------
    def issue_activation(self, media: str, ttl: int = ACTIVATION_TTL_SECONDS, *, replace=False) -> str:
        """Новый код активации носителя. Возвращает код -- показать администратору."""
        shown, digest = new_activation_code()
        reply = self.command("replace_factor" if replace else "activation", media=media, verified=True,
                             code_hash=digest, expires=int(time.time()) + ttl)
        self.activation_expires = reply["expires"]
        return shown

    def issue_identity(self, media, employee, device, recipient):
        data = dict(media=media, employee=employee, device=device, recipient=recipient)
        record = self.records.get(media)
        proof = getattr(record, "release_proof", {})
        if record and (getattr(record, "is_revoked", False) or
                       getattr(record, "device_public_key_b64", device) != device or
                       getattr(record, "assignment_public_key_b64", recipient) != recipient):
            raise AccessServerError("Не подтверждены статус или ключи носителя.")
        if proof:
            data["release"] = hashlib.sha256(poa_assignment.canonical(proof)).hexdigest()
        signature = signing_key(self.seed).sign(b"issue " + poa_assignment.canonical(data))
        first = bool(proof and getattr(record, "revocation_counter", None) == 0
                     and not getattr(record, "employee_id", ""))
        result = self.command("issue", media=media, evidence=data, signature=poa_assignment.encode(signature),
                              proof=proof, register=first)
        if first:
            counter = result.get("registry_counter")
            if type(counter) is not int or counter < 1:
                raise AccessServerError("Служба не подтвердила регистрацию носителя.")
            record.revocation_counter = max(record.revocation_counter, counter)

    def _get_assignment(self, media: str, recipient: str) -> dict | None:
        record = self.records.get(media)
        if record is not None and (getattr(record, "is_revoked", True)
                or not recipient or getattr(record, "assignment_public_key_b64", "") != recipient):
            raise AccessServerError("Не подтверждены статус или ключ получателя в контейнере.")
        response = self.command("get_targets", media=media)
        if not isinstance(response, dict) or "assignment" not in response or "targets" in response:
            raise AccessServerError("сервер доступа должен вернуть зашифрованные назначения носителя")
        bundle = response["assignment"]
        try:
            public = signing_key(self.seed).public_key()
            if bundle is not None:
                poa_assignment.verify_bundle(bundle, public, media, recipient)
            evidence = response["evidence"]
            public.verify(poa_assignment.decode(response["signature"], 64),
                          b"issue " + poa_assignment.canonical(evidence))
            if evidence["recipient"] != recipient or evidence["media"] != media or record is not None and (
                    record.is_revoked or record.assignment_public_key_b64 != recipient
                    or record.device_public_key_b64 != evidence["device"] or record.employee_id != evidence["employee"]):
                raise ValueError
        except Exception as exc:
            raise AccessServerError(f"Не подтверждены выдача или подпись назначения ({exc})") from exc
        return bundle

    def _source(self, media, recipient, bundle):
        if bundle is None:
            return []
        saved = self.sources.get(media, {})
        if saved.get("digest") == poa_assignment.sha256(bundle):
            return deepcopy(saved["targets"])
        if all("admin" in packet for packet in bundle["packets"].values()):
            return poa_assignment.admin_targets(bundle, signing_key(self.seed), media, recipient)
        raise AccessServerError("Нет исходных параметров этой версии. Требуется сверка контейнера.")

    def set_targets(self, media: str, targets: list[dict], *, recipient_b64: str = "") -> int:
        if not recipient_b64:
            raise AccessServerError("Для записи нужны зашифрованные назначения. Перевыпустите носитель.")
        owner_key = signing_key(self.seed)
        old_bundle = self._get_assignment(media, recipient_b64)
        previous = 0
        if old_bundle is not None:
            try:
                previous = poa_assignment.verify_bundle(
                    old_bundle, owner_key.public_key(), media, recipient_b64)["version"]
            except poa_assignment.AssignmentError as exc:
                raise AccessServerError(f"прежние назначения не прошли проверку ({exc})") from exc
        try:
            bundle = poa_assignment.create_bundle(
                owner_key, media, recipient_b64, previous + 1, targets, old_bundle=old_bundle,
                source=self._source(media, recipient_b64, old_bundle))
        except poa_assignment.AssignmentError as exc:
            raise AccessServerError(f"не удалось подготовить зашифрованные назначения ({exc})") from exc
        count = self.command("targets", media=media, assignment=bundle, previous=previous)["count"]
        source = self.sources.setdefault(media, {})
        source.update(digest=poa_assignment.sha256(bundle), targets=deepcopy(targets),
                      versions={e["id"]: e["version"] for e in bundle["document"]["manifest"]["entries"]})
        return count

    def get_targets(self, media: str, *, recipient_b64: str = "") -> list[dict]:
        if not recipient_b64:
            return self.command("get_targets", media=media).get("targets", [])
        bundle = self._get_assignment(media, recipient_b64)
        try:
            return self._source(media, recipient_b64, bundle)
        except poa_assignment.AssignmentError as exc:
            raise AccessServerError(f"не удалось открыть зашифрованные назначения ({exc})") from exc

    def unblock(self, media: str) -> None:
        self.command("unblock", media=media)

    def set_vipnet_password(self, media: str, password: str) -> None:
        self.command("dst", media=media, password=password)

    # -- группы и выпуски ---------------------------------------------------------
    def group(self, group_id: str, parent: str = "root") -> None:
        self.command("group", id=group_id, parent=parent)

    def move_media(self, media: str, group_id: str) -> None:
        self.command("media_group", media=media, group=group_id)

    def assign(self, group_id: str, distribution: str | None) -> None:
        self.command("assign", group=group_id, distribution=distribution)

    def allow_vm(self, group_id: str, allow: bool | None) -> None:
        self.command("policy", group=group_id, allow_vm=allow)

    def distribution(self, dist: str, family: str, arch: str, layout: int,
                     min_serial: int = 0) -> None:
        self.command("distribution", id=dist, family=family, arch=arch, layout=layout,
                     min_serial=min_serial)

    def upload(self, dist: str, serial: int, path: str, name: str | None = None) -> str:
        """Потоковая выгрузка файла выпуска. Возвращает SHA-256."""
        transport.endpoint(self.url, AccessServerError)
        name = name or os.path.basename(path)
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
        sha = digest.hexdigest()
        size = os.path.getsize(path)
        message = f"poa-upload {dist} {serial} {name} {sha} {size}".encode("ascii")
        with open(path, "rb") as body:
            request = urllib.request.Request(
                f"{self.url.rstrip('/')}/admin/v3/upload/{dist}/{serial}/{name}",
                data=body, method="PUT",
                headers={
                    "Content-Length": str(size), "X-POA-SHA256": sha,
                    "X-POA-Key-Id": key_id(self.seed),
                    "X-POA-Signature": base64.b64encode(signing_key(self.seed).sign(message)).decode(),
                },
            )
            self._send(request, UPLOAD_TIMEOUT_SECONDS)
        return sha

    def publish_release(self, dist: str, serial: int, paths: list[str], progress=None) -> None:
        """Выгружает файлы выпуска и объявляет его. Порядок важен: сервер
        принимает объявление, только если все файлы уже лежат и сходятся.
        `progress(номер, всего, имя)` -- перед каждым файлом."""
        files = {}
        for index, path in enumerate(paths):
            if progress:
                progress(index, len(paths), os.path.basename(path))
            files[os.path.basename(path)] = self.upload(dist, serial, path)
        self.command("release", distribution=dist, serial=serial, files=files)

    def overview(self) -> dict:
        """Группы, дистрибутивы с выпусками, носители по группам."""
        return self.command("overview")

    def set_vpn_remotes(self, remotes: list[dict], gateway_name: str = "") -> None:
        """Адреса шлюза и имя в его сертификате (носитель сверяет его)."""
        self.command("vpn", remotes=remotes, gateway_name=gateway_name)

    def publish_descriptor(self, document: dict) -> int:
        return self.command("descriptor", document=document).get("serial", 0)

    def log(self, since: int = 0, events_since: int = 0, *, media=None) -> dict:
        return self.command("log", since=since, events_since=events_since, media=media)


def vault_login(url, key_path, passphrase):
    """Расшифровать личный ключ на время сеанса хранилища."""
    from pathlib import Path
    from urllib.parse import urlsplit
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    parts = urlsplit(url)
    if (parts.scheme != "https" or not parts.hostname or parts.username is not None or
            parts.query or parts.fragment or not passphrase):
        raise AccessServerError("Нужны адрес HTTPS и пароль ключа входа.")
    try:
        with Path(key_path).open("rb") as handle:
            key = serialization.load_pem_private_key(handle.read(16384), passphrase.encode())
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError
    except (OSError, ValueError, TypeError) as exc:
        raise AccessServerError("Не удалось открыть зашифрованный ключ входа Ed25519.") from exc
    return AccessClient(url.rstrip("/"), b"", login_key=key)


def load_vault(login: AccessClient, password: str, local_path, minimum_version: int):
    from ..container import ContainerManager
    from .. import crypto
    answer = login.command("vault_read")
    version = answer.get("version")
    if type(version) is not int or version < max(1, minimum_version):
        if type(version) is int and version == 0 and not minimum_version:
            raise AccessServerError("Для этого ключа ещё нет контейнера на сервере.")
        raise AccessServerError("Актуальная версия контейнера не подтверждена.")
    try:
        kdf = crypto.KdfParams.from_dict(json.loads(answer["envelope"])["kdf"])
        if (kdf.algo != "scrypt" or not crypto.SCRYPT_N <= kdf.n <= crypto.SCRYPT_N_CEILING
                or kdf.n & (kdf.n-1) or kdf.r != crypto.SCRYPT_R or kdf.p != crypto.SCRYPT_P
                or kdf.length != crypto.KEY_LENGTH or len(kdf.salt) != crypto.SALT_LENGTH):
            raise ValueError
    except (ValueError, KeyError, TypeError) as exc:
        raise AccessServerError("Неверные параметры защиты контейнера.") from exc
    container = ContainerManager().open_envelope(answer["envelope"], password, local_path)
    if (key_id(container.admin_authority_secret) == login.identity()
            or container.data.vault_owner != login.identity() or container.data.vault_version != version):
        container.scrub()
        raise AccessServerError("Владелец или версия контейнера не подтверждены.")
    return container, version


def save_vault(login: AccessClient, container, version: int):
    from ..container import ContainerManager
    owner = login.identity()
    if (key_id(container.admin_authority_secret) == owner or container.data.vault_owner not in ("", owner)
            or version != container.data.vault_version):
        raise AccessServerError("Проверьте владельца, версию и отдельный ключ входа.")
    envelope = ContainerManager().envelope(container, vault=(owner, version+1))
    result = login.command("vault_save", previous=version, envelope=envelope)
    if result.get("version") != version+1:
        raise AccessServerError("Сохранение не подтверждено.")
    container.data.vault_owner, container.data.vault_version = owner, version+1
    return version+1
