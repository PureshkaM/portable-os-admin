"""Серверный контейнер. В сеансе остаются ключ входа и ключ текущей версии."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import threading

from cryptography.hazmat.primitives import serialization

from .. import crypto
from ..container import ContainerManager
from ..errors import ContainerAuthenticationError, WeakPasswordError
from . import access_client
from .access_client import AccessServerError


def server_address(value):
    import ipaddress
    from urllib.parse import urlsplit
    try:
        if not value or any(c.isspace() for c in value):
            raise ValueError
        if "://" not in value:
            if value.count(":") > 1 and not value.startswith("["):
                value = "[" + str(ipaddress.IPv6Address(value)) + "]"
            value = "https://" + value
        url = urlsplit(value)
        if (url.scheme != "https" or not url.hostname or url.username is not None or url.port == 0
                or url.path not in ("", "/") or url.query or url.fragment):
            raise ValueError
        ipaddress.ip_address(url.hostname)
        return "https://" + url.netloc
    except ValueError as exc:
        raise AccessServerError("Укажите IP сервера и при необходимости порт HTTPS.") from exc


def public_login(path):
    from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
    with Path(path).open("rb") as stream:
        key = serialization.load_pem_public_key(stream.read(16384))
    if isinstance(key, ed25519.Ed25519PublicKey):
        raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    elif isinstance(key, rsa.RSAPublicKey) and key.key_size == 2048 and key.public_numbers().e == 65537:
        raw = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    else:
        raise ValueError
    return hashlib.sha256(raw).hexdigest(), base64.b64encode(raw).decode()


class HardwareLogin:
    """Закрытый ключ выполняет операции в чипе до закрытия сеанса."""

    def __init__(self, token):
        from ..rutoken import ADMIN
        from cryptography.hazmat.primitives.asymmetric import rsa
        self.token = token
        self.handle, modulus = token.key(ADMIN)
        self.public = rsa.RSAPublicNumbers(65537, int.from_bytes(modulus, "big")).public_key()
        self.der = self.public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    def sign(self, data):
        from ..rutoken import TokenError
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives import hashes
        from cryptography.exceptions import InvalidSignature
        try:
            sig = self.token.sign_sha256(self.handle, data)
            self.public.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
            return sig
        except (TokenError, InvalidSignature) as exc:
            raise AccessServerError("Не удалось подтвердить личный ключ Рутокена.") from exc

    def close(self):
        self.token.close()


def hardware_login(url, serial, pin):
    from ..rutoken import open_token, TokenError
    import urllib.request
    token = None
    try:
        token = open_token(serial, pin, False)
        key = HardwareLogin(token)
        return access_client.AccessClient(url, b"", login_key=key,
            opener=urllib.request.build_opener(access_client._NoVaultRedirect()).open)
    except Exception as exc:
        if token:
            token.close()
        if isinstance(exc, TokenError):
            raise AccessServerError(str(exc)) from exc
        raise


def _secret(login, password):
    # Отдельный контекст для шифрования. На сервер идут только подписи команд
    # и шифртекст. Далее используется обычный scrypt с солью контейнера.
    if isinstance(login.login_key, HardwareLogin):
        # Домен отличен от JSON-команд. Результат никогда не отправляется серверу.
        proof = login.login_key.sign(b"workplace-vault-v1\0" + login.login_key.der)
        return "K2" + hmac.digest(proof, password.encode(), "sha256").hex()
    raw = login.login_key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                        serialization.NoEncryption())
    return "K1" + hmac.digest(raw, b"admin-vault-v1\0" + password.encode(), "sha256").hex()


def _strong(password):
    problems = crypto.validate_password_strength(password)
    if problems:
        raise WeakPasswordError(problems)


def _revision(container):
    data = container.data.to_dict()
    data.pop("vault_version", None)
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).digest()


class Vault:
    """Общая точка записи для приложения, мастера выпуска и операций с носителем."""

    def __init__(self, login, remember):
        self.login = login
        self.remember = remember
        self._saved = None
        self._lock = threading.RLock()

    def save(self, container, *, force=False):
        with self._lock:
            if container.closed or self.login is None:
                raise AccessServerError("Сеанс хранилища закрыт.")
            revision = _revision(container)
            if revision == self._saved and not force:
                return
            version = access_client.save_vault(self.login, container, container.data.vault_version)
            self._saved = revision
            self.remember(version)

    @property
    def hardware(self):
        return self.login is not None and isinstance(self.login.login_key, HardwareLogin)

    def change_password(self, container, password, destination=None):
        """Сначала сохранить новый защищённый PEM. Прежний файл не перезаписывается."""
        _strong(password)
        with self._lock:
            if self.login is None or container.closed:
                raise AccessServerError("Сеанс хранилища закрыт.")
            params = crypto.calibrated_kdf_params()
            key = crypto.derive_key(_secret(self.login, password), params)
            if not self.hardware:
                pem = self.login.login_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                           serialization.BestAvailableEncryption(password.encode()))
                with os.fdopen(os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
                    stream.write(pem)
                    stream.flush()
                    os.fsync(stream.fileno())
            old = container.key, container.kdf_params
            container.rekey(key, params)
            try:
                self.save(container, force=True)
            except Exception:
                container.rekey(*old)
                raise

    def close(self):
        with self._lock:
            if self.login is not None:
                if self.hardware:
                    self.login.login_key.close()
                self.login.login_key = None
                self.login = None


def connect(url, key_path, password, *, token_serial=None, pin=None, mode="open", source=None, previous="", minimum=None, remember=None):
    """Открыть, создать или однократно перенести контейнер. Файл результата не создаётся."""
    url = server_address(url)
    if token_serial is not None:
        if not token_serial or not pin or not password or key_path:
            raise AccessServerError("Нужны номер Рутокена, PIN и пароль контейнера.")
        if pin == password:
            raise AccessServerError("Задайте пароль контейнера, отличный от PIN.")
        if mode in ("create", "migrate"):
            _strong(password)
        login = hardware_login(url, token_serial, pin)
    else:
        login = access_client.vault_login(url, key_path, password)
    owner = login.identity()
    store = Vault(login, lambda v: remember(owner, v) if remember else None)
    manager = ContainerManager()
    opened = None
    try:
        version = int(minimum(owner)) if minimum else 0
        secret = _secret(login, password)
        if mode == "open":
            try:
                opened, current = access_client.load_vault(login, secret, None, version)
            except ContainerAuthenticationError as exc:
                raise AccessServerError("Контейнер не открыт. Проверьте пароль и версию контейнера.") from exc
            store._saved = _revision(opened)
            store.remember(current)
        elif mode in ("create", "migrate"):
            _strong(password)
            if mode == "migrate" and not source:
                opened, _ = access_client.load_vault(login, previous, None, version)
            else:
                status = login.command("vault_read")
                if version or status.get("version") != 0 or status.get("envelope") != "":
                    raise AccessServerError("Сервер не подтвердил пустое хранилище. Перезапись запрещена.")
                if mode == "create":
                    opened = manager.create_in_memory(secret)
                else:
                    opened = manager.open(Path(source), previous)
                    if opened.data.vault_owner or opened.data.vault_version:
                        raise AccessServerError("Получите актуальный контейнер с сервера.")
                    opened.path = None
            if mode == "migrate":
                params = crypto.calibrated_kdf_params()
                opened.rekey(crypto.derive_key(secret, params), params)
            _ = opened.admin_authority_secret
            opened.data.vault_owner = owner
            store.save(opened)
        else:
            raise ValueError("Неизвестный режим входа")
        opened.remote = store
        return opened
    except Exception:
        if opened is not None:
            opened.scrub()
        store.close()
        raise


def generate_login(path, password):
    """На рабочем месте создаётся ключ, на сервер передаётся только открытая часть."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    _strong(password)
    private = Path(path)
    public = private.with_name(private.stem + ".pub.pem")
    if public.exists():
        raise FileExistsError(public)
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.BestAvailableEncryption(password.encode()))
    with os.fdopen(os.open(private, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
        stream.write(pem)
    with public.open("xb") as stream:
        stream.write(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                   serialization.PublicFormat.SubjectPublicKeyInfo))
    return public


def main():
    import argparse
    from getpass import getpass
    parser = argparse.ArgumentParser(description="Подготовка личного ключа или однократный перенос контейнера")
    commands = parser.add_subparsers(dest="action", required=True)
    issue = commands.add_parser("key")
    issue.add_argument("pem", type=Path)
    migrate = commands.add_parser("migrate")
    migrate.add_argument("server")
    migrate.add_argument("pem", type=Path)
    migrate.add_argument("--source", type=Path, help="Старый локальный файл. Без параметра — прежняя серверная версия.")
    args = parser.parse_args()
    password = getpass("Пароль личного ключа: ")
    if args.action == "key":
        if password != getpass("Повторите пароль: "):
            parser.error("Пароли не совпадают.")
        path = generate_login(args.pem, password)
        print("Открытый ключ", path, "SHA-256", public_login(path)[0])
    else:
        container = connect(args.server, args.pem, password, mode="migrate",
                            source=args.source, previous=getpass("Прежний пароль контейнера: "))
        try:
            print("Подтверждена серверная версия", container.data.vault_version)
        finally:
            container.scrub()


if __name__ == "__main__":
    main()
