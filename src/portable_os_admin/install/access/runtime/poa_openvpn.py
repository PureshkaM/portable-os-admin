"""Импорт реквизитов OpenVPN и конфигурация одного разрешённого соединения."""
from __future__ import annotations

import base64
import ipaddress
import re
import shlex

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization

MAX_PROFILE_BYTES = 24 * 1024
MAX_ENDPOINTS = 16
CIPHERS = ("AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305")
TLS_VERSIONS = ("1.2", "1.3")
PROTOCOLS = {"udp": "udp", "udp4": "udp", "tcp": "tcp", "tcp-client": "tcp", "tcp4-client": "tcp"}
TAGS = {"ca", "cert", "key", "tls-crypt", "tls-crypt-v2"}

# Параметры, значения которых служебная среда назначает сама.
COMPATIBLE_FLAGS = {"client", "tls-client", "pull", "nobind", "persist-key", "persist-tun", "auth-nocache"}


class ProfileError(ValueError):
    pass


def _host(host):
    if not isinstance(host, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}", host):
        raise ProfileError("Некорректное имя или IPv4-адрес VPN-шлюза.")
    return host


def _port(raw):
    if not isinstance(raw, str) or not re.fullmatch(r"[0-9]{1,5}", raw) or not 1 <= int(raw) <= 65535:
        raise ProfileError("Некорректный порт VPN-шлюза.")
    return int(raw)


def _certificates(text):
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+?-----END CERTIFICATE-----", text)
    if not blocks or "\n".join(blocks) != text:
        raise ProfileError("Некорректный сертификат OpenVPN.")
    return [x509.load_pem_x509_certificate(block.encode("ascii")) for block in blocks]


def _certificates_and_key(ca, cert, key):
    try:
        _certificates(ca)
        certificate = _certificates(cert)[0]
        if not re.fullmatch(r"-----BEGIN ((?:RSA |EC )?PRIVATE KEY)-----\n[A-Za-z0-9+/=\n]+?-----END \1-----", key):
            raise ProfileError("Нужен встроенный закрытый ключ OpenVPN без пароля.")
        private = serialization.load_pem_private_key(key.encode("ascii"), password=None)
        encoding = serialization.Encoding.DER
        public_format = serialization.PublicFormat.SubjectPublicKeyInfo
        if private.public_key().public_bytes(encoding, public_format) != certificate.public_key().public_bytes(
            encoding, public_format
        ):
            raise ProfileError("Закрытый ключ OpenVPN не совпадает с сертификатом клиента.")
    except ProfileError:
        raise
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise ProfileError("Не удалось прочитать сертификаты или закрытый ключ OpenVPN.") from exc


def _check_tls_key(tag, value):
    if tag == "tls-crypt":
        pattern = r"-----BEGIN OpenVPN Static key V1-----\n([a-fA-F0-9\n]+)\n-----END OpenVPN Static key V1-----"
    else:
        pattern = r"-----BEGIN OpenVPN tls-crypt-v2 client key-----\n([A-Za-z0-9+/=\n]+)\n-----END OpenVPN tls-crypt-v2 client key-----"
    match = re.fullmatch(pattern, value)
    if not match:
        raise ProfileError("Некорректный ключ защиты канала OpenVPN.")
    raw = match[1].replace("\n", "")
    try:
        good = len(raw) == 512 if tag == "tls-crypt" else 256 < len(base64.b64decode(raw, validate=True)) <= 1024
    except ValueError:
        good = False
    if not good:
        raise ProfileError("Некорректная длина ключа защиты канала OpenVPN.")


def checked_profile(profile):
    """Проверка полей, в том числе после расшифрования на носителе."""
    required = {"remotes", "gateway_name", "tls_min", "ciphers", "ca", "cert", "key"}
    if not isinstance(profile, dict) or not required <= profile.keys() or profile.keys() - (required | TAGS):
        raise ProfileError("Профиль OpenVPN неполный.")
    remotes = profile["remotes"]
    if not isinstance(remotes, list) or not 1 <= len(remotes) <= MAX_ENDPOINTS:
        raise ProfileError("Укажи от одного до 16 адресов VPN-шлюза.")
    for remote in remotes:
        if not isinstance(remote, dict) or set(remote) != {"host", "port", "proto"}:
            raise ProfileError("Некорректный адрес VPN-шлюза.")
        _host(remote["host"])
        if type(remote["port"]) is not int or not 1 <= remote["port"] <= 65535 or remote["proto"] not in ("udp", "tcp"):
            raise ProfileError("Некорректный порт или протокол VPN-шлюза.")
    _host(profile["gateway_name"])
    ciphers = profile["ciphers"]
    if profile["tls_min"] not in TLS_VERSIONS or not isinstance(ciphers, list) or not ciphers or len(ciphers) > len(CIPHERS) \
            or any(cipher not in CIPHERS for cipher in ciphers) or len(set(ciphers)) != len(ciphers):
        raise ProfileError("Поддерживаются TLS от 1.2 и шифры AES-GCM либо ChaCha20-Poly1305.")
    material = [value for tag, value in profile.items() if tag in TAGS]
    if any(not isinstance(value, str) or not value.isascii() for value in material) \
            or sum(map(len, material)) > MAX_PROFILE_BYTES:
        raise ProfileError("Слишком большой или повреждённый профиль OpenVPN.")
    control = profile.keys() & {"tls-crypt", "tls-crypt-v2"}
    if len(control) > 1:
        raise ProfileError("В профиле нужен один способ защиты канала OpenVPN.")
    for tag in control:
        _check_tls_key(tag, profile[tag])
    _certificates_and_key(profile["ca"], profile["cert"], profile["key"])
    return profile


def import_profile(text):
    if not isinstance(text, str) or len(text.encode("utf-8")) > MAX_PROFILE_BYTES or "\x00" in text:
        raise ProfileError("Профиль OpenVPN слишком большой или повреждён.")
    profile = {"remotes": [], "tls_min": "1.2", "ciphers": list(CIPHERS)}
    deferred_remotes = []
    protocol, port = "udp", 1194
    seen = set()
    tag = None
    content = []
    for line_number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if tag is not None:
            if line == f"</{tag}>":
                profile[tag] = "\n".join(content)
                tag, content = None, []
            elif line and not line.startswith(("#", ";")):
                content.append(line)
            continue
        if not line or line.startswith(("#", ";")):
            continue
        match = re.fullmatch(r"<([a-z-]+[0-9]?)>", line)
        if match and match[1] in TAGS and match[1] not in profile:
            tag = match[1]
            continue
        try:
            option, *args = shlex.split(line, comments=True)
            if option != "remote" and option in seen:
                raise ValueError
            seen.add(option)
            if option == "remote" and 1 <= len(args) <= 3:
                deferred_remotes.append(args)
            elif option == "proto" and len(args) == 1:
                protocol = PROTOCOLS[args[0]]
            elif option == "port" and len(args) == 1:
                port = _port(args[0])
            elif option == "verify-x509-name" and len(args) == 2 and args[1] == "name":
                profile["gateway_name"] = _host(args[0])
            elif option == "tls-version-min" and len(args) == 1 and args[0] in TLS_VERSIONS:
                profile["tls_min"] = args[0]
            elif option == "data-ciphers" and len(args) == 1:
                profile["ciphers"] = args[0].split(":")
            elif option == "cipher" and len(args) == 1 and args[0] in CIPHERS:
                profile.setdefault("cipher", args[0])
            elif not _compatible_option(option, args):
                raise ValueError
        except (ValueError, KeyError) as exc:
            raise ProfileError(f"Недопустимый параметр OpenVPN в строке {line_number}.") from exc
    if tag is not None:
        raise ProfileError("Встроенный блок OpenVPN не закрыт.")
    legacy_cipher = profile.pop("cipher", None)
    if legacy_cipher and "data-ciphers" not in seen:
        profile["ciphers"] = [legacy_cipher]
    for args in deferred_remotes:
        try:
            transport = PROTOCOLS[args[2]] if len(args) == 3 else protocol
        except KeyError as exc:
            raise ProfileError("Неподдерживаемый протокол VPN-шлюза.") from exc
        profile["remotes"].append({"host": _host(args[0]), "port": _port(args[1]) if len(args) >= 2 else port,
                                   "proto": transport})
    return checked_profile(profile)


def _compatible_option(option, args):
    return (
        (option in COMPATIBLE_FLAGS and not args)
        or (option in ("dev", "dev-type") and args == ["tun"])
        or (option == "remote-cert-tls" and args == ["server"])
        or (option == "auth" and len(args) == 1 and args[0] in ("SHA256", "SHA384", "SHA512"))
        or (option == "verb" and len(args) == 1 and re.fullmatch(r"(?:[0-9]|1[01])", args[0]))
        or (option == "resolv-retry" and len(args) == 1 and re.fullmatch(r"(?:infinite|[0-9]{1,5})", args[0]))
    )


def client_config(profile, interface, targets):
    """Принимает только уже разрешённые IPv4, маршруты задаёт сам."""
    checked_profile(profile)
    if not re.fullmatch(r"tun[0-9a-f]{12}", interface) or not 1 <= len(targets) <= MAX_ENDPOINTS:
        raise ProfileError("Не задан туннель к рабочему месту.")
    lines = ["client", f"dev {interface}", "dev-type tun", "nobind", "remote-cert-tls server",
             f"verify-x509-name {profile['gateway_name']} name",
             f"tls-version-min {profile['tls_min']}", f"data-ciphers {':'.join(profile['ciphers'])}",
             "auth-nocache", "allow-compression no", "script-security 1", "verb 2", "route-nopull",
             'pull-filter ignore "dns"', 'pull-filter ignore "ifconfig-ipv6"', 'pull-filter ignore "ping"',
             "ping 10", "ping-restart 30"]
    for remote in profile["remotes"]:
        address = ipaddress.IPv4Address(remote["host"])
        proto = "udp4" if remote["proto"] == "udp" else "tcp4-client"
        lines.append(f"remote {address} {remote['port']} {proto}")
    lines.extend(f"route {ipaddress.IPv4Address(target)} 255.255.255.255 vpn_gateway" for target in targets)
    for tag in sorted(profile.keys() & TAGS):
        lines.extend((f"<{tag}>", profile[tag], f"</{tag}>"))
    return "\n".join(lines) + "\n"
