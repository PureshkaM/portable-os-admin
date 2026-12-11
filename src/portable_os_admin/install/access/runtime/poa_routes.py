"""Доверенные реализации маршрутов. Назначение выбирает только ключ реестра."""
from __future__ import annotations

import os
import re
import shutil

import poa_client
import poa_firewall
import poa_openvpn
from poa_assignment import DIRECT, EXTERNAL_OPENVPN


class OpenVPN:
    uses_vpn = True

    def __init__(self, external):
        self.external = external

    def request(self, service):
        return (None, None) if self.external else service._vpn_key()

    def prepare(self, service, grant, key):
        profile = grant["vpn"]
        addresses = poa_firewall.resolve4(grant["target"]["host"])
        if not addresses:
            raise poa_client.AccessError(409, "vpn_profile")
        grant["work_addresses"] = addresses
        if not self.external:
            return openvpn_config(profile, key.decode("ascii"),
                                  profile.get("gateway_name") or service.config.get("gateway_name", ""),
                                  service.interface)
        remotes = [dict(remote, host=ip) for remote in profile["remotes"]
                   for ip in poa_firewall.resolve4(remote["host"])]
        try:
            config = poa_openvpn.client_config({**profile, "remotes": remotes}, service.interface, addresses)
        except ValueError as exc:
            raise poa_client.AccessError(409, "vpn_profile") from exc
        grant["vpn"] = {"remotes": remotes}
        return config

    def open_network(self, service, deadline, token):
        grant = service.grant
        target = grant["target"]
        if "work_addresses" in grant:
            target = {**target, "_addresses": grant["work_addresses"]}
        service.firewall.open_session(grant["vpn"]["remotes"], target, service.interface, deadline, token)

    def start(self, service, config):
        service._vpn_up(config)

    def state(self, service):
        return service.vpn_state()

    def stop(self, service):
        service.run(["systemctl", "stop", f"poa-vpn@{service.session_id}.service"], check=False)
        shutil.rmtree(os.path.join(service.vpn_run, service.session_id), ignore_errors=True)


class DirectRuDesktop:
    uses_vpn = False

    def request(self, service):
        return None, None

    def prepare(self, service, grant, key):
        # Общий ретранслятор принимает подключения ко многим ID. До проверки
        # политики исходящих сессий сетевое разрешение выдать нельзя.
        raise poa_client.AccessError(409, "rudesktop_policy")

    def state(self, service):
        return "down"

    def stop(self, service):
        pass


ROUTES = {None: OpenVPN(False), EXTERNAL_OPENVPN: OpenVPN(True), DIRECT: DirectRuDesktop()}


def openvpn_config(vpn: dict, key_pem: str, gateway_name: str, interface: str) -> str:
    """Конфигурация клиента: всё внутри файла, ключ -- только в /run."""
    name = r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}"
    if (vpn.get("provider") != "openvpn" or not re.fullmatch(name, gateway_name)
            or not re.fullmatch(r"tun[0-9a-f]{12}", interface)):
        raise ValueError("Не задан проверяемый профиль шлюза")
    lines = []
    for r in vpn["remotes"]:
        if (not re.fullmatch(name, r["host"]) or r["proto"] not in ("udp", "tcp")
                or type(r["port"]) is not int or not 1 <= r["port"] <= 65535):
            raise ValueError("Некорректный адрес шлюза")
        lines.append(f"remote {r['host']} {r['port']} {'udp' if r['proto'] == 'udp' else 'tcp-client'}")
    if not lines:
        raise ValueError("Не задан адрес шлюза")
    for field, label in (("ca", "CERTIFICATE"), ("cert", "CERTIFICATE"),
                         ("tls_crypt_v2", "OpenVPN tls-crypt-v2 client key")):
        if field == "tls_crypt_v2" and not vpn.get(field):
            continue
        if not re.fullmatch(f"-----BEGIN {label}-----\n[A-Za-z0-9+/=\n]+-----END {label}-----\n?", vpn[field]):
            raise ValueError("Повреждены реквизиты шлюза")
    remotes = "\n".join(lines)
    verify = f"verify-x509-name {gateway_name} name\n"
    tc2 = f"<tls-crypt-v2>\n{vpn['tls_crypt_v2'].rstrip()}\n</tls-crypt-v2>\n" if vpn.get("tls_crypt_v2") else ""
    return (
        f"client\ndev {interface}\ndev-type tun\n" + remotes + "\n"
        "remote-cert-tls server\n" + verify +
        "tls-version-min 1.3\n"
        "data-ciphers AES-256-GCM:CHACHA20-POLY1305\n"
        "nobind\npersist-tun\nverb 2\n"
        # Маршруты только к назначенным целям -- их и выдаёт шлюз; всё прочее
        # не уходит в туннель и закрыто сетевым экраном носителя (Э14).
        f"<ca>\n{vpn['ca']}</ca>\n<cert>\n{vpn['cert']}</cert>\n<key>\n{key_pem}</key>\n" + tc2
    )
