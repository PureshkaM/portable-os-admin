"""Сетевой фильтр носителя. Срок рабочего допуска исполняет ядро Linux."""
from __future__ import annotations

import ipaddress
import re
import secrets
import socket
import subprocess
import time
from pathlib import Path

TABLE = "poa"
PORTAL_USER = "poa-portal"
MAX_LEASE = 300

# Длина IP-пакета без данных при TCP-заголовке от 5 до 15 слов.
# Для IPv4 разрешаем обычный 20-байтовый IP-заголовок, для IPv6 — TCP
# непосредственно за основным заголовком. Остальные формы после срока закрыты.
EMPTY_TCP4 = ", ".join(f"{words} . {20 + 4 * words}" for words in range(5, 16))
EMPTY_TCP6 = ", ".join(f"{words} . {4 * words}" for words in range(5, 16))

# Только служебные запросы и портал помечаются для получения ответа.
# В обоих направлениях каждый рабочий пакет проверяется по живому набору.
RULESET = f"""table inet {TABLE} {{
    set server4 {{ type ipv4_addr . inet_service; }}
    set server6 {{ type ipv6_addr . inet_service; }}
    set dns4 {{ type ipv4_addr; }}
    set dns6 {{ type ipv6_addr; }}
    set client_uid {{ type uid; }}
    set gateway4 {{ type ipv4_addr . inet_proto . inet_service; flags timeout; }}
    set target4 {{ type ifname . ipv4_addr . inet_service; flags timeout; }}

    set direct_live {{ typeof numgen inc mod 1; flags timeout; }}
    chain direct_out {{ }}
    chain direct_guard {{ }}
    set requests {{ typeof numgen inc mod 1; flags timeout; }}
    chain lease_in {{ }}
    chain lease_out {{ }}
    chain work_in {{
        iif lo ct direction original ct mark 0x504f42 meta l4proto {{ tcp, udp }} th dport 53 numgen inc mod 1 @direct_live accept
        ct direction reply ct state established ct mark 0x504f42 numgen inc mod 1 @direct_live accept
        ct direction reply ct state established iifname . ip saddr . tcp sport @target4 accept
        ct direction reply ct state established ip saddr . meta l4proto . th sport @gateway4 accept
    }}
    chain work_out {{
        oif lo ct direction reply ct state established ct mark 0x504f42 meta l4proto {{ tcp, udp }} th sport 53 numgen inc mod 1 @direct_live accept
        jump direct_out
        meta skuid @client_uid oifname . ip daddr . tcp dport @target4 ct mark set 0x504f43 accept
        meta skuid 0 ip daddr . meta l4proto . th dport @gateway4 ct mark set 0x504f43 accept
    }}
    chain input {{
        type filter hook input priority 0; policy drop;
        jump lease_in
        ct mark 0x504f43 meta l4proto tcp reject with tcp reset
        ct mark 0x504f43 drop
        ct mark 0x504f42 meta l4proto tcp reject with tcp reset
        ct mark 0x504f42 drop
        iif lo accept
        iifname "tun*" drop
        ct direction reply ct state established ct mark 0x504f41 accept
        udp sport 67 udp dport 68 accept
        udp sport 547 udp dport 546 accept
        icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert }} accept
    }}
    chain output {{
        type filter hook output priority 0; policy drop;
        jump lease_out
        ct mark 0x504f43 ip hdrlength 5 tcp flags & (fin|rst) != 0 tcp doff . ip length {{ {EMPTY_TCP4} }} accept
        ct mark 0x504f43 drop
        ct mark 0x504f42 ip hdrlength 5 tcp flags & (fin|rst) != 0 tcp doff . ip length {{ {EMPTY_TCP4} }} accept
        ct mark 0x504f42 ip6 nexthdr tcp tcp flags & (fin|rst) != 0 tcp doff . ip6 length {{ {EMPTY_TCP6} }} accept
        jump direct_guard
        ct mark 0x504f42 drop
        meta skuid @client_uid drop
        oif lo accept
        oifname "tun*" drop
        udp sport 68 udp dport 67 accept
        udp sport 546 udp dport 547 accept
        icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit }} accept
        ip daddr @dns4 meta l4proto {{ tcp, udp }} th dport 53 ct mark set 0x504f41 accept
        ip6 daddr @dns6 meta l4proto {{ tcp, udp }} th dport 53 ct mark set 0x504f41 accept
        meta skuid 0 ip daddr . tcp dport @server4 ct mark set 0x504f41 accept
        meta skuid 0 ip6 daddr . tcp dport @server6 ct mark set 0x504f41 accept
        meta skuid "{PORTAL_USER}" tcp dport {{ 80, 443 }} ct mark set 0x504f41 accept
        counter comment "poa-drop"
    }}
    chain forward {{
        type filter hook forward priority 0; policy drop;
    }}
}}
"""


def boottime() -> float:
    # На носителе обязательно Linux. На хосте разработки часы подменяют тесты.
    if hasattr(time, "CLOCK_BOOTTIME"):
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    return time.monotonic()


def resolve4(host: str) -> list[str]:
    try:
        return sorted({info[4][0] for info in socket.getaddrinfo(host, None, socket.AF_INET)})
    except OSError:
        return []


def resolver_addresses() -> list:
    addresses = set()
    for path in ("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"):
        try:
            lines = Path(path).read_text().splitlines()
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) >= 2 and fields[0] == "nameserver":
                try:
                    addresses.add(ipaddress.ip_address(fields[1].split("%", 1)[0]))
                except ValueError:
                    continue
    return sorted(addresses, key=lambda ip: (ip.version, int(ip)))


class Firewall:
    def __init__(self, runner=subprocess.run) -> None:
        self.run = runner
        self._peer = None

    def _nft(self, script: str) -> None:
        self.run(["nft", "-f", "-"], input=script, text=True, check=True)

    def load(self) -> None:
        self._nft(f"table inet {TABLE}\ndelete table inet {TABLE}\n{RULESET}")

    @staticmethod
    def _replace(name: str, elements: list[str]) -> str:
        script = f"flush set inet {TABLE} {name}\n"
        if elements:
            script += f"add element inet {TABLE} {name} {{ {', '.join(elements)} }}\n"
        return script

    def bind_client(self, uid: int) -> None:
        if type(uid) is not int or uid <= 0:
            raise ValueError("Нужен непривилегированный пользователь киоска")
        self._nft(self._replace("client_uid", [str(uid)]))

    def allow_server(self, host: str, port: int = 443) -> list[str]:
        resolvers = resolver_addresses()
        self._nft("".join(self._replace(f"dns{v}", [str(ip) for ip in resolvers if ip.version == v])
                          for v in (4, 6)))
        try:
            ips = {ipaddress.ip_address(r[4][0]) for r in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)}
        except OSError:
            ips = set()
        addresses = sorted(ips, key=lambda ip: (ip.version, int(ip)))
        self._nft("".join(self._replace(f"server{v}", [
            f"{a} . {p}" for a in addresses if a.version == v for p in sorted({80, int(port)})
        ]) for v in (4, 6)))
        return [str(ip) for ip in addresses]

    def begin_request(self) -> int:
        # Таймер ядра стартует до обращения к серверу. Приостановка процесса
        # между проверкой ответа и nft не продлевает пятиминутное окно.
        token = secrets.randbelow(2**31 - 1) + 1
        self._nft(f"add element inet {TABLE} requests {{ {token} timeout {MAX_LEASE - 1}s }}")
        return token

    def open_session(self, remotes: list[dict], target: dict, interface: str,
                     deadline: float, token: int) -> None:
        if type(token) is not int or not 0 < token < 2**31:
            raise ValueError("Нужен идентификатор запроса допуска")
        if not re.fullmatch(r"tun[0-9a-f]{1,12}", interface):
            raise ValueError("Некорректный интерфейс VPN")
        gateways = set()
        for remote in remotes:
            proto = remote["proto"]
            if proto not in ("udp", "tcp"):
                raise ValueError("Неизвестный транспорт VPN")
            for address in resolve4(remote["host"]):
                gateways.add(f"{address} . {proto} . {int(remote['port'])}")
        addresses = target["_addresses"] if "_addresses" in target else resolve4(target["host"])
        addresses = [str(ipaddress.IPv4Address(a)) for a in addresses]
        targets = [f'"{interface}" . {ipaddress.IPv4Address(a)} . {int(target["port"])}' for a in addresses]
        # DNS может занять время. Рассчитываем оставшийся срок после разрешения имён.
        # Секундный запас покрывает округление таймеров ядра.
        ttl = min(MAX_LEASE, int(deadline - boottime())) - 1
        if ttl <= 0 or not gateways or not targets:
            self.close_session()
            raise ValueError("Срок допуска истёк или адрес назначения не определён")
        self._nft(self._lease_chains(token) + self._replace("direct_live", [])
                  + self._replace("gateway4", [f"{e} timeout {ttl}s" for e in sorted(gateways)])
                  + self._replace("target4", [f"{e} timeout {ttl}s" for e in targets]))

        self._peer = (interface, addresses, int(target["port"]))

    def finish_tunnel(self, interface: str) -> None:
        """Сначала запретить данные клиента, передать разрыв через ещё живой VPN."""
        if not self._peer or self._peer[0] != interface:
            return
        _, addresses, port = self._peer
        # Срок уже действующего разрешения шлюза не продлевается. Даже при
        # остановке процесса клиент сразу теряет доступ в обоих направлениях.
        self._nft(self._replace("target4", []) + self._replace("direct_live", []))
        try:
            result = self.run(["ip", "-o", "-4", "addr", "show", "dev", interface],
                              capture_output=True, text=True, check=True, timeout=1)
            local = [str(ipaddress.IPv4Interface(row.split()[3]).ip)
                     for row in result.stdout.splitlines() if len(row.split()) >= 4]
            if not local or not addresses:
                return
            # Только локальные TCP-сокеты данного туннеля к разрешённым адресам.
            # Ядро посылает пустой RST. Общие правила блокируют полезную нагрузку.
            expr = ["("]
            for a in addresses:
                if len(expr) > 1:
                    expr.append("or")
                expr.extend(["dst", a])
            self.run(["ss", "-K", "-4tn", "state", "established", "src", local[0],
                      *expr, ")", "dport", "=", f":{port}"], capture_output=True, check=True, timeout=1)
            time.sleep(.3)
        except (OSError, ValueError, subprocess.SubprocessError):
            # При отсутствии интерфейса или поддержки уничтожения сокетов
            # всё равно немедленно закрываем шлюз и останавливаем процессы.
            return

    @staticmethod
    def _lease_chains(token: int) -> str:
        return "".join(f"flush chain inet {TABLE} lease_{d}\n"
                       f"add rule inet {TABLE} lease_{d} numgen inc mod 1 offset {token} @requests jump work_{d}\n"
                       for d in ("in", "out"))

    def prepare_direct(self) -> None:
        # Идентификатор cgroup разрешается ядром после создания slice.
        # После истечения допуска даже диспетчер root не попадает в правила
        # DNS, loopback и служебного HTTPS. AF_UNIX для IPC не фильтруется.
        group = 'socket cgroupv2 level 1 "poarudesktop.slice"'
        self._nft(self._replace("direct_live", [])
                  + f"flush chain inet {TABLE} direct_guard\n"
                  + f"add rule inet {TABLE} direct_guard {group} drop\n"
                  + f"flush chain inet {TABLE} direct_out\n"
                  + f"add rule inet {TABLE} direct_out {group} oifname != lo meta l4proto {{ tcp, udp }} "
                    "ct direction original numgen inc mod 1 @direct_live ct mark set 0x504f42 accept\n"
                  + f"add rule inet {TABLE} direct_out {group} oifname lo meta l4proto {{ tcp, udp }} "
                    "th dport 53 numgen inc mod 1 @direct_live ct mark set 0x504f42 accept\n")

    def open_direct(self, deadline: float, token: int) -> None:
        ttl = min(MAX_LEASE, int(deadline - boottime())) - 1
        if type(token) is not int or not 0 < token < 2**31 or ttl <= 0:
            self.close_session()
            raise ValueError("Недействительный допуск RuDesktop")
        self._nft(self._lease_chains(token) + self._replace("gateway4", []) + self._replace("target4", [])
                  + self._replace("direct_live", [f"0 timeout {ttl}s"]))

    def close_session(self) -> None:
        self._peer = None
        self._nft(self._replace("gateway4", []) + self._replace("target4", [])
                  + self._replace("direct_live", []) + self._replace("requests", []))

    def quarantine(self) -> None:
        # Изменение наборов запросом в полёте уже не восстановит правила accept.
        self._nft(f"flush chain inet {TABLE} work_in\nflush chain inet {TABLE} work_out\n"
                  + self._replace("gateway4", []) + self._replace("target4", []))
