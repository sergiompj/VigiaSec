from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit


BLOCKED_IPV4 = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
]

BLOCKED_IPV6 = [
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]

BLOCKED_HOSTS = {"localhost", "metadata.google.internal", "169.254.169.254"}


def _resolve_host(host: str) -> list[str]:
    resolved: set[str] = set()
    infos = socket.getaddrinfo(host, None)
    for info in infos:
        sockaddr = info[4]
        resolved.add(sockaddr[0])
    return sorted(resolved)


def _is_blocked_ip(raw_ip: str) -> bool:
    ip = ipaddress.ip_address(raw_ip)
    networks = BLOCKED_IPV4 if ip.version == 4 else BLOCKED_IPV6
    return any(ip in network for network in networks)


def assert_safe_url(url: str) -> list[str]:
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"}:
        raise ValueError("Redirect ou alvo com protocolo nao suportado")
    host = (parts.hostname or "").lower()
    if host in BLOCKED_HOSTS:
        raise ValueError("Host bloqueado por politica de SSRF")
    resolved = _resolve_host(host)
    if not resolved:
        raise ValueError("Nao foi possivel resolver o host")
    for ip in resolved:
        if _is_blocked_ip(ip):
            raise ValueError(f"Host bloqueado por politica de SSRF ({ip})")
    return resolved
