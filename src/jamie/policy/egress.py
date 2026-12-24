"""Resolved-IP, punycode/IDNA, 6to4, and IPv4-mapped IPv6 egress proxy guard."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

_BLOCKED_6TO4 = ipaddress.IPv6Network("2002::/16")
_BLOCKED_IPV4_MAPPED = ipaddress.IPv6Network("::ffff:0:0/96")


class EgressBlockedError(PermissionError):
    """Raised when an outbound target fails DNS/IP/punycode egress validation."""


def normalize_hostname(hostname: str) -> str:
    """Normalize a hostname via strict IDNA/punycode ASCII encoding."""
    cleaned = hostname.strip().rstrip(".").lower()
    if not cleaned:
        raise EgressBlockedError("Empty hostname")
    try:
        return cleaned.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise EgressBlockedError(f"Invalid IDNA hostname {hostname!r}: {exc}") from exc


def is_blocked_ip(ip_str: str, *, allow_loopback: bool = False) -> bool:
    """Return True if an IP address is private, link-local, metadata, 6to4, or mapped private."""
    addr = ipaddress.ip_address(ip_str)
    if isinstance(addr, ipaddress.IPv6Address):
        if addr in _BLOCKED_6TO4:
            return True
        if addr in _BLOCKED_IPV4_MAPPED and addr.ipv4_mapped is not None:
            return is_blocked_ip(str(addr.ipv4_mapped), allow_loopback=allow_loopback)

    if addr.is_loopback:
        return not allow_loopback
    return bool(
        addr.is_private
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def validate_egress_target(
    url: str,
    *,
    allowed_hosts: frozenset[str],
    allow_loopback: bool = False,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
) -> tuple[str, list[str]]:
    """Validate URL host (punycode-normalized) and all resolved IPs against egress rules."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise EgressBlockedError(f"Unsupported URL: {url!r}")

    norm_host = normalize_hostname(parsed.hostname)
    norm_allowed = {normalize_hostname(h) for h in allowed_hosts}
    if norm_host not in norm_allowed:
        raise EgressBlockedError(f"Host {norm_host!r} is not in allowed_hosts")

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = resolver(norm_host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise EgressBlockedError(f"DNS resolution failed for {norm_host!r}: {exc}") from exc

    resolved_ips: list[str] = []
    for info in infos:
        ip_str = str(info[4][0])
        if is_blocked_ip(ip_str, allow_loopback=allow_loopback):
            raise EgressBlockedError(f"Resolved IP {ip_str!r} for {norm_host!r} is blocked by egress policy")
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise EgressBlockedError(f"No IP addresses resolved for {norm_host!r}")
    return norm_host, resolved_ips
