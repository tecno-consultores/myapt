# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Anti-SSRF IP/URL policy validation and DNS resolution helpers (REQ-009)."""

from __future__ import annotations

import contextlib
import ipaddress
import socket
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass

from myapt.errors import ExitCode, MyAptError, redact_secrets

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
DnsResolver = Callable[[str, int], list[str]]

_IPV4_LINK_LOCAL = ipaddress.IPv4Network("169.254.0.0/16")
_IPV6_LINK_LOCAL = ipaddress.IPv6Network("fe80::/10")
_IPV6_NAT64 = ipaddress.IPv6Network("64:ff9b::/96")
_IPV6_SIIT = ipaddress.IPv6Network("::ffff:0:0:0/96")
_IPV6_COMPAT = ipaddress.IPv6Network("::/96")
_IPV6_COMPAT_EXCLUDED: frozenset[ipaddress.IPv6Address] = frozenset(
    {ipaddress.IPv6Address("::"), ipaddress.IPv6Address("::1")}
)
_IPV6_ULA = ipaddress.IPv6Network("fc00::/7")
_IPV4_CGNAT = ipaddress.IPv4Network("100.64.0.0/10")
_RFC1918_NETS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)


@dataclass(frozen=True)
class NetPolicy:
    """Network access control policy distinguishing global repos vs LAN mirrors."""

    require_https: bool = True
    allow_private_lan: bool = False
    allow_loopback: bool = False


GLOBAL_HTTPS_POLICY = NetPolicy(
    require_https=True,
    allow_private_lan=False,
    allow_loopback=False,
)


def _is_deprecated_embedded_v6(addr: IPAddress) -> bool:
    if not isinstance(addr, ipaddress.IPv6Address):
        return False
    if addr in _IPV6_SIIT:
        return True
    return addr in _IPV6_COMPAT and addr not in _IPV6_COMPAT_EXCLUDED


def _has_tail_v4_prefix(addr: ipaddress.IPv6Address) -> bool:
    return addr in _IPV6_NAT64 or _is_deprecated_embedded_v6(addr)


def _unwrap_ipv6_embedded(addr: ipaddress.IPv6Address) -> IPAddress:
    if addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    if addr.sixtofour is not None:
        return addr.sixtofour
    if _has_tail_v4_prefix(addr):
        return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    return addr


def _parse_ip(ip_str: str) -> IPAddress:
    try:
        return ipaddress.ip_address(ip_str)
    except ValueError as exc:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Invalid resolved IP address: {ip_str!r}",
        ) from exc


def _unwrap_addr(raw_addr: IPAddress) -> IPAddress:
    if isinstance(raw_addr, ipaddress.IPv6Address):
        return _unwrap_ipv6_embedded(raw_addr)
    return raw_addr


def _has_forbidden_teredo(addr: IPAddress) -> bool:
    if not isinstance(addr, ipaddress.IPv6Address) or addr.teredo is None:
        return False
    server, client = addr.teredo
    return _is_always_forbidden(server) or _is_always_forbidden(client)


def is_metadata_or_link_local(addr: IPAddress) -> bool:
    """Return True if address belongs to link-local / cloud metadata ranges."""
    if isinstance(addr, ipaddress.IPv4Address):
        return addr in _IPV4_LINK_LOCAL
    return addr in _IPV6_LINK_LOCAL


def is_rfc1918(addr: IPAddress) -> bool:
    """Return True if IPv4 address belongs to RFC1918 private LAN ranges."""
    if not isinstance(addr, ipaddress.IPv4Address):
        return False
    return any(addr in net for net in _RFC1918_NETS)


def is_private_lan(addr: IPAddress) -> bool:
    """Return True for RFC1918, CGNAT (100.64.0.0/10), or IPv6 ULA (fc00::/7)."""
    if isinstance(addr, ipaddress.IPv4Address):
        return is_rfc1918(addr) or addr in _IPV4_CGNAT
    return addr in _IPV6_ULA


def _is_forbidden_ipv6(addr: IPAddress) -> bool:
    return isinstance(addr, ipaddress.IPv6Address) and (
        addr.is_site_local or addr.scope_id is not None
    )


def _is_always_forbidden(addr: IPAddress) -> bool:
    if is_metadata_or_link_local(addr) or addr.is_unspecified:
        return True
    return addr.is_multicast or _is_forbidden_ipv6(addr) or _has_forbidden_teredo(addr)


def _is_ip_allowed(addr: IPAddress, policy: NetPolicy) -> bool:
    if _is_always_forbidden(addr):
        return False
    if addr.is_loopback:
        return policy.allow_loopback
    if is_private_lan(addr):
        return policy.allow_private_lan
    return addr.is_global and not addr.is_reserved


def _reject_scoped_ipv6(raw_addr: IPAddress) -> None:
    if isinstance(raw_addr, ipaddress.IPv6Address) and raw_addr.scope_id is not None:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Blocked scoped IPv6 address: {raw_addr}",
            data={"blocked_ip": str(raw_addr)},
        )


def validate_ip_address(ip_str: str, policy: NetPolicy) -> IPAddress:
    """Validate a single IP against anti-SSRF rules, raising exit 4 if blocked."""
    raw_addr = _parse_ip(ip_str)
    _reject_scoped_ipv6(raw_addr)
    addr = _unwrap_addr(raw_addr)
    if _is_always_forbidden(addr):
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Blocked link-local or cloud metadata address: {addr}",
            data={"blocked_ip": str(addr)},
            hints=("Cloud metadata (169.254.0.0/16, fe80::/10) is always blocked.",),
        )
    if _is_deprecated_embedded_v6(raw_addr) or not _is_ip_allowed(addr, policy):
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Blocked non-global target IP under current network policy: {addr}",
            data={"blocked_ip": str(addr)},
            hints=("PPA and custom repo URLs must resolve exclusively to global IPs.",),
        )
    return addr


def default_dns_resolver(host: str, port: int) -> list[str]:
    """Resolve host to deduplicated list of IP address strings."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"DNS resolution failed for host '{host}': {exc}",
        ) from exc
    ips = list(dict.fromkeys(str(info[4][0]) for info in infos))
    if not ips:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"DNS returned zero IP addresses for host '{host}'.",
        )
    return ips


def _has_forbidden_url_chars(url: str) -> bool:
    return any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url)


def _validate_scheme(scheme: str, policy: NetPolicy, safe_url: str) -> int:
    lowered = scheme.lower()
    if policy.require_https and lowered != "https":
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"HTTPS is required for URL: {safe_url}",
            hints=("Use an https:// URL or disable [download].require_https.",),
        )
    if lowered not in {"http", "https"}:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Unsupported URL scheme '{lowered}': {safe_url}",
        )
    return 443 if lowered == "https" else 80


def _extract_valid_port(
    parsed: urllib.parse.SplitResult,
    default_port: int,
    safe_url: str,
) -> int:
    try:
        port = parsed.port
    except ValueError as exc:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Invalid URL port: {safe_url}",
        ) from exc
    if port is None:
        return default_port
    if port == 0:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Invalid URL port 0: {safe_url}",
        )
    return port


def _split_url_host(
    url: str,
    safe_url: str,
) -> tuple[urllib.parse.SplitResult, str | None]:
    try:
        parsed = urllib.parse.urlsplit(url)
        return parsed, parsed.hostname
    except ValueError as exc:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Malformed URL syntax: {safe_url}",
        ) from exc


def _parse_host_port(url: str, policy: NetPolicy) -> tuple[str, int]:
    safe_url = redact_secrets(url)
    if not url or _has_forbidden_url_chars(url):
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"URL contains forbidden whitespace or control characters: {safe_url}",
        )
    parsed, host = _split_url_host(url, safe_url)
    default_port = _validate_scheme(parsed.scheme, policy, safe_url)
    if not host:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Invalid URL host: {safe_url}",
        )
    return host, _extract_valid_port(parsed, default_port, safe_url)


def _parse_ip_literal(host: str) -> str | None:
    stripped = host.rstrip(".")
    with contextlib.suppress(ValueError):
        return str(ipaddress.ip_address(stripped))
    with contextlib.suppress(OSError):
        return socket.inet_ntoa(socket.inet_aton(stripped))
    return None


def _resolve_and_validate_ips(
    host: str,
    port: int,
    policy: NetPolicy,
    resolver: DnsResolver | None,
) -> list[str]:
    resolve_fn = default_dns_resolver if resolver is None else resolver
    ips = resolve_fn(host, port)
    if not ips:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"No IP addresses resolved for host '{host}'.",
        )
    for ip_str in ips:
        validate_ip_address(ip_str, policy)
    return ips


def validate_url(
    url: str,
    policy: NetPolicy,
    *,
    resolver: DnsResolver | None = None,
    skip_dns_for_proxy: bool = False,
) -> tuple[str, list[str]]:
    """Validate URL scheme, host, and every resolved IP against `NetPolicy`."""
    host, port = _parse_host_port(url, policy)
    literal_ip = _parse_ip_literal(host)
    if literal_ip is not None:
        validate_ip_address(literal_ip, policy)
        return host, [literal_ip]
    if skip_dns_for_proxy:
        return host, []
    return host, _resolve_and_validate_ips(host, port, policy, resolver)
