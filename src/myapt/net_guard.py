# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Differentiated anti-SSRF URL/IP validation, DNS-pinning connections, and safe opener."""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from myapt.errors import ExitCode, MyAptError, redact_secrets

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
DnsResolver = Callable[[str, int], list[str]]

_IPV4_LINK_LOCAL = ipaddress.IPv4Network("169.254.0.0/16")
_IPV6_LINK_LOCAL = ipaddress.IPv6Network("fe80::/10")
_IPV6_NAT64 = ipaddress.IPv6Network("64:ff9b::/96")
_IPV6_ULA = ipaddress.IPv6Network("fc00::/7")
_IPV4_CGNAT = ipaddress.IPv4Network("100.64.0.0/10")
_RFC1918_NETS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
MAX_REDIRECTS = 5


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


def _unwrap_ipv6_embedded(addr: ipaddress.IPv6Address) -> IPAddress:
    if addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    if addr.sixtofour is not None:
        return addr.sixtofour
    if addr in _IPV6_NAT64:
        return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    return addr


def _unwrap_ip(ip_str: str) -> IPAddress:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError as exc:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Invalid resolved IP address: {ip_str!r}",
        ) from exc
    if isinstance(addr, ipaddress.IPv6Address):
        return _unwrap_ipv6_embedded(addr)
    return addr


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


def _is_always_forbidden(addr: IPAddress) -> bool:
    if is_metadata_or_link_local(addr) or addr.is_unspecified or addr.is_multicast:
        return True
    return _has_forbidden_teredo(addr)


def _is_ip_allowed(addr: IPAddress, policy: NetPolicy) -> bool:
    if _is_always_forbidden(addr):
        return False
    if addr.is_loopback:
        return policy.allow_loopback
    if is_private_lan(addr):
        return policy.allow_private_lan
    return addr.is_global


def validate_ip_address(ip_str: str, policy: NetPolicy) -> IPAddress:
    """Validate a single IP against anti-SSRF rules, raising exit 4 if blocked."""
    addr = _unwrap_ip(ip_str)
    if _is_always_forbidden(addr):
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Blocked link-local or cloud metadata address: {addr}",
            data={"blocked_ip": str(addr)},
            hints=("Cloud metadata (169.254.0.0/16, fe80::/10) is always blocked.",),
        )
    if not _is_ip_allowed(addr, policy):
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
        return parsed.port or default_port
    except ValueError as exc:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Invalid URL port: {safe_url}",
        ) from exc


def _parse_host_port(url: str, policy: NetPolicy) -> tuple[str, int]:
    safe_url = redact_secrets(url)
    if not url or _has_forbidden_url_chars(url):
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"URL contains forbidden whitespace or control characters: {safe_url}",
        )
    parsed = urllib.parse.urlsplit(url)
    default_port = _validate_scheme(parsed.scheme, policy, safe_url)
    host = parsed.hostname
    if not host:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Invalid URL host: {safe_url}",
        )
    return host, _extract_valid_port(parsed, default_port, safe_url)


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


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
    if skip_dns_for_proxy and not _is_ip_literal(host):
        return host, []
    return host, _resolve_and_validate_ips(host, port, policy, resolver)


@dataclass(frozen=True)
class _PinConfig:
    policy: NetPolicy
    resolver: DnsResolver | None
    ssl_context: ssl.SSLContext


def _connect_pinned_socket(
    host: str,
    port: int,
    timeout: float | None,
    ctx: _PinConfig,
) -> socket.socket:
    resolve_fn = default_dns_resolver if ctx.resolver is None else ctx.resolver
    ips = resolve_fn(host, port)
    if not ips:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"No IP addresses resolved for host '{host}'.",
        )
    validated = [str(validate_ip_address(ip_str, ctx.policy)) for ip_str in ips]
    return socket.create_connection((validated[0], port), timeout)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection pinning TCP dial directly to anti-SSRF-validated IP."""

    def __init__(
        self,
        host: str,
        pin: _PinConfig,
        timeout: float | None = None,
    ) -> None:
        super().__init__(host, timeout=timeout)
        self._pin = pin

    def connect(self) -> None:
        self.sock = _connect_pinned_socket(
            self.host, self.port, self.timeout, self._pin
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection pinning TCP dial to validated IP while preserving TLS SNI."""

    def __init__(
        self,
        host: str,
        pin: _PinConfig,
        timeout: float | None = None,
    ) -> None:
        super().__init__(host, timeout=timeout, context=pin.ssl_context)
        self._pin = pin

    def connect(self) -> None:
        self.sock = _connect_pinned_socket(
            self.host, self.port, self.timeout, self._pin
        )
        tunnel_host: str | None = getattr(self, "_tunnel_host", None)
        sni_host = tunnel_host or self.host
        if tunnel_host:
            tunnel_fn = getattr(self, "_tunnel", None)
            if callable(tunnel_fn):
                tunnel_fn()
        self.sock = self._pin.ssl_context.wrap_socket(
            self.sock, server_hostname=sni_host
        )


class _SafeHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, pin: _PinConfig) -> None:
        super().__init__()
        self._pin = pin

    def http_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(
            lambda host, timeout=None, **_kw: _PinnedHTTPConnection(
                host, self._pin, timeout=timeout
            ),
            req,
        )


class _SafeHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, pin: _PinConfig) -> None:
        super().__init__(context=pin.ssl_context)
        self._pin = pin

    def https_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(
            lambda host, timeout=None, **_kw: _PinnedHTTPSConnection(
                host, self._pin, timeout=timeout
            ),
            req,
        )


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """HTTP redirect handler enforcing `NetPolicy` and max hops on every target."""

    def __init__(
        self,
        policy: NetPolicy,
        *,
        resolver: DnsResolver | None = None,
        skip_dns_for_proxy: bool = False,
    ) -> None:
        self._policy = policy
        self._resolver = resolver
        self._skip_dns = skip_dns_for_proxy
        self._hops = 0

    def redirect_request(  # noqa: PLR0913
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        self._hops += 1
        if self._hops > MAX_REDIRECTS:
            raise MyAptError(
                ExitCode.NETWORK_INTEGRITY_ERROR,
                f"Too many HTTP redirects (>{MAX_REDIRECTS}).",
            )
        validate_url(
            newurl,
            self._policy,
            resolver=self._resolver,
            skip_dns_for_proxy=self._skip_dns,
        )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _proxy_policy_for(policy: NetPolicy) -> NetPolicy:
    return NetPolicy(
        require_https=False,
        allow_private_lan=policy.allow_private_lan,
        allow_loopback=policy.allow_loopback or policy.allow_private_lan,
    )


def _resolve_proxy_map(
    proxy_url: str,
    proxy_policy: NetPolicy,
    resolver: DnsResolver | None,
) -> dict[str, str]:
    if not proxy_url:
        return {}
    validate_url(proxy_url, proxy_policy, resolver=resolver)
    return {"http": proxy_url, "https": proxy_url}


def build_safe_opener(
    policy: NetPolicy,
    *,
    proxy_url: str = "",
    resolver: DnsResolver | None = None,
    ssl_context: ssl.SSLContext | None = None,
) -> urllib.request.OpenerDirector:
    """Build a hardened urllib opener with TLS verification, DNS pinning, and anti-SSRF."""
    context = ssl.create_default_context() if ssl_context is None else ssl_context
    proxy_policy = _proxy_policy_for(policy)
    proxy_map = _resolve_proxy_map(proxy_url, proxy_policy, resolver)
    conn_policy = proxy_policy if proxy_map else policy
    pin = _PinConfig(policy=conn_policy, resolver=resolver, ssl_context=context)
    handlers: list[urllib.request.BaseHandler] = [
        _SafeHTTPHandler(pin),
        _SafeHTTPSHandler(pin),
        SafeRedirectHandler(
            policy,
            resolver=resolver,
            skip_dns_for_proxy=bool(proxy_map),
        ),
        urllib.request.ProxyHandler(proxy_map),
    ]
    return urllib.request.build_opener(*handlers)
