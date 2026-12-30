# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""DNS-pinning HTTP(S) connections, strict proxy/redirect handlers, and safe opener."""

from __future__ import annotations

import base64
import http.client
import socket
import ssl
import urllib.parse
import urllib.request
from collections.abc import MutableMapping
from dataclasses import dataclass
from typing import Any

from myapt._net_policy import (
    GLOBAL_HTTPS_POLICY,
    DnsResolver,
    IPAddress,
    NetPolicy,
    default_dns_resolver,
    is_metadata_or_link_local,
    is_private_lan,
    is_rfc1918,
    validate_ip_address,
    validate_url,
)
from myapt.errors import ExitCode, MyAptError

MAX_REDIRECTS = 5

__all__ = [
    "GLOBAL_HTTPS_POLICY",
    "MAX_REDIRECTS",
    "DnsResolver",
    "IPAddress",
    "NetPolicy",
    "SafeRedirectHandler",
    "build_safe_opener",
    "default_dns_resolver",
    "is_metadata_or_link_local",
    "is_private_lan",
    "is_rfc1918",
    "validate_ip_address",
    "validate_url",
]


@dataclass(frozen=True)
class _PinConfig:
    policy: NetPolicy
    resolver: DnsResolver | None
    ssl_context: ssl.SSLContext


def _dial_candidates(
    ips: list[str],
    port: int,
    timeout: float | None,
) -> socket.socket:
    last_exc = OSError("No candidate IPs to dial")
    for ip_str in ips:
        try:
            return socket.create_connection((ip_str, port), timeout)
        except OSError as exc:
            last_exc = exc
    raise last_exc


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
    for ip_str in ips:
        validate_ip_address(ip_str, ctx.policy)
    return _dial_candidates(ips, port, timeout)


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


def _url_origin(url: str) -> tuple[str, str, int]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    default_port = 443 if scheme == "https" else 80
    return scheme, (parsed.hostname or "").lower(), parsed.port or default_port


def _pop_header_ci(mapping: MutableMapping[str, str], lower_name: str) -> None:
    for key in tuple(mapping):
        if key.lower() == lower_name:
            mapping.pop(key, None)


def _strip_sensitive_redirect_headers(
    req: urllib.request.Request,
    old_url: str,
    new_url: str,
) -> None:
    _pop_header_ci(req.headers, "proxy-authorization")
    _pop_header_ci(req.unredirected_hdrs, "proxy-authorization")
    if _url_origin(old_url) != _url_origin(new_url):
        _pop_header_ci(req.headers, "authorization")
        _pop_header_ci(req.unredirected_hdrs, "authorization")


def _proxy_hostport(parsed: urllib.parse.SplitResult) -> str:
    netloc = parsed.netloc
    return netloc.rsplit("@", 1)[1] if "@" in netloc else netloc


def _proxy_basic_auth(parsed: urllib.parse.SplitResult) -> str | None:
    if parsed.username is None:
        return None
    user = urllib.parse.unquote(parsed.username)
    passwd = urllib.parse.unquote(parsed.password or "")
    token = base64.b64encode(f"{user}:{passwd}".encode()).decode("ascii")
    return f"Basic {token}"


def _attach_proxy_auth(
    req: urllib.request.Request,
    parsed: urllib.parse.SplitResult,
) -> None:
    auth = _proxy_basic_auth(parsed)
    if auth is not None:
        _pop_header_ci(req.headers, "proxy-authorization")
        req.add_unredirected_header("Proxy-authorization", auth)


def _is_already_proxied(req: urllib.request.Request) -> bool:
    return req.has_proxy() or bool(getattr(req, "_tunnel_host", None))


def _reject_unsupported_proxy_tunnel(orig_type: str, proxy_type: str) -> None:
    if orig_type == "https" and proxy_type == "https":
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            "HTTPS proxy tunneling for HTTPS targets (TLS-in-TLS) is not supported.",
            hints=("Configure an http:// proxy or DIRECT for https targets.",),
        )


class _StrictProxyHandler(urllib.request.ProxyHandler):
    """ProxyHandler ignoring env `no_proxy` and keeping proxy credentials unredirected."""

    def proxy_open(
        self,
        req: urllib.request.Request,
        proxy: str,
        type: str,
    ) -> Any:
        _ = type
        if _is_already_proxied(req):
            return None
        orig_type = req.type
        parsed = urllib.parse.urlsplit(proxy)
        proxy_type = parsed.scheme.lower() or orig_type
        _reject_unsupported_proxy_tunnel(orig_type, proxy_type)
        _attach_proxy_auth(req, parsed)
        req.set_proxy(urllib.parse.unquote(_proxy_hostport(parsed)), proxy_type)
        if orig_type in {proxy_type, "https"}:
            return None
        timeout: Any = getattr(req, "timeout", socket.getdefaulttimeout())
        return self.parent.open(req, timeout=timeout)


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
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is not None:
            _strip_sensitive_redirect_headers(new_req, req.full_url, newurl)
        return new_req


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
        _StrictProxyHandler(proxy_map),
    ]
    return urllib.request.build_opener(*handlers)
