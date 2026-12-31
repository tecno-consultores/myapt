# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for differentiated anti-SSRF network guard and safe redirects (REQ-009)."""

from __future__ import annotations

import http.server
import socket
import threading
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest

from myapt.errors import ExitCode, MyAptError
from myapt.net_guard import (
    GLOBAL_HTTPS_POLICY,
    NetPolicy,
    build_safe_opener,
    default_dns_resolver,
    is_metadata_or_link_local,
    is_rfc1918,
    validate_ip_address,
    validate_url,
)


class _RedirectHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        _ = (format, args)

    def _redirect(self, target: str) -> None:
        self.send_response(302)
        self.send_header("Location", target)
        self.end_headers()

    def do_GET(self) -> None:
        port = self.server.server_port  # type: ignore[attr-defined]
        if self.path.startswith("/chain/"):
            step = int(self.path.split("/")[-1])
            if step == 10:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"done")
                return
            self._redirect(f"http://127.0.0.1:{port}/chain/{step + 1}")
            return
        routes = {
            "/to-meta": "http://169.254.169.254/latest/meta-data",
            "/to-rfc1918": "http://192.168.1.50/secret",
            "/hop": f"http://127.0.0.1:{port}/ok",
        }
        if self.path in routes:
            self._redirect(routes[self.path])
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")


@contextmanager
def _redirect_server() -> Iterator[str]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize(
    "ip_str",
    [
        "169.254.169.254",
        "169.254.0.1",
        "fe80::1",
        "::ffff:169.254.169.254",
        "::169.254.169.254",
        "::ffff:0:169.254.169.254",
        "64:ff9b::a9fe:a9fe",
        "2002:a9fe:a9fe::1",
        "0.0.0.0",  # noqa: S104
        "224.0.0.1",
    ],
)
def test_req009_metadata_and_link_local_always_blocked(ip_str: str) -> None:
    """REQ-009: Cloud metadata and link-local IPs (incl. SIIT/compat/NAT64/6to4) are always blocked."""
    permissive_lan = NetPolicy(
        require_https=False, allow_private_lan=True, allow_loopback=True
    )
    embedded_meta = {
        "::ffff:169.254.169.254",
        "::169.254.169.254",
        "::ffff:0:169.254.169.254",
        "64:ff9b::a9fe:a9fe",
        "2002:a9fe:a9fe::1",
    }
    expected_ip = "169.254.169.254" if ip_str in embedded_meta else ip_str
    for policy in (GLOBAL_HTTPS_POLICY, permissive_lan):
        with pytest.raises(MyAptError) as exc:
            validate_ip_address(ip_str, policy)
        assert exc.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
        assert (
            exc.value.message
            == f"Blocked link-local or cloud metadata address: {expected_ip}"
        )
        assert exc.value.data == {"blocked_ip": expected_ip}
        assert exc.value.hints == (
            "Cloud metadata (169.254.0.0/16, fe80::/10) is always blocked.",
        )


@pytest.mark.parametrize("lan_ip", ["10.0.0.5", "172.16.4.20", "192.168.1.99"])
def test_req009_rfc1918_global_vs_lan_policy(lan_ip: str) -> None:
    """REQ-009: RFC1918 blocked on global ppa/repo policy, allowed on downloader LAN policy."""
    with pytest.raises(MyAptError) as exc:
        validate_ip_address(lan_ip, GLOBAL_HTTPS_POLICY)
    assert exc.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
    assert (
        exc.value.message
        == f"Blocked non-global target IP under current network policy: {lan_ip}"
    )
    assert exc.value.data == {"blocked_ip": lan_ip}
    assert exc.value.hints == (
        "PPA and custom repo URLs must resolve exclusively to global IPs.",
    )

    lan_policy = NetPolicy(require_https=False, allow_private_lan=True)
    addr = validate_ip_address(lan_ip, lan_policy)
    assert is_rfc1918(addr) is True
    assert is_metadata_or_link_local(addr) is False


def test_req009_global_loopback_and_ipv6_classification() -> None:
    """REQ-009: Global IPv4/IPv6 allowed; loopback gated by allow_loopback."""
    v4 = validate_ip_address("93.184.216.34", GLOBAL_HTTPS_POLICY)
    v6 = validate_ip_address("2606:2800:220:1:248:1893:25c8:1946", GLOBAL_HTTPS_POLICY)
    assert is_rfc1918(v4) is False
    assert is_rfc1918(v6) is False
    assert is_metadata_or_link_local(v6) is False

    with pytest.raises(MyAptError) as exc_lo:
        validate_ip_address("127.0.0.1", GLOBAL_HTTPS_POLICY)
    assert exc_lo.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    loop_policy = NetPolicy(require_https=False, allow_loopback=True)
    assert str(validate_ip_address("127.0.0.1", loop_policy)) == "127.0.0.1"
    assert str(validate_ip_address("::1", loop_policy)) == "::1"

    with pytest.raises(MyAptError) as exc_bad:
        validate_ip_address("not-an-ip", loop_policy)
    assert exc_bad.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR


def test_req009_url_validation_scheme_host_port_dns(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-009 / REQ-022: Validates scheme, host, port, DNS, and redacts credentials."""
    resolved_ports: list[int] = []

    def capture_resolver(h: str, p: int) -> list[str]:
        resolved_ports.append(p)
        return ["151.101.2.132"] if h else []

    host, ips = validate_url(
        "https://deb.debian.org/debian",
        GLOBAL_HTTPS_POLICY,
        resolver=capture_resolver,
    )
    assert host == "deb.debian.org"
    assert ips == ["151.101.2.132"]
    assert resolved_ports[-1] == 443

    validate_url(
        "http://deb.debian.org/debian",
        NetPolicy(require_https=False),
        resolver=capture_resolver,
    )
    assert resolved_ports[-1] == 80

    validate_url(
        "https://deb.debian.org:8443/debian",
        GLOBAL_HTTPS_POLICY,
        resolver=capture_resolver,
    )
    assert resolved_ports[-1] == 8443

    with pytest.raises(MyAptError) as exc_http:
        validate_url(
            "http://u:dummy-pass-99999@deb.debian.org/debian",
            GLOBAL_HTTPS_POLICY,
            resolver=capture_resolver,
        )
    assert exc_http.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
    assert "HTTPS is required" in exc_http.value.message
    assert "dummy-pass-99999" not in exc_http.value.message
    assert exc_http.value.hints

    for bad_url in (
        "ftp://deb.debian.org/file",
        "https:///nohost",
        "https://host:badport/",
        "https://example.com/x\nTrusted: yes",
        "https://example.com/x https://10.0.0.1/y",
        "https://example.com/x\x00y",
    ):
        with pytest.raises(MyAptError) as exc_bad:
            validate_url(
                bad_url,
                NetPolicy(require_https=False, allow_private_lan=True),
                resolver=capture_resolver,
            )
        assert exc_bad.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    with pytest.raises(MyAptError) as exc_empty:
        validate_url(
            "https://empty.example.com/",
            GLOBAL_HTTPS_POLICY,
            resolver=lambda _h, _p: [],
        )
    assert exc_empty.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
    assert "No IP addresses" in exc_empty.value.message

    monkeypatch.setattr(
        "socket.getaddrinfo",
        lambda _h, _p, **_kw: [
            (2, 1, 6, "", ("93.184.216.34", 443)),
            (2, 1, 6, "", ("93.184.216.34", 443)),
        ],
    )
    assert default_dns_resolver("example.com", 443) == ["93.184.216.34"]

    monkeypatch.setattr("socket.getaddrinfo", lambda _h, _p, **_kw: [])
    with pytest.raises(MyAptError) as exc_zero:
        default_dns_resolver("empty.example.com", 443)
    assert exc_zero.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    def fail_gai(_h: str, _p: int, **_kw: object) -> list[object]:
        raise OSError("dns fail")

    monkeypatch.setattr("socket.getaddrinfo", fail_gai)
    with pytest.raises(MyAptError) as exc_dns:
        default_dns_resolver("bad.example.com", 443)
    assert exc_dns.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
    assert "DNS resolution failed" in exc_dns.value.message


def test_req009_safe_redirect_blocks_ssrf_and_loops() -> None:
    """REQ-009: Redirect handler blocks metadata SSRF redirects and >5 hop loops."""
    loop_policy = NetPolicy(
        require_https=False, allow_private_lan=True, allow_loopback=True
    )
    with _redirect_server() as base:
        opener_ok = build_safe_opener(loop_policy)
        with opener_ok.open(f"{base}/hop", timeout=5) as resp:
            assert resp.read() == b"ok"

        opener_meta = build_safe_opener(loop_policy)
        with pytest.raises(MyAptError) as exc_meta:
            opener_meta.open(f"{base}/to-meta", timeout=5)
        assert exc_meta.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

        opener_5 = build_safe_opener(loop_policy)
        with opener_5.open(f"{base}/chain/5", timeout=5) as resp5:
            assert resp5.read() == b"done"

        opener_loop = build_safe_opener(loop_policy)
        with pytest.raises(MyAptError) as exc_loop:
            opener_loop.open(f"{base}/chain/4", timeout=5)
        assert exc_loop.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
        assert "redirects" in exc_loop.value.message.lower()

    # Proxy validation blocks metadata proxy and allows RFC1918 proxy
    with pytest.raises(MyAptError) as exc_proxy:
        build_safe_opener(
            loop_policy,
            proxy_url="http://169.254.169.254:3142",
            resolver=lambda _h, _p: ["169.254.169.254"],
        )
    assert exc_proxy.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    opener_lan = build_safe_opener(
        NetPolicy(require_https=False, allow_private_lan=True),
        proxy_url="http://10.0.0.5:3142",
        resolver=lambda _h, _p: ["10.0.0.5"],
    )
    assert isinstance(opener_lan, urllib.request.OpenerDirector)

    # E-05: Local loopback apt-cacher-ng proxy allowed when allow_private_lan=True
    opener_lo_proxy = build_safe_opener(
        NetPolicy(require_https=False, allow_private_lan=True, allow_loopback=False),
        proxy_url="http://127.0.0.1:3142",
        resolver=lambda _h, _p: ["127.0.0.1"],
    )
    assert isinstance(opener_lo_proxy, urllib.request.OpenerDirector)

    # E-21: IPv6 ULA and CGNAT blocked on global policy, allowed on LAN policy
    for priv_ip in ("fd00::1", "100.64.0.5"):
        with pytest.raises(MyAptError) as exc_priv:
            validate_ip_address(priv_ip, GLOBAL_HTTPS_POLICY)
        assert exc_priv.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
        validate_ip_address(
            priv_ip, NetPolicy(require_https=False, allow_private_lan=True)
        )

    # E-17: DNS rebinding blocked at connect() time via pinned socket validation
    with _redirect_server() as base:
        port = int(base.rsplit(":", 1)[1])
        calls = {"n": 0}

        def rebinding_resolver(_h: str, _p: int) -> list[str]:
            calls["n"] += 1
            return ["127.0.0.1"] if calls["n"] == 1 else ["169.254.169.254"]

        validate_url(
            f"http://rebind.test:{port}/ok", loop_policy, resolver=rebinding_resolver
        )
        opener_reb = build_safe_opener(loop_policy, resolver=rebinding_resolver)
        with pytest.raises(MyAptError) as exc_reb:
            opener_reb.open(f"http://rebind.test:{port}/ok", timeout=5)
        assert exc_reb.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    # Proxy skip-DNS still blocks literal metadata IPs while allowing external hostnames
    host_p, ips_p = validate_url(
        "http://deb.debian.org/debian",
        NetPolicy(require_https=False, allow_private_lan=True),
        skip_dns_for_proxy=True,
    )
    assert host_p == "deb.debian.org"
    assert ips_p == []
    with pytest.raises(MyAptError) as exc_lit:
        validate_url(
            "http://169.254.169.254/meta",
            NetPolicy(require_https=False, allow_private_lan=True),
            skip_dns_for_proxy=True,
        )
    assert exc_lit.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR


@pytest.mark.parametrize(
    "blocked_ip",
    [
        "::127.0.0.1",
        "::10.0.0.1",
        "::ffff:0:10.0.0.1",
        "::93.184.216.34",
        "1000::1",
        "200::1",
        "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
    ],
)
def test_req009_reserved_ipv6_deprecated_embedded_and_teredo_blocked(
    blocked_ip: str,
) -> None:
    """REQ-009: Reserved IPv6, SIIT/IPv4-compatible wrappers, and Teredo are blocked under all policies."""
    lan_policy = NetPolicy(require_https=False, allow_private_lan=True)
    permissive = NetPolicy(
        require_https=False, allow_private_lan=True, allow_loopback=True
    )
    for policy in (GLOBAL_HTTPS_POLICY, lan_policy, permissive):
        with pytest.raises(MyAptError) as exc:
            validate_ip_address(blocked_ip, policy)
        assert exc.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    # Teredo embedding cloud metadata (169.254.169.254) triggers always-forbidden metadata block
    for policy in (GLOBAL_HTTPS_POLICY, permissive):
        with pytest.raises(MyAptError) as exc_teredo:
            validate_ip_address("2001::a9fe:a9fe:0:0:5601:5601", policy)
        assert exc_teredo.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
        assert "link-local or cloud metadata" in exc_teredo.value.message

    # Legitimate NAT64 wrapping global IPv4 (93.184.216.34) passes validation
    nat64_addr = validate_ip_address("64:ff9b::5db8:d822", GLOBAL_HTTPS_POLICY)
    assert str(nat64_addr) == "93.184.216.34"


class _InspectProxyHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        _ = (format, args)

    def do_GET(self) -> None:
        records: list[tuple[str, str | None]] = getattr(self.server, "records", [])
        records.append((self.path, self.headers.get("Proxy-Authorization")))
        self.send_response(200)
        self.send_header("Content-Length", "7")
        self.end_headers()
        self.wfile.write(b"proxied")


def test_req009_strict_proxy_ignores_no_proxy_and_strips_redirect_auth(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-009: Explicit proxy ignores env `no_proxy` and keeps Proxy-Authorization unredirected."""
    import base64

    from myapt.net_guard import SafeRedirectHandler, _StrictProxyHandler

    proxy_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _InspectProxyHandler)
    records: list[tuple[str, str | None]] = []
    proxy_srv.records = records  # type: ignore[attr-defined]
    thread = threading.Thread(
        target=proxy_srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    try:
        monkeypatch.setenv("no_proxy", "*")
        monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost,example.com")
        proxy_url = f"http://puser:ppass@127.0.0.1:{proxy_srv.server_port}"
        opener = build_safe_opener(
            NetPolicy(require_https=False, allow_private_lan=True),
            proxy_url=proxy_url,
        )
        with opener.open("http://localhost:9/pkg.deb", timeout=5) as resp:
            assert resp.read() == b"proxied"
        expected_auth = "Basic " + base64.b64encode(b"puser:ppass").decode("ascii")
        assert records == [("http://localhost:9/pkg.deb", expected_auth)]
    finally:
        proxy_srv.shutdown()
        proxy_srv.server_close()

    # Proxy-Authorization is stored strictly in unredirected_hdrs, never req.headers
    strict_handler = _StrictProxyHandler({"http": "https://u:p@10.0.0.5:3142"})
    reopened: list[urllib.request.Request] = []

    class _StubParent:
        def open(self, req: urllib.request.Request, timeout: object = None) -> str:
            _ = timeout
            reopened.append(req)
            return "reopened"

    strict_handler.add_parent(_StubParent())  # type: ignore[arg-type]
    req_in = urllib.request.Request("http://example.com/a.deb")
    req_in.add_header("Proxy-authorization", "Basic stale")
    res = strict_handler.proxy_open(req_in, "https://u:p@10.0.0.5:3142", "http")
    assert res == "reopened"
    assert len(reopened) == 1
    assert "Proxy-authorization" not in req_in.headers
    assert req_in.unredirected_hdrs["Proxy-authorization"].startswith("Basic ")

    # SafeRedirectHandler strips Proxy-Authorization always and Authorization cross-origin
    redir = SafeRedirectHandler(
        NetPolicy(require_https=False, allow_private_lan=True, allow_loopback=True),
        resolver=lambda _h, _p: ["127.0.0.1"],
    )
    orig_req = urllib.request.Request(
        "http://127.0.0.1:8001/start",
        headers={
            "Authorization": "Bearer secret-token",
            "Proxy-authorization": "Basic leak-me",
        },
    )
    cross_req = redir.redirect_request(
        orig_req, None, 302, "Found", {}, "http://127.0.0.1:8002/dest"
    )
    assert cross_req is not None
    assert not cross_req.has_header("Authorization")
    assert not cross_req.has_header("Proxy-authorization")

    same_req = redir.redirect_request(
        orig_req, None, 302, "Found", {}, "http://127.0.0.1:8001/next"
    )
    assert same_req is not None
    assert same_req.get_header("Authorization") == "Bearer secret-token"
    assert not same_req.has_header("Proxy-authorization")


def test_req009_pinned_socket_multi_ip_fallback_and_nat64_dialing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-009: Pinned socket validates all IPs fail-closed, dials original NAT64 IP, and falls back on OSError."""
    import ssl

    from myapt.net_guard import _connect_pinned_socket, _PinConfig

    dialed: list[tuple[str, int]] = []
    sentinel = object()

    def fake_create_conn(
        addr: tuple[str, int],
        timeout: float | None = None,
    ) -> object:
        _ = timeout
        dialed.append(addr)
        if addr[0] == "2606:2800:220:1:248:1893:25c8:1946":
            raise OSError("IPv6 unreachable")
        return sentinel

    monkeypatch.setattr("socket.create_connection", fake_create_conn)
    ctx = _PinConfig(
        policy=GLOBAL_HTTPS_POLICY,
        resolver=lambda _h, _p: [
            "2606:2800:220:1:248:1893:25c8:1946",
            "93.184.216.34",
        ],
        ssl_context=ssl.create_default_context(),
    )
    sock = _connect_pinned_socket("dual.example.com", 443, 5.0, ctx)
    assert sock is sentinel
    assert dialed == [
        ("2606:2800:220:1:248:1893:25c8:1946", 443),
        ("93.184.216.34", 443),
    ]

    # NAT64 original IPv6 address is preserved for dialing (not rewritten to raw IPv4)
    dialed.clear()
    ctx_nat64 = _PinConfig(
        policy=GLOBAL_HTTPS_POLICY,
        resolver=lambda _h, _p: ["64:ff9b::5db8:d822"],
        ssl_context=ssl.create_default_context(),
    )
    assert _connect_pinned_socket("nat64.example.com", 443, 5.0, ctx_nat64) is sentinel
    assert dialed == [("64:ff9b::5db8:d822", 443)]

    # Fail-closed before any dial if ANY resolved IP violates policy
    dialed.clear()
    ctx_mixed = _PinConfig(
        policy=GLOBAL_HTTPS_POLICY,
        resolver=lambda _h, _p: ["93.184.216.34", "169.254.169.254"],
        ssl_context=ssl.create_default_context(),
    )
    with pytest.raises(MyAptError) as exc_mix:
        _connect_pinned_socket("mixed.example.com", 443, 5.0, ctx_mixed)
    assert exc_mix.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
    assert dialed == []

    # When every validated candidate fails with OSError, re-raise last OSError
    def always_fail(_addr: tuple[str, int], _timeout: float | None = None) -> object:
        raise OSError("all candidates unreachable")

    monkeypatch.setattr("socket.create_connection", always_fail)
    with pytest.raises(OSError, match="all candidates unreachable"):
        _connect_pinned_socket("dual.example.com", 443, 5.0, ctx)


class _StubResp:
    def __init__(self, body: bytes) -> None:
        self.status = 200
        self.code = 200
        self.msg = "OK"
        self.headers: dict[str, str] = {}
        self._chunks = [body, b""]

    def info(self) -> dict[str, str]:
        return self.headers

    def read1(self, _n: int = -1) -> bytes:
        return self._chunks.pop(0) if self._chunks else b""

    def read(self, n: int = -1) -> bytes:
        return self.read1(n)

    def __enter__(self) -> _StubResp:
        return self

    def __exit__(self, *_args: object) -> None:
        return None


def test_req009_proxied_https_retry_and_https_proxy_no_double_tunnel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-009: Proxied HTTPS retry keeps https+selector; http via https proxy never self-tunnels."""
    import email.message
    import urllib.error

    from myapt._http_fetch import HttpRequestOptions, fetch_bytes
    from myapt.net_guard import _SafeHTTPHandler, _SafeHTTPSHandler

    seen_https: list[tuple[str, str, str, str | None]] = []

    def fail_plaintext(_self: object, _req: urllib.request.Request) -> object:
        raise AssertionError("Proxied HTTPS downgraded to plaintext HTTP")

    def fake_https_retry(
        _self: object,
        req: urllib.request.Request,
    ) -> _StubResp:
        seen_https.append(
            (req.type, req.selector, req.host, getattr(req, "_tunnel_host", None))
        )
        if len(seen_https) == 1:
            raise urllib.error.HTTPError(
                req.full_url, 503, "Unavailable", email.message.Message(), None
            )
        return _StubResp(b"ok-https")

    monkeypatch.setattr(_SafeHTTPHandler, "http_open", fail_plaintext)
    monkeypatch.setattr(_SafeHTTPSHandler, "https_open", fake_https_retry)

    opts = HttpRequestOptions(
        policy=GLOBAL_HTTPS_POLICY,
        retries=2,
        proxy_url="http://93.184.216.34:3142",
        resolver=lambda _h, _p: ["93.184.216.34"],
        sleep_fn=lambda _s: None,
    )
    status, _, body = fetch_bytes("https://deb.debian.org/debian/Release", opts)
    assert status == 200
    assert body == b"ok-https"
    assert seen_https == [
        ("https", "/debian/Release", "93.184.216.34:3142", "deb.debian.org"),
        ("https", "/debian/Release", "93.184.216.34:3142", "deb.debian.org"),
    ]

    # http:// target through https:// proxy dispatches once with _tunnel_host is None
    dispatched: list[tuple[str, str, str, str | None, bool]] = []

    def fake_https_proxy(
        _self: object,
        req: urllib.request.Request,
    ) -> _StubResp:
        dispatched.append(
            (
                req.type,
                req.host,
                req.selector,
                getattr(req, "_tunnel_host", None),
                req.has_proxy(),
            )
        )
        return _StubResp(b"via-https-proxy")

    monkeypatch.setattr(_SafeHTTPSHandler, "https_open", fake_https_proxy)
    opener = build_safe_opener(
        NetPolicy(require_https=False, allow_private_lan=True),
        proxy_url="https://10.0.0.5:3142",
        resolver=lambda _h, _p: ["10.0.0.5"],
    )
    with opener.open("http://deb.debian.org/debian/pkg.deb", timeout=5) as resp:
        assert resp.read() == b"via-https-proxy"
    assert dispatched == [
        (
            "https",
            "10.0.0.5:3142",
            "http://deb.debian.org/debian/pkg.deb",
            None,
            True,
        )
    ]


def test_req009_redirect_blocks_https_downgrade_and_rfc1918() -> None:
    """REQ-009: Redirects reject HTTPS->HTTP downgrade and RFC 1918 private IP targets."""
    from myapt.net_guard import SafeRedirectHandler

    redir = SafeRedirectHandler(
        GLOBAL_HTTPS_POLICY,
        resolver=lambda _h, _p: ["93.184.216.34"],
    )
    orig = urllib.request.Request("https://deb.debian.org/debian/Release")
    with pytest.raises(MyAptError) as exc_down:
        redir.redirect_request(
            orig, None, 302, "Found", {}, "http://deb.debian.org/debian/Release"
        )
    assert exc_down.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
    assert "HTTPS is required" in exc_down.value.message

    redir_lan = SafeRedirectHandler(
        GLOBAL_HTTPS_POLICY,
        resolver=lambda _h, _p: ["10.0.0.5"],
    )
    with pytest.raises(MyAptError) as exc_priv:
        redir_lan.redirect_request(
            orig, None, 302, "Found", {}, "https://internal.example.com/secret"
        )
    assert exc_priv.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
    assert "Blocked non-global target IP" in exc_priv.value.message

    no_lan_policy = NetPolicy(
        require_https=False, allow_private_lan=False, allow_loopback=True
    )
    with _redirect_server() as base:
        opener = build_safe_opener(no_lan_policy)
        with pytest.raises(MyAptError) as exc_live_lan:
            opener.open(f"{base}/to-rfc1918", timeout=5)
        assert exc_live_lan.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR


@pytest.mark.parametrize(
    "bad_url",
    [
        "https://[::1/",
        "https://[bad/",
        "http://[127.0.0.1]/",
        "http://0xa9fea9fe/latest/meta-data",
        "http://2852039166/latest/meta-data",
        "http://0251.0376.0251.0376/latest/meta-data",
        "http://169.254.43518/latest/meta-data",
        "http://127.1/secret",
        "http://127.0.0.1./secret",
        "http://169.254.169.254./latest/meta-data",
    ],
)
def test_req009_malformed_ipv6_and_noncanonical_ipv4_literals(bad_url: str) -> None:
    """REQ-009: Malformed IPv6 URLs and non-canonical IPv4 literals fail closed even with proxy skip."""
    lan_policy = NetPolicy(
        require_https=False, allow_private_lan=True, allow_loopback=False
    )
    with pytest.raises(MyAptError) as exc:
        validate_url(bad_url, lan_policy, skip_dns_for_proxy=True)
    assert exc.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR


def test_req009_global_ip_literal_allowed_with_skip_dns_for_proxy() -> None:
    """REQ-009: Global IP literal validates canonical IP cleanly under skip_dns_for_proxy."""
    host, ips = validate_url(
        "https://93.184.216.34/repo",
        GLOBAL_HTTPS_POLICY,
        skip_dns_for_proxy=True,
    )
    assert host == "93.184.216.34"
    assert ips == ["93.184.216.34"]


def test_req009_https_target_via_https_proxy_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-009: HTTPS target through https:// proxy fails closed without opening a raw TCP socket."""
    dialed = False

    def _forbid_connect(*_args: object, **_kwargs: object) -> None:
        nonlocal dialed
        dialed = True
        raise AssertionError("Must not dial raw TCP socket for HTTPS-over-HTTPS proxy")

    monkeypatch.setattr("myapt.net_guard._connect_pinned_socket", _forbid_connect)
    opener = build_safe_opener(
        NetPolicy(require_https=True, allow_private_lan=True),
        proxy_url="https://user:secret@10.0.0.5:3142",
        resolver=lambda _h, _p: ["10.0.0.5"],
    )
    with pytest.raises(MyAptError) as exc_tls:
        opener.open("https://deb.debian.org/debian/Release", timeout=5)
    assert exc_tls.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
    assert "TLS-in-TLS" in exc_tls.value.message
    assert dialed is False


def test_req009_ipv6_site_local_scoped_default_proxy_port_and_shared_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-009 / REQ-006: Block fec0::/10 & scoped IPv6, include default proxy port, enforce shared dial deadline."""
    from myapt.net_guard import _dial_candidates, _proxy_hostport

    for bad_ip in ("fec0::1", "2606:4700:4700::1111%eth0"):
        with pytest.raises(MyAptError) as exc_v6:
            validate_ip_address(bad_ip, GLOBAL_HTTPS_POLICY)
        assert exc_v6.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    assert (
        _proxy_hostport(urllib.parse.urlsplit("http://10.0.0.5"), "http")
        == "10.0.0.5:80"
    )
    assert (
        _proxy_hostport(urllib.parse.urlsplit("https://10.0.0.5"), "https")
        == "10.0.0.5:443"
    )
    assert (
        _proxy_hostport(urllib.parse.urlsplit("http://[fd00::1]"), "http")
        == "[fd00::1]:80"
    )

    # Per-scheme proxies preserve DIRECT on HTTPS during http->https redirects
    opener = build_safe_opener(
        NetPolicy(require_https=False, allow_private_lan=True),
        proxy_url={"http": "http://10.0.0.5:3142", "https": ""},
        resolver=lambda _h, _p: ["93.184.216.34"],
    )
    proxy_handler = next(
        h for h in opener.handlers if isinstance(h, urllib.request.ProxyHandler)
    )
    assert proxy_handler.proxies == {"http": "http://10.0.0.5:3142"}

    # Shared monotonic deadline prevents multiplying timeout across N dead IPs
    clock = [0.0]

    def _fake_monotonic() -> float:
        return clock[0]

    def _slow_dial(_addr: tuple[str, int], rem: float | None) -> socket.socket:
        assert rem is not None
        assert rem > 0.0
        clock[0] += 0.6
        raise OSError("refused")

    monkeypatch.setattr("myapt.net_guard.time.monotonic", _fake_monotonic)
    monkeypatch.setattr("myapt.net_guard.socket.create_connection", _slow_dial)
    with pytest.raises(TimeoutError):
        _dial_candidates(["93.184.216.34", "93.184.216.35", "93.184.216.36"], 443, 1.0)


def test_req009_url_origin_redirect_headers_proxy_map_and_dial_edges(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-009: Verify _url_origin, redirect header stripping, proxy map normalization, and _dial_candidates edges."""
    from myapt.net_guard import (
        SafeRedirectHandler,
        _dial_candidates,
        _normalize_proxy_input,
        _SafeHTTPHandler,
        _SafeHTTPSHandler,
        _strip_sensitive_redirect_headers,
        _url_origin,
    )

    assert _url_origin("HTTP://Example.COM/a") == ("http", "example.com", 80)
    assert _url_origin("HTTPS://Example.COM/a") == ("https", "example.com", 443)
    assert _url_origin("http://Example.COM:8080/a") == ("http", "example.com", 8080)

    req_same = urllib.request.Request("http://example.com/a")
    req_same.add_header("Authorization", "Bearer tok")
    req_same.add_header("Proxy-Authorization", "Basic p1")
    req_same.add_unredirected_header("Proxy-authorization", "Basic p2")
    _strip_sensitive_redirect_headers(
        req_same, "http://example.com:80/a", "http://EXAMPLE.COM/b"
    )
    assert req_same.get_header("Authorization") == "Bearer tok"
    assert req_same.get_header("Proxy-authorization") is None
    assert "Proxy-authorization" not in req_same.unredirected_hdrs

    req_cross = urllib.request.Request("https://a.example/x")
    req_cross.add_header("Authorization", "Bearer secret")
    req_cross.add_unredirected_header("Authorization", "Bearer unred")
    _strip_sensitive_redirect_headers(
        req_cross, "https://a.example:443/x", "https://a.example:8443/y"
    )
    assert req_cross.get_header("Authorization") is None
    assert "Authorization" not in req_cross.unredirected_hdrs

    assert _normalize_proxy_input("") == {}
    assert _normalize_proxy_input("http://10.0.0.5:3142") == {
        "http": "http://10.0.0.5:3142",
        "https": "http://10.0.0.5:3142",
    }
    assert _normalize_proxy_input(
        {
            "HTTP": "http://10.0.0.5:3142",
            "HTTPS": "",
            "FTP": "http://10.0.0.9:21",
        }
    ) == {"http": "http://10.0.0.5:3142"}

    # build_safe_opener binds separate direct_pin & proxy_pin per request (handles http via https loopback proxy)
    opener = build_safe_opener(
        NetPolicy(require_https=False, allow_private_lan=False, allow_loopback=False),
        proxy_url={"http": "http://93.184.216.34:3142", "https": ""},
        resolver=lambda _h, _p: ["93.184.216.34"],
    )
    http_h = next(h for h in opener.handlers if isinstance(h, _SafeHTTPHandler))
    https_h = next(h for h in opener.handlers if isinstance(h, _SafeHTTPSHandler))
    redir_h = next(h for h in opener.handlers if isinstance(h, SafeRedirectHandler))
    assert http_h._proxy_pin.policy.require_https is False
    assert https_h._direct_pin.policy.allow_loopback is False
    assert redir_h._should_skip_dns("http://deb.debian.org/a") is True
    assert redir_h._should_skip_dns("https://deb.debian.org/a") is False

    # HTTP request routed through loopback HTTPS proxy while HTTPS stays direct MUST use proxy_pin (allow_loopback=True)
    used_policies: list[bool] = []
    opener_cross = build_safe_opener(
        NetPolicy(require_https=False, allow_private_lan=True, allow_loopback=False),
        proxy_url={"http": "https://127.0.0.1:8443", "https": ""},
        resolver=lambda _h, _p: ["127.0.0.1"],
    )
    https_cross = next(
        h for h in opener_cross.handlers if isinstance(h, _SafeHTTPSHandler)
    )

    def _capture_do_open(
        self: _SafeHTTPSHandler,
        http_class: Any,
        req: urllib.request.Request,
        **_kw: Any,
    ) -> _StubResp:
        conn = http_class(req.host, timeout=5)
        used_policies.append(conn._pin.policy.allow_loopback)
        return _StubResp(b"proxied-ok")

    monkeypatch.setattr(_SafeHTTPSHandler, "do_open", _capture_do_open)
    with opener_cross.open("http://deb.debian.org/a.deb", timeout=5) as resp:
        assert resp.read() == b"proxied-ok"
    assert used_policies == [True]
    # Direct https:// request to same handler MUST still receive direct_pin (allow_loopback=False)
    used_policies.clear()
    with opener_cross.open("https://deb.debian.org/direct.deb", timeout=5) as resp2:
        assert resp2.read() == b"proxied-ok"
    assert used_policies == [False]
    _ = https_cross

    # _dial_candidates with empty list and with timeout=None
    with pytest.raises(OSError, match="No candidate IPs to dial"):
        _dial_candidates([], 443, 1.0)
    seen_timeouts: list[float | None] = []
    sentinel = object()

    def _ok_dial(_addr: tuple[str, int], rem: float | None) -> object:
        seen_timeouts.append(rem)
        return sentinel

    monkeypatch.setattr("myapt.net_guard.socket.create_connection", _ok_dial)
    assert _dial_candidates(["93.184.216.34"], 443, None) is sentinel
    assert seen_timeouts == [None]
