# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for differentiated anti-SSRF network guard and safe redirects (REQ-009)."""

from __future__ import annotations

import http.server
import threading
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager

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
        "64:ff9b::a9fe:a9fe",
        "2002:a9fe:a9fe::1",
        "0.0.0.0",  # noqa: S104
        "224.0.0.1",
    ],
)
def test_req009_metadata_and_link_local_always_blocked(ip_str: str) -> None:
    """REQ-009: Cloud metadata and link-local IPs (incl. NAT64/6to4) are always blocked."""
    permissive_lan = NetPolicy(
        require_https=False, allow_private_lan=True, allow_loopback=True
    )
    embedded_meta = {
        "::ffff:169.254.169.254",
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
