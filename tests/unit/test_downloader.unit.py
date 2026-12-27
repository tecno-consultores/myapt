# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for parallel & Range stdlib downloader, staging, and fallback (REQ-006..009, REQ-022)."""

from __future__ import annotations

import hashlib
import http.server
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from myapt.downloader import (
    DownloadEnv,
    check_apt_native_fallback,
    compute_byte_ranges,
    compute_file_digest,
    detect_active_proxy,
    detect_auth_conf_hosts,
    fetch_all,
    should_use_range,
    validate_safe_filename,
)
from myapt.errors import ExitCode, MyAptError
from myapt.models import DownloadConfig, DownloadItem, MyAptConfig


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha512(data: bytes) -> str:
    return hashlib.sha512(data).hexdigest()


class _MirrorState:
    def __init__(
        self,
        files: dict[str, bytes],
        *,
        support_range: bool,
        ignore_range_header: bool,
        flaky_once: set[str],
    ) -> None:
        self.files = files
        self.support_range = support_range
        self.ignore_range_header = ignore_range_header
        self.flaky = flaky_once
        self.attempts: dict[str, int] = {}
        self.lock = threading.Lock()

    def should_fail_503(self, name: str) -> bool:
        with self.lock:
            self.attempts[name] = self.attempts.get(name, 0) + 1
            return name in self.flaky and self.attempts[name] == 1


class _MirrorServer(http.server.ThreadingHTTPServer):
    state: _MirrorState


class _MirrorHandler(http.server.BaseHTTPRequestHandler):
    server: _MirrorServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: object) -> None:
        _ = (format, args)

    def do_HEAD(self) -> None:
        name = self.path.lstrip("/")
        if name not in self.server.state.files:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.server.state.files[name])))
        if self.server.state.support_range:
            self.send_header("Accept-Ranges", "bytes")
        self.end_headers()

    def _serve_range(self, data: bytes, rng: str) -> None:
        start_s, end_s = rng[6:].split("-", 1)
        start, end = int(start_s), int(end_s)
        chunk = data[start : end + 1]
        self.send_response(206)
        self.send_header("Content-Length", str(len(chunk)))
        self.send_header("Content-Range", f"bytes {start}-{end}/{len(data)}")
        self.end_headers()
        self.wfile.write(chunk)

    def do_GET(self) -> None:
        name = self.path.lstrip("/")
        st = self.server.state
        if name not in st.files:
            self.send_response(404)
            self.end_headers()
            return
        if st.should_fail_503(name):
            self.send_response(503)
            self.end_headers()
            return
        data = st.files[name]
        rng = self.headers.get("Range")
        if rng and rng.startswith("bytes=") and not st.ignore_range_header:
            self._serve_range(data, rng)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@contextmanager
def _deb_mirror_server(
    files: dict[str, bytes],
    *,
    support_range: bool = True,
    ignore_range_header: bool = False,
    flaky_once: set[str] | None = None,
) -> Iterator[str]:
    server = _MirrorServer(("127.0.0.1", 0), _MirrorHandler)
    server.state = _MirrorState(
        files,
        support_range=support_range,
        ignore_range_header=ignore_range_header,
        flaky_once=set() if flaky_once is None else set(flaky_once),
    )
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


def _dl_env(tmp_path: Path) -> DownloadEnv:
    return DownloadEnv(
        cache_dir=tmp_path / "archives",
        auth_conf_file=tmp_path / "auth.conf",
        auth_conf_dir=tmp_path / "auth.conf.d",
        apt_conf_file=tmp_path / "apt.conf",
        apt_conf_dir=tmp_path / "apt.conf.d",
        allow_loopback=True,
        sleep_fn=lambda _s: None,
    )


def test_req006_req008_parallel_download_cache_skip_and_staging_cleanup(
    tmp_path: Path,
) -> None:
    """REQ-006 / REQ-008: Parallel download verifies SHA256/SHA512, skips valid cache, cleans staging."""
    pkg1 = b"deb-payload-one" * 200
    pkg2 = b"deb-payload-two" * 300
    pkg3 = b"deb-cached-already" * 100
    env = _dl_env(tmp_path)
    env.cache_dir.mkdir(parents=True)
    (env.cache_dir / "cached_1.0_all.deb").write_bytes(pkg3)

    cfg = MyAptConfig(download=DownloadConfig(workers=4, retries=2))
    with _deb_mirror_server(
        {"a_1.0_all.deb": pkg1, "b_1.0_all.deb": pkg2},
        flaky_once={"a_1.0_all.deb"},
    ) as base:
        items = [
            DownloadItem(
                f"{base}/a_1.0_all.deb",
                "a_1.0_all.deb",
                len(pkg1),
                "SHA256",
                _sha256(pkg1),
            ),
            DownloadItem(
                f"{base}/b_1.0_all.deb",
                "b_1.0_all.deb",
                len(pkg2),
                "SHA512",
                _sha512(pkg2),
            ),
            DownloadItem(
                f"{base}/cached_1.0_all.deb",
                "cached_1.0_all.deb",
                len(pkg3),
                "SHA256",
                _sha256(pkg3),
            ),
        ]
        report = fetch_all(items, cfg, env=env)

    assert report.download_engine == "stdlib"
    assert report.downloaded_count == 2
    assert report.cached_count == 1
    assert report.download_bytes == len(pkg1) + len(pkg2)
    assert report.cached_bytes == len(pkg3)
    assert (env.cache_dir / "a_1.0_all.deb").read_bytes() == pkg1
    assert ((env.cache_dir / "a_1.0_all.deb").stat().st_mode & 0o777) == 0o644
    assert not list(env.cache_dir.glob(".myapt-staging-*"))
    assert report.to_dict()["download_engine"] == "stdlib"

    # Second run skips 100% from cache with ZERO DNS calls (E-34)
    def fail_dns(_h: str, _p: int) -> list[str]:
        raise AssertionError("DNS should not be queried for 100% cached items")

    env_offline = DownloadEnv(
        cache_dir=env.cache_dir,
        auth_conf_file=env.auth_conf_file,
        auth_conf_dir=env.auth_conf_dir,
        apt_conf_file=env.apt_conf_file,
        apt_conf_dir=env.apt_conf_dir,
        allow_loopback=True,
        resolver=fail_dns,
        sleep_fn=lambda _s: None,
    )
    cached_items = [
        DownloadItem(
            "http://offline.example.test/a_1.0_all.deb",
            "a_1.0_all.deb",
            len(pkg1),
            "SHA256",
            _sha256(pkg1),
        ),
    ]
    report2 = fetch_all(cached_items, cfg, env=env_offline)
    assert report2.downloaded_count == 0
    assert report2.cached_count == 1


def test_req007_range_chunking_and_200_fallback(tmp_path: Path) -> None:
    """REQ-007: Large .deb uses HTTP Range (206) and degrades cleanly on 200 OK."""
    big_blob = bytes(range(256)) * 512  # 131072 bytes (>= 65536 test threshold)
    cfg = MyAptConfig(
        download=DownloadConfig(
            workers=2, range_min_bytes=65536, range_chunks=4, retries=1
        )
    )
    item_tpl = DownloadItem(
        "http://mirror.example.com/big.deb",
        "big.deb",
        len(big_blob),
        "SHA256",
        _sha256(big_blob),
    )
    assert should_use_range(item_tpl, cfg.download, proxy_used=False) is True
    assert should_use_range(item_tpl, cfg.download, proxy_used=True) is False
    ppa_item = DownloadItem(
        "https://ppa.launchpadcontent.net/o/p/ubuntu/pool/big.deb",
        "big.deb",
        len(big_blob),
        "SHA256",
        _sha256(big_blob),
    )
    assert should_use_range(ppa_item, cfg.download, proxy_used=False) is False
    # Exact boundary tests for should_use_range, compute_byte_ranges, and per-host semaphore caps
    exact_min = DownloadItem(
        "http://mirror.example.com/min.deb", "min.deb", 65536, "SHA256", "a" * 64
    )
    below_min = DownloadItem(
        "http://mirror.example.com/small.deb", "small.deb", 65535, "SHA256", "a" * 64
    )
    assert should_use_range(exact_min, cfg.download, proxy_used=False) is True
    assert should_use_range(below_min, cfg.download, proxy_used=False) is False
    assert (
        should_use_range(
            exact_min,
            DownloadConfig(range_min_bytes=65536, range_chunks=1),
            proxy_used=False,
        )
        is False
    )
    assert compute_byte_ranges(10, 3) == [(0, 2), (3, 5), (6, 9)]
    assert compute_byte_ranges(2, 4) == [(0, 0), (1, 1)]
    assert compute_byte_ranges(100, 1) == [(0, 99)]

    from myapt._http_fetch import HttpRequestOptions
    from myapt.downloader import _WorkerContext
    from myapt.net_guard import NetPolicy

    wctx = _WorkerContext(
        DownloadConfig(max_connections_per_host=4, ppa_connections_per_host=2),
        HttpRequestOptions(policy=NetPolicy(require_https=False)),
        proxy_used=False,
    )
    ppa_sem = wctx.host_semaphore("https://ppa.launchpadcontent.net/o/p/ubuntu/a.deb")
    ppa_sem2 = wctx.host_semaphore("https://PPA.LAUNCHPADCONTENT.NET/o/p/ubuntu/b.deb")
    mir_sem = wctx.host_semaphore("https://deb.debian.org/a.deb")
    assert ppa_sem is ppa_sem2
    assert ppa_sem._initial_value == 2
    assert mir_sem._initial_value == 4

    env1 = _dl_env(tmp_path / "r206")
    with _deb_mirror_server({"big.deb": big_blob}, support_range=True) as base:
        rep = fetch_all(
            [
                DownloadItem(
                    f"{base}/big.deb",
                    "big.deb",
                    len(big_blob),
                    "SHA256",
                    _sha256(big_blob),
                )
            ],
            cfg,
            env=env1,
        )
    assert rep.range_used_count == 1
    assert (env1.cache_dir / "big.deb").read_bytes() == big_blob
    assert not list(env1.cache_dir.glob("*.part*"))

    env2 = _dl_env(tmp_path / "r200")
    with _deb_mirror_server(
        {"big.deb": big_blob}, support_range=True, ignore_range_header=True
    ) as base:
        rep2 = fetch_all(
            [
                DownloadItem(
                    f"{base}/big.deb",
                    "big.deb",
                    len(big_blob),
                    "SHA256",
                    _sha256(big_blob),
                )
            ],
            cfg,
            env=env2,
        )
    assert rep2.range_used_count == 0
    assert (env2.cache_dir / "big.deb").read_bytes() == big_blob

    env3 = _dl_env(tmp_path / "no-head-range")
    with _deb_mirror_server({"big.deb": big_blob}, support_range=False) as base:
        rep3 = fetch_all(
            [
                DownloadItem(
                    f"{base}/big.deb",
                    "big.deb",
                    len(big_blob),
                    "SHA256",
                    _sha256(big_blob),
                )
            ],
            cfg,
            env=env3,
        )
    assert rep3.range_used_count == 0
    assert (env3.cache_dir / "big.deb").read_bytes() == big_blob


def test_req008_integrity_mismatch_and_path_traversal_abort_exit4(
    tmp_path: Path,
) -> None:
    """REQ-008: Hash mismatch or path traversal deletes staging, leaves 0 cached files, exits 4."""
    for bad_name in ("", ".hidden.deb", "../evil.deb", "sub/pkg.deb", "a\\b.deb"):
        with pytest.raises(MyAptError) as exc:
            validate_safe_filename(bad_name)
        assert exc.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    blob = b"tampered-deb-bytes"
    env = _dl_env(tmp_path)
    cfg = MyAptConfig(download=DownloadConfig(retries=0))
    with _deb_mirror_server({"bad.deb": blob}) as base:
        bad_item = DownloadItem(
            f"{base}/bad.deb", "bad.deb", len(blob), "SHA256", "0" * 64
        )
        with pytest.raises(MyAptError) as exc_hash:
            fetch_all([bad_item], cfg, env=env)
    assert exc_hash.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
    assert exc_hash.value.data == {"filename": "bad.deb", "expected_size": len(blob)}
    assert "SHA256" in exc_hash.value.message
    assert exc_hash.value.hints
    assert not (env.cache_dir / "bad.deb").exists()
    assert not list(env.cache_dir.glob(".myapt-staging-*"))

    # Wrong size in staging also aborts with exit 4
    with _deb_mirror_server({"sz.deb": blob}) as base:
        wrong_sz = DownloadItem(
            f"{base}/sz.deb", "sz.deb", len(blob) + 1, "SHA256", _sha256(blob)
        )
        with pytest.raises(MyAptError) as exc_sz:
            fetch_all([wrong_sz], cfg, env=env)
    assert exc_sz.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
    assert not (env.cache_dir / "sz.deb").exists()

    # Corrupted cached file (wrong size or symlink) is NOT treated as cache hit
    env.cache_dir.mkdir(parents=True, exist_ok=True)
    corrupt_cached = env.cache_dir / "reget.deb"
    corrupt_cached.write_bytes(b"short")
    with _deb_mirror_server({"reget.deb": blob}) as base:
        rep_re = fetch_all(
            [
                DownloadItem(
                    f"{base}/reget.deb", "reget.deb", len(blob), "SHA256", _sha256(blob)
                )
            ],
            cfg,
            env=env,
        )
    assert rep_re.downloaded_count == 1
    assert rep_re.cached_count == 0
    assert corrupt_cached.read_bytes() == blob

    with pytest.raises(MyAptError) as exc_algo:
        compute_file_digest(tmp_path / "none", "MD5")
    assert exc_algo.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR


def test_req006_req009_apt_native_fallback_and_proxy_detection(tmp_path: Path) -> None:
    """REQ-006 / REQ-009: auth.conf.d, non-HTTP(S), or missing SHA256 trigger apt-native; proxy sets split=1."""
    env = _dl_env(tmp_path)
    # E-03 & E-04: Commented proxies ignored, nested syntax & last-wins honored, auth.conf normalized
    env.auth_conf_file.write_text(
        "# comment\nmachine https://authfile.example.com:8443/debian login a password dummy-pass-123456\n",
        encoding="utf-8",
    )
    env.auth_conf_dir.mkdir(parents=True)
    (env.auth_conf_dir / "private.conf").write_text(
        "machine private.repo.example.com/ubuntu login u password dummy-pass-123456\n",
        encoding="utf-8",
    )
    (env.auth_conf_dir / "ignored.txt").write_text(
        "machine ignored.example.com login u password dummy\n",
        encoding="utf-8",
    )
    env.apt_conf_file.write_text(
        '// Acquire::http::Proxy "http://commented.invalid:3142";\n'
        '# Acquire::http::Proxy "http://hash-commented.invalid:3142";\n'
        'Acquire::http::Proxy "DIRECT";\nAcquire::https::Proxy "false";\n',
        encoding="utf-8",
    )
    env.apt_conf_dir.mkdir(parents=True)
    (env.apt_conf_dir / "01proxy.dpkg-old").write_text(
        'Acquire::http::Proxy "http://stale.invalid:3142";\n',
        encoding="utf-8",
    )
    (env.apt_conf_dir / "01proxy").write_text(
        'Acquire {\n  http {\n    Proxy "http://10.0.0.5:3142";\n  };\n};\n',
        encoding="utf-8",
    )
    auth_hosts = detect_auth_conf_hosts(env)
    assert "private.repo.example.com" in auth_hosts
    assert "authfile.example.com" in auth_hosts
    assert "ignored.example.com" not in auth_hosts
    assert detect_active_proxy(MyAptConfig(), env) == "http://10.0.0.5:3142"
    (env.apt_conf_dir / "99override").write_text(
        'Acquire::http::Proxy "DIRECT";\n', encoding="utf-8"
    )
    assert detect_active_proxy(MyAptConfig(), env) == ""
    (env.apt_conf_dir / "99override").unlink()
    assert (
        detect_active_proxy(
            MyAptConfig(download=DownloadConfig(proxy="http://192.168.1.2:3142")), env
        )
        == "http://192.168.1.2:3142"
    )
    (env.apt_conf_dir / "01proxy").unlink()
    assert detect_active_proxy(MyAptConfig(), env) == ""
    (env.apt_conf_dir / "01proxy").write_text(
        'Acquire::http::Proxy "http://10.0.0.5:3142";\n',
        encoding="utf-8",
    )

    # CON-02: require_https=True rejects http:// in fetch_all with exit 4
    env_https = _dl_env(tmp_path / "req-https")
    with pytest.raises(MyAptError) as exc_https:
        fetch_all(
            [DownloadItem("http://127.0.0.1:9/a.deb", "a.deb", 10, "SHA256", "a" * 64)],
            MyAptConfig(download=DownloadConfig(require_https=True, retries=0)),
            env=env_https,
        )
    assert exc_https.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    # E-18: Oversized streaming response aborts immediately with exit 4
    oversized = b"X" * 4096
    with _deb_mirror_server({"over.deb": oversized}) as base:
        with pytest.raises(MyAptError) as exc_over:
            fetch_all(
                [
                    DownloadItem(
                        f"{base}/over.deb",
                        "over.deb",
                        100,
                        "SHA256",
                        _sha256(b"X" * 100),
                    )
                ],
                MyAptConfig(download=DownloadConfig(retries=0)),
                env=_dl_env(tmp_path / "over"),
            )
        assert exc_over.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
        assert "exceeded expected size" in exc_over.value.message.lower()

    # E-29: Local disk write error raises GENERIC_ERROR (exit 1), NOT exit 4
    from myapt._http_fetch import HttpRequestOptions, stream_to_file
    from myapt.net_guard import NetPolicy

    with _deb_mirror_server({"ok.deb": b"abc"}) as base:
        ro_dest = tmp_path / "no-such-dir" / "ok.deb"
        with pytest.raises(MyAptError) as exc_disk:
            stream_to_file(
                f"{base}/ok.deb",
                ro_dest,
                HttpRequestOptions(
                    policy=NetPolicy(require_https=False, allow_loopback=True),
                    retries=0,
                ),
            )
        assert exc_disk.value.exit_code == ExitCode.GENERIC_ERROR

    assert (
        check_apt_native_fallback(
            [DownloadItem("file:///var/repo/a.deb", "a.deb", 10, "SHA256", "a" * 64)],
            set(),
        )
        == "unsupported_scheme:file"
    )
    assert (
        check_apt_native_fallback(
            [
                DownloadItem(
                    "https://m.example.com/a.deb", "a.deb", 10, "MD5SUM", "a" * 32
                )
            ],
            set(),
        )
        == "missing_strong_checksum"
    )
    rep = fetch_all(
        [
            DownloadItem(
                "https://private.repo.example.com/a.deb",
                "a.deb",
                10,
                "SHA256",
                "a" * 64,
            )
        ],
        MyAptConfig(),
        env=env,
    )
    assert rep.download_engine == "apt-native"
    assert rep.fallback_reason == "apt_auth_conf_host"
    assert rep.proxy_used is True
    assert rep.to_dict()["fallback_reason"] == "apt_auth_conf_host"

    # Non-retryable 404 and unreachable port raise NETWORK_INTEGRITY_ERROR (exit 4)
    env_err = _dl_env(tmp_path / "errs")
    with _deb_mirror_server({}) as base:
        missing = DownloadItem(
            f"{base}/missing.deb", "missing.deb", 10, "SHA256", "a" * 64
        )
        with pytest.raises(MyAptError) as exc_404:
            fetch_all(
                [missing], MyAptConfig(download=DownloadConfig(retries=0)), env=env_err
            )
        assert exc_404.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    dead = DownloadItem(
        "http://127.0.0.1:1/dead.deb", "dead.deb", 10, "SHA256", "a" * 64
    )
    with pytest.raises(MyAptError) as exc_conn:
        fetch_all([dead], MyAptConfig(download=DownloadConfig(retries=1)), env=env_err)
    assert exc_conn.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR


def test_req006_req007_http_fetch_retry_after_range_degrade_and_symlink_cache(
    tmp_path: Path,
) -> None:
    """Cover 429 Retry-After, fetch_bytes size cap, Range later-chunk degrade, and symlink cache."""
    from myapt._http_fetch import (
        HttpRequestOptions,
        _backoff_delay,
        _check_deadline,
        fetch_bytes,
        probe_range_support,
        with_max_bytes,
    )
    from myapt.downloader import _content_range_matches
    from myapt.net_guard import NetPolicy

    assert _backoff_delay(0, "3") == 3.0
    assert _backoff_delay(0, "999") == 10.0
    assert _backoff_delay(0, "not-a-number") == 0.5
    assert _backoff_delay(0, "-5") == 0.5
    with pytest.raises(TimeoutError):
        _check_deadline(0.0, 1)

    assert _content_range_matches({}, (0, 9), 10) is True
    assert _content_range_matches({"content-range": "bytes 0-9/10"}, (0, 9), 10) is True
    assert (
        _content_range_matches({"content-range": "bytes 0-4/10"}, (0, 9), 10) is False
    )

    # fetch_bytes max_bytes limit aborts with exit 4; probe_range_support returns False on error
    with _deb_mirror_server({"big.txt": b"A" * 512}) as base:
        opts = HttpRequestOptions(
            policy=NetPolicy(require_https=False, allow_loopback=True),
            retries=0,
            sleep_fn=lambda _s: None,
        )
        with pytest.raises(MyAptError) as exc_cap:
            fetch_bytes(f"{base}/big.txt", with_max_bytes(opts, 128))
        assert exc_cap.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
    assert probe_range_support("http://127.0.0.1:1/x", 10, opts) is False

    # Symlink in cache directory is NOT accepted as valid cache hit
    blob = b"real-deb-data" * 50
    env_sym = _dl_env(tmp_path / "sym")
    env_sym.cache_dir.mkdir(parents=True)
    real_outside = tmp_path / "outside.deb"
    real_outside.write_bytes(blob)
    (env_sym.cache_dir / "sym.deb").symlink_to(real_outside)
    with _deb_mirror_server({"sym.deb": blob}) as base:
        rep = fetch_all(
            [
                DownloadItem(
                    f"{base}/sym.deb", "sym.deb", len(blob), "SHA256", _sha256(blob)
                )
            ],
            MyAptConfig(download=DownloadConfig(retries=0)),
            env=env_sym,
        )
    assert rep.downloaded_count == 1
    assert rep.cached_count == 0
    assert not (env_sym.cache_dir / "sym.deb").is_symlink()
