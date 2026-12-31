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
        proxies={"http": "", "https": ""},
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
        '# Acquire::http::Proxy "http://hash-commented.invalid:3142";\n',
        encoding="utf-8",
    )
    env.apt_conf_dir.mkdir(parents=True)
    (env.apt_conf_dir / "00base").write_text(
        'Acquire::http::Proxy "DIRECT";\nAcquire::https::Proxy "false";\n',
        encoding="utf-8",
    )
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
    (env.apt_conf_dir / "00base").unlink()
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

    assert _content_range_matches({}, (0, 9), 10) is False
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


def test_req006_live_concurrent_inflight_cap_and_batch_cancellation(
    tmp_path: Path,
) -> None:
    """REQ-006: Live HTTP counter proves concurrency > 1, <= max_connections_per_host, and batch cancel."""
    blobs = {f"p{i}_1.0_all.deb": f"payload-{i}-".encode() * 32 for i in range(6)}
    lock = threading.Lock()
    state = {"in_flight": 0, "max_in_flight": 0}
    first_wave = threading.Barrier(2, timeout=2.0)

    class _ConcurrentHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: object) -> None:
            return

        def do_GET(self) -> None:
            name = self.path.lstrip("/")
            if name == "fail.deb":
                self.send_response(404)
                self.end_headers()
                return
            with lock:
                state["in_flight"] += 1
                state["max_in_flight"] = max(state["max_in_flight"], state["in_flight"])
            try:
                if name in {"p0_1.0_all.deb", "p1_1.0_all.deb"}:
                    first_wave.wait()
                data = blobs[name]
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            finally:
                with lock:
                    state["in_flight"] -= 1

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ConcurrentHandler)
    thread = threading.Thread(
        target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    try:
        base = f"http://127.0.0.1:{srv.server_port}"
        env = _dl_env(tmp_path / "conc")
        items = [
            DownloadItem(f"{base}/{k}", k, len(v), "SHA256", _sha256(v))
            for k, v in blobs.items()
        ]
        cfg = MyAptConfig(
            download=DownloadConfig(workers=6, max_connections_per_host=3, retries=0)
        )
        rep = fetch_all(items, cfg, env=env)
        assert rep.downloaded_count == 6
        assert state["max_in_flight"] > 1
        assert state["max_in_flight"] <= 3

        # Multi-item batch cancellation on failure leaves zero staging dirs
        env_fail = _dl_env(tmp_path / "cancel")
        mixed = [
            DownloadItem(f"{base}/fail.deb", "fail.deb", 10, "SHA256", "0" * 64),
            *items[:4],
        ]
        with pytest.raises(MyAptError) as exc_batch:
            fetch_all(
                mixed,
                MyAptConfig(
                    download=DownloadConfig(
                        workers=2, max_connections_per_host=2, retries=0
                    )
                ),
                env=env_fail,
            )
        assert exc_batch.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
        assert not list(env_fail.cache_dir.glob(".myapt-staging-*"))
    finally:
        srv.shutdown()
        srv.server_close()


class _RangeEdgeHandler(http.server.BaseHTTPRequestHandler):
    big_blob: bytes = b""
    mode_val: str = "no-cr"

    def log_message(self, _fmt: str, *_args: object) -> None:
        return

    def do_HEAD(self) -> None:
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.big_blob)))
        self.send_header("Accept-Ranges", "bytes")
        self.end_headers()

    def _send_range_chunk(self, start: int, end: int) -> None:
        chunk = self.big_blob[start : end + 1]
        self.send_response(206)
        if self.mode_val == "no-cr":
            self.send_header("Content-Length", str(len(chunk)))
            self.end_headers()
            self.wfile.write(chunk)
            return
        payload = _mutated_range_payload(chunk, self.mode_val, start)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Content-Range", f"bytes {start}-{end}/{len(self.big_blob)}")
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:
        rng = self.headers.get("Range")
        if not rng or not rng.startswith("bytes="):
            self.send_response(200)
            self.send_header("Content-Length", str(len(self.big_blob)))
            self.end_headers()
            self.wfile.write(self.big_blob)
            return
        start_s, end_s = rng[6:].split("-", 1)
        self._send_range_chunk(int(start_s), int(end_s))


def _mutated_range_payload(chunk: bytes, mode: str, start: int) -> bytes:
    if start <= 0:
        return chunk
    if mode == "bad-chunk1":
        return chunk[:-10]
    if mode == "oversized-chunk1":
        return chunk + b"X" * 1024
    return chunk


def test_req007_range_missing_content_range_mismatch_and_oversized_chunk(
    tmp_path: Path,
) -> None:
    """REQ-007: Missing Content-Range, truncated chunk, or oversized chunk degrades/aborts cleanly with 0 .part leaks."""
    big_blob = bytes(range(256)) * 512  # 131072 bytes
    handler_cls = type(
        "_BoundRangeEdgeHandler",
        (_RangeEdgeHandler,),
        {"big_blob": big_blob, "mode_val": "no-cr"},
    )
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(
        target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    try:
        base = f"http://127.0.0.1:{srv.server_port}"
        cfg = MyAptConfig(
            download=DownloadConfig(
                workers=2, range_min_bytes=65536, range_chunks=4, retries=0
            )
        )
        item = DownloadItem(
            f"{base}/big.deb", "big.deb", len(big_blob), "SHA256", _sha256(big_blob)
        )

        handler_cls.mode_val = "no-cr"
        env1 = _dl_env(tmp_path / "nocr")
        rep1 = fetch_all([item], cfg, env=env1)
        assert rep1.range_used_count == 0
        assert (env1.cache_dir / "big.deb").read_bytes() == big_blob
        assert not list(env1.cache_dir.rglob("*.part*"))

        handler_cls.mode_val = "bad-chunk1"
        env2 = _dl_env(tmp_path / "badc1")
        rep2 = fetch_all([item], cfg, env=env2)
        assert rep2.range_used_count == 0
        assert (env2.cache_dir / "big.deb").read_bytes() == big_blob
        assert not list(env2.cache_dir.rglob("*.part*"))

        handler_cls.mode_val = "oversized-chunk1"
        env3 = _dl_env(tmp_path / "overc1")
        with pytest.raises(MyAptError) as exc_oc:
            fetch_all([item], cfg, env=env3)
        assert exc_oc.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
        assert "exceeded expected size" in exc_oc.value.message.lower()
        assert not list(env3.cache_dir.rglob("*.part*"))
    finally:
        srv.shutdown()
        srv.server_close()


def test_req009_apt_conf_token_parser_https_false_and_precedence(
    tmp_path: Path,
) -> None:
    """REQ-009: Brace-depth apt.conf parser handles inline/sibling blocks, https=false, and apt.conf.d<apt.conf."""
    from myapt._apt_conf import resolve_apt_proxies, resolve_apt_proxy

    apt_dir = tmp_path / "apt.conf.d"
    apt_dir.mkdir()
    apt_file = tmp_path / "apt.conf"

    # Inline nested block + sibling Languages block + separate https "false" + per-host override
    (apt_dir / "10inline").write_text(
        '/* block comment with Acquire::http::Proxy "http://ignored:3142"; */\n'
        'Acquire::http { Proxy "http://10.0.0.10:3142"; };\n',
        encoding="utf-8",
    )
    assert resolve_apt_proxies(MyAptConfig(), apt_file, apt_dir) == {
        "http": "http://10.0.0.10:3142",
        "https": "http://10.0.0.10:3142",
    }

    (apt_dir / "20sibling").write_text(
        "Acquire {\n"
        '  Languages { "none"; };\n'
        '  http { Timeout "10"; Proxy "http://10.0.0.11:3142"; };\n'
        '  https { Proxy "false"; };\n'
        "};\n"
        'Acquire::http::Proxy::direct.example.com "DIRECT";\n',
        encoding="utf-8",
    )
    assert resolve_apt_proxies(MyAptConfig(), apt_file, apt_dir) == {
        "http": "http://10.0.0.11:3142",
        "https": "",
    }
    assert (
        resolve_apt_proxy(MyAptConfig(), apt_file, apt_dir, scheme="http")
        == "http://10.0.0.11:3142"
    )
    assert resolve_apt_proxy(MyAptConfig(), apt_file, apt_dir, scheme="https") == ""
    assert (
        resolve_apt_proxy(MyAptConfig(), apt_file, apt_dir) == "http://10.0.0.11:3142"
    )

    # apt.conf(5): main /etc/apt/apt.conf is read AFTER /etc/apt/apt.conf.d/* and overrides it
    apt_file.write_text(
        'Acquire::http::Proxy "http://10.0.0.99:3142";\n'
        'Acquire::https::Proxy "http://10.0.0.98:3142";\n',
        encoding="utf-8",
    )
    assert resolve_apt_proxies(MyAptConfig(), apt_file, apt_dir) == {
        "http": "http://10.0.0.99:3142",
        "https": "http://10.0.0.98:3142",
    }

    # Empty batch reports proxy_used from active proxies
    env_empty = DownloadEnv(
        cache_dir=tmp_path / "empty-cache",
        auth_conf_file=tmp_path / "no-auth",
        auth_conf_dir=tmp_path / "no-auth.d",
        apt_conf_file=apt_file,
        apt_conf_dir=apt_dir,
        allow_loopback=True,
    )
    rep_empty = fetch_all([], MyAptConfig(), env=env_empty)
    assert rep_empty.proxy_used is True
    assert rep_empty.downloaded_count == 0


class _FakeSocket:
    def __init__(self) -> None:
        self.timeouts: list[float] = []

    def settimeout(self, timeout: float) -> None:
        self.timeouts.append(timeout)


class _FakeChunkedResp:
    def __init__(self, chunks: list[bytes], sock: _FakeSocket) -> None:
        self._chunks = list(chunks)
        self.fp = type("_FP", (), {"raw": type("_Raw", (), {"_sock": sock})()})()

    def read1(self, _n: int) -> bytes:
        return self._chunks.pop(0) if self._chunks else b""

    def read(self, n: int) -> bytes:
        return self.read1(n)


def test_req006_http_fetch_stream_inactivity_vs_metadata_hard_timeout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-006: Deterministic unit checks for socket timeout tightening and stream total timeout."""
    from myapt._http_fetch import (
        _read_bounded_bytes,
        _set_socket_timeout,
        _stream_response_to_file,
        _stream_total_timeout,
        _StreamLimits,
    )

    assert _stream_total_timeout(30) == 600.0
    assert _stream_total_timeout(60) == 1200.0
    _set_socket_timeout(object(), 1.0)

    # Metadata fetch tightens socket timeout per read1 chunk and aborts past deadline
    ticks = iter([10.0, 10.6, 11.2])
    monkeypatch.setattr("myapt._http_fetch.time.monotonic", lambda: next(ticks))
    sock_meta = _FakeSocket()
    resp_meta = _FakeChunkedResp([b"a", b"b", b"c"], sock_meta)
    with pytest.raises(TimeoutError, match="total timeout"):
        _read_bounded_bytes(resp_meta, 100, deadline=11.0, timeout_sec=1)
    assert sock_meta.timeouts == [pytest.approx(1.0), pytest.approx(0.4)]

    # Active stream uses idle_timeout_sec capped by remaining total deadline
    stream_ticks = iter([100.0, 100.5, 101.0, 101.5])
    monkeypatch.setattr("myapt._http_fetch.time.monotonic", lambda: next(stream_ticks))
    sock_stream = _FakeSocket()
    resp_stream = _FakeChunkedResp([b"0123456789", b"abcdefghij", b""], sock_stream)
    dest_ok = tmp_path / "active.deb"
    written = _stream_response_to_file(
        resp_stream,
        dest_ok,
        _StreamLimits(
            max_bytes=50,
            deadline=700.0,
            idle_timeout_sec=1,
            total_timeout_sec=600.0,
        ),
    )
    assert written == 20
    assert dest_ok.read_bytes() == b"0123456789abcdefghij"
    assert sock_stream.timeouts == [1.0, 1.0, 1.0]

    # Stream exceeding total deadline raises TimeoutError
    monkeypatch.setattr("myapt._http_fetch.time.monotonic", lambda: 705.0)
    with pytest.raises(TimeoutError, match="total timeout"):
        _stream_response_to_file(
            _FakeChunkedResp([b"x"], _FakeSocket()),
            tmp_path / "expired.deb",
            _StreamLimits(
                max_bytes=50,
                deadline=700.0,
                idle_timeout_sec=1,
                total_timeout_sec=600.0,
            ),
        )


class _TrackedHTTPError:
    @staticmethod
    def make(
        url: str,
        code: int,
        closed: list[int],
        fp: object = None,
    ) -> object:
        import urllib.error

        class _ClosableHTTPError(urllib.error.HTTPError):
            def close(self) -> None:
                closed.append(self.code)
                super().close()

        return _ClosableHTTPError(url, code, "Err", None, fp)  # type: ignore[arg-type]


def test_req006_http_fetch_httperror_none_headers_and_close_on_retry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-006: HTTPError with headers=None is handled safely, closed on every attempt, with fresh Request."""
    import io

    from myapt._http_fetch import (
        HttpRequestOptions,
        fetch_bytes,
        stream_to_file_with_headers,
    )
    from myapt.net_guard import NetPolicy

    closed: list[int] = []
    seen_reqs: list[object] = []
    fps = [io.BytesIO(b"503-a"), None, io.BytesIO(b"503-b"), None]
    attempts = iter([(503, fps[0]), (404, fps[1]), (503, fps[2]), (404, fps[3])])

    class _StubOpener:
        def open(self, req: object, timeout: float = 15) -> object:
            _ = timeout
            seen_reqs.append(req)
            code, fp = next(attempts)
            err = _TrackedHTTPError.make("http://127.0.0.1/a.deb", code, closed, fp)
            raise err  # type: ignore[misc]

    monkeypatch.setattr(
        "myapt._http_fetch.build_safe_opener",
        lambda *_a, **_k: _StubOpener(),
    )
    opts = HttpRequestOptions(
        policy=NetPolicy(require_https=False, allow_loopback=True),
        retries=1,
        sleep_fn=lambda _s: None,
    )
    status, headers, body = fetch_bytes("http://127.0.0.1/a.deb", opts)
    assert status == 404
    assert headers == {}
    assert body == b""
    assert closed == [503, 404]
    assert fps[0] is not None
    assert fps[0].closed is True
    assert len(seen_reqs) == 2
    assert seen_reqs[0] is not seen_reqs[1]

    closed.clear()
    seen_reqs.clear()
    with pytest.raises(MyAptError) as exc_stream:
        stream_to_file_with_headers("http://127.0.0.1/a.deb", tmp_path / "a.deb", opts)
    assert exc_stream.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
    assert closed == [503, 404]
    assert fps[2] is not None
    assert fps[2].closed is True
    assert len(seen_reqs) == 2
    assert seen_reqs[0] is not seen_reqs[1]


def test_req009_apt_conf_unreadable_dir_and_suffix_filtering(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-009: Unreadable auth/apt dirs degrade safely and apt.conf.d ignores non-.conf extensions."""
    from myapt._apt_conf import resolve_apt_proxies, scan_auth_conf_hosts

    apt_dir = tmp_path / "apt.conf.d"
    apt_dir.mkdir()
    (apt_dir / "10base").write_text(
        'Acquire::http::Proxy "http://10.0.0.1:3142";\n', encoding="utf-8"
    )
    (apt_dir / "20override.conf").write_text(
        'Acquire::http::Proxy "http://10.0.0.2:3142";\n', encoding="utf-8"
    )
    (apt_dir / "99proxy.orig").write_text(
        'Acquire::http::Proxy "http://10.0.0.99:3142";\n', encoding="utf-8"
    )
    (apt_dir / "99proxy.txt").write_text(
        'Acquire::http::Proxy "http://10.0.0.98:3142";\n', encoding="utf-8"
    )
    assert resolve_apt_proxies(MyAptConfig(), tmp_path / "no-apt", apt_dir) == {
        "http": "http://10.0.0.2:3142",
        "https": "http://10.0.0.2:3142",
    }

    locked_auth = tmp_path / "locked-auth.conf.d"
    locked_apt = tmp_path / "locked-apt.conf.d"
    locked_auth.mkdir(mode=0o700)
    locked_apt.mkdir(mode=0o700)
    real_iterdir = Path.iterdir

    def _deny_locked(self: Path) -> Iterator[Path]:
        if self in {locked_auth, locked_apt}:
            raise PermissionError("Permission denied")
        return real_iterdir(self)

    monkeypatch.setattr(Path, "iterdir", _deny_locked)
    assert scan_auth_conf_hosts(tmp_path / "no-auth", locked_auth) == set()
    assert resolve_apt_proxies(MyAptConfig(), tmp_path / "no-apt", locked_apt) == {
        "http": "",
        "https": "",
    }


def test_req006_req008_downloader_url_creds_staging_and_dedup(tmp_path: Path) -> None:
    """REQ-006 / REQ-008: Malformed URLs fail closed, URL creds fall back, staging is 0700 mkdtemp, duplicates checked."""
    import os

    from myapt.downloader import _create_staging_dir

    bad_url_item = DownloadItem(
        "https://[::1/bad.deb", "bad.deb", 10, "SHA256", "a" * 64
    )
    with pytest.raises(MyAptError) as exc_bad_fb:
        check_apt_native_fallback([bad_url_item], set())
    assert exc_bad_fb.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    env = DownloadEnv(
        cache_dir=tmp_path / "dl",
        auth_conf_file=tmp_path / "no-auth",
        auth_conf_dir=tmp_path / "no-auth.d",
        apt_conf_file=tmp_path / "no-apt",
        apt_conf_dir=tmp_path / "no-apt.d",
        allow_loopback=True,
        resolver=lambda _h, _p: ["93.184.216.34"],
        sleep_fn=lambda _s: None,
    )
    with pytest.raises(MyAptError) as exc_bad_all:
        fetch_all([bad_url_item], MyAptConfig(), env=env)
    assert exc_bad_all.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    cred_item = DownloadItem(
        "https://user:dummy-pw@mirror.example.com/a.deb",
        "a.deb",
        10,
        "SHA256",
        "a" * 64,
    )
    assert check_apt_native_fallback([cred_item], set()) == "url_credentials"
    rep_cred = fetch_all([cred_item], MyAptConfig(), env=env)
    assert rep_cred.download_engine == "apt-native"
    assert rep_cred.fallback_reason == "url_credentials"
    assert rep_cred.download_bytes == 10
    assert rep_cred.downloaded_count == 1

    # Atomic 0700 mkdtemp staging ignores pre-planted predictable symlink
    cache_stage = tmp_path / "stage-cache"
    cache_stage.mkdir()
    outside = tmp_path / "outside-target"
    outside.mkdir()
    (cache_stage / f".myapt-staging-{os.getpid()}").symlink_to(outside)
    st1 = _create_staging_dir(cache_stage)
    st2 = _create_staging_dir(cache_stage)
    assert st1 != st2
    assert not st1.is_symlink()
    assert (st1.stat().st_mode & 0o777) == 0o700
    assert (st2.stat().st_mode & 0o777) == 0o700

    # Duplicate filename deduplication and conflict rejection
    blob = b"dedup-payload-bytes" * 16
    digest = _sha256(blob)
    with _deb_mirror_server({"dup.deb": blob}) as base:
        dup_a = DownloadItem(f"{base}/dup.deb", "dup.deb", len(blob), "SHA256", digest)
        dup_b = DownloadItem(
            f"{base}/dup.deb", "dup.deb", len(blob), "sha256", digest.upper()
        )
        rep_dedup = fetch_all(
            [dup_a, dup_b],
            MyAptConfig(download=DownloadConfig(retries=0)),
            env=_dl_env(tmp_path / "dedup-ok"),
        )
        assert rep_dedup.downloaded_count == 1
        assert rep_dedup.download_bytes == len(blob)

        conflict_size = DownloadItem(
            f"{base}/dup.deb", "dup.deb", len(blob) + 1, "SHA256", digest
        )
        with pytest.raises(MyAptError) as exc_sz:
            fetch_all(
                [dup_a, conflict_size],
                MyAptConfig(),
                env=_dl_env(tmp_path / "c1"),
            )
        assert exc_sz.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

        conflict_hash = DownloadItem(
            f"{base}/dup.deb", "dup.deb", len(blob), "SHA256", "f" * 64
        )
        with pytest.raises(MyAptError) as exc_h:
            fetch_all(
                [dup_a, conflict_hash],
                MyAptConfig(),
                env=_dl_env(tmp_path / "c2"),
            )
        assert exc_h.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR


def test_req008_req009_apt_native_fallback_cannot_bypass_https_or_ssrf(
    tmp_path: Path,
) -> None:
    """REQ-008 / REQ-009: require_https and anti-SSRF metadata checks run BEFORE apt-native fallback."""
    env = _dl_env(tmp_path / "fb-guard")
    https_cfg = MyAptConfig(download=DownloadConfig(require_https=True))

    # Metadata SSRF with missing checksum MUST fail exit 4 (not fall back to apt-native)
    imds_weak = DownloadItem(
        "http://169.254.169.254/latest/meta-data/foo.deb", "foo.deb", 10, "", ""
    )
    with pytest.raises(MyAptError) as exc_imds:
        fetch_all([imds_weak], MyAptConfig(), env=env)
    assert exc_imds.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    # Plaintext http:// with missing checksum or credentials under require_https=True MUST fail exit 4
    http_weak = DownloadItem("http://mirror.example.com/a.deb", "a.deb", 10, "", "")
    with pytest.raises(MyAptError) as exc_http:
        fetch_all([http_weak], https_cfg, env=env)
    assert exc_http.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    http_cred = DownloadItem(
        "http://user:pw@mirror.example.com/a.deb", "a.deb", 10, "SHA256", "a" * 64
    )
    with pytest.raises(MyAptError) as exc_cred_http:
        fetch_all([http_cred], https_cfg, env=env)
    assert exc_cred_http.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    https_imds_cred = DownloadItem(
        "https://user:pw@169.254.169.254/a.deb", "a.deb", 10, "SHA256", "a" * 64
    )
    with pytest.raises(MyAptError) as exc_imds_cred:
        fetch_all([https_imds_cred], https_cfg, env=env)
    assert exc_imds_cred.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    # DNS-resolved metadata IP on apt-native fallback also blocked when resolver is supplied
    env_dns_imds = DownloadEnv(
        cache_dir=tmp_path / "fb-dns",
        auth_conf_file=tmp_path / "no-auth",
        auth_conf_dir=tmp_path / "no-auth.d",
        apt_conf_file=tmp_path / "no-apt",
        apt_conf_dir=tmp_path / "no-apt.d",
        resolver=lambda _h, _p: ["169.254.169.254"],
    )
    with pytest.raises(MyAptError) as exc_dns:
        fetch_all([http_weak], MyAptConfig(), env=env_dns_imds)
    assert exc_dns.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    # Non-HTTP(S) local file:// still falls back to apt-native even when require_https=True (REQ-006)
    file_item = DownloadItem("file:///var/repo/a.deb", "a.deb", 10, "SHA256", "a" * 64)
    rep_file = fetch_all([file_item], https_cfg, env=env)
    assert rep_file.download_engine == "apt-native"
    assert rep_file.fallback_reason == "unsupported_scheme:file"

    # Remote plaintext ftp:// MUST fail closed under require_https=True
    ftp_item = DownloadItem(
        "ftp://mirror.example.com/a.deb", "a.deb", 10, "SHA256", "a" * 64
    )
    with pytest.raises(MyAptError) as exc_ftp:
        fetch_all([ftp_item], https_cfg, env=env)
    assert exc_ftp.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    # Production default (resolver=None) runs real DNS validation on apt-native fallback (no SSRF bypass)
    env_prod = DownloadEnv(
        cache_dir=tmp_path / "fb-prod",
        auth_conf_file=tmp_path / "no-auth",
        auth_conf_dir=tmp_path / "no-auth.d",
        apt_conf_file=tmp_path / "no-apt",
        apt_conf_dir=tmp_path / "no-apt.d",
    )
    with pytest.raises(MyAptError) as exc_prod_dns:
        fetch_all([http_weak], MyAptConfig(), env=env_prod)
    assert exc_prod_dns.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    # Block-with-value + per-host Acquire::http::Proxy::<host> + DIRECT normalization in _apt_conf
    from myapt._apt_conf import (
        proxy_for_url,
        resolve_apt_proxies,
        resolve_apt_proxy_rules,
    )

    apt_dir = tmp_path / "apt-perhost"
    apt_dir.mkdir()
    (apt_dir / "10-proxy.conf").write_text(
        'Acquire::http::Proxy "http://10.0.0.5:3142" {\n'
        '  internal.lan "DIRECT";\n'
        "};\n"
        'Acquire::http::Proxy::special.lan "http://10.0.0.9:3142";\n',
        encoding="utf-8",
    )
    proxies_m, host_m = resolve_apt_proxy_rules(
        MyAptConfig(), tmp_path / "none.conf", apt_dir
    )
    assert proxies_m["http"] == "http://10.0.0.5:3142"
    assert (
        proxy_for_url("http://deb.debian.org/a.deb", proxies_m, host_m)
        == "http://10.0.0.5:3142"
    )
    assert proxy_for_url("http://internal.lan/a.deb", proxies_m, host_m) == ""
    assert (
        proxy_for_url("http://special.lan/a.deb", proxies_m, host_m)
        == "http://10.0.0.9:3142"
    )
    assert resolve_apt_proxies(
        MyAptConfig(download=DownloadConfig(proxy="DIRECT")),
        tmp_path / "none.conf",
        apt_dir,
    ) == {"http": "", "https": ""}


class _FlakyRangeServer(http.server.ThreadingHTTPServer):
    blob: bytes
    range_calls: int
    mode: str
    lock: threading.Lock


class _FlakyRangeHandler(http.server.BaseHTTPRequestHandler):
    server: _FlakyRangeServer  # type: ignore[assignment]

    def log_message(self, _fmt: str, *_args: object) -> None:
        return

    def do_HEAD(self) -> None:
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.server.blob)))
        self.send_header("Accept-Ranges", "bytes")
        self.end_headers()

    def _serve_range_call(self, rng: str) -> None:
        with self.server.lock:
            self.server.range_calls += 1
            call_no = self.server.range_calls
        if call_no == 1:
            s, e = (int(x) for x in rng[6:].split("-", 1))
            chunk = self.server.blob[s : e + 1]
            self.send_response(206)
            self.send_header("Content-Length", str(len(chunk)))
            self.send_header("Content-Range", f"bytes {s}-{e}/{len(self.server.blob)}")
            self.end_headers()
            self.wfile.write(chunk)
            return
        if self.server.mode == "416":
            self.send_response(416)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.server.blob)))
        self.end_headers()
        self.wfile.write(self.server.blob)

    def do_GET(self) -> None:
        rng = self.headers.get("Range")
        if rng and rng.startswith("bytes="):
            self._serve_range_call(rng)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.server.blob)))
        self.end_headers()
        self.wfile.write(self.server.blob)


@pytest.mark.parametrize("mode", ["200", "416"])
def test_req007_range_chunk_later_200_or_416_degrades_to_single_stream(
    tmp_path: Path,
    mode: str,
) -> None:
    """REQ-007: If chunk 1..N-1 returns 200 OK or 416 after chunk 0 got 206, degrade cleanly to single-stream."""
    blob = (b"RANGE-CHUNK-DEGRADE-" * 10000)[:140_000]
    digest = _sha256(blob)
    srv = _FlakyRangeServer(("127.0.0.1", 0), _FlakyRangeHandler)
    srv.blob = blob
    srv.range_calls = 0
    srv.mode = mode
    srv.lock = threading.Lock()
    t = threading.Thread(
        target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    t.start()
    try:
        url = f"http://127.0.0.1:{srv.server_port}/flaky.deb"
        item = DownloadItem(url, "flaky.deb", len(blob), "SHA256", digest)
        cache = tmp_path / f"cache-{mode}"
        dl_env = _dl_env(cache)
        cfg = MyAptConfig(
            download=DownloadConfig(range_min_bytes=65536, range_chunks=4, retries=0)
        )
        rep = fetch_all([item], cfg, env=dl_env)
        assert rep.downloaded_count == 1
        assert rep.range_used_count == 0
        assert (dl_env.cache_dir / "flaky.deb").read_bytes() == blob
    finally:
        srv.shutdown()
        srv.server_close()


def test_req006_apt_conf_proxy_helpers_and_ephemeral_conf_contracts(
    tmp_path: Path,
) -> None:
    """REQ-006 / REQ-022: Verify per-host/per-scheme proxy helpers and ephemeral conf lifecycle."""
    from myapt._apt_conf import (
        any_url_uses_proxy,
        cleanup_proxy_conf,
        effective_scheme_proxies,
        prepare_proxy_exec_args,
        proxy_for_url,
        proxy_has_credentials,
        validate_apt_proxy,
    )

    proxies = {"http": "http://10.0.0.5:3142", "https": "http://10.0.0.6:3142"}
    host_proxies = {
        ("http", "special.lan"): "http://10.0.0.9:3142",
        ("https", "tls-only.lan"): "http://10.0.0.8:3142",
        ("http", "direct.lan"): "",
    }
    assert proxy_for_url("HTTP://SPECIAL.LAN/a.deb", proxies, host_proxies) == (
        "http://10.0.0.9:3142"
    )
    assert proxy_for_url("https://special.lan/a.deb", proxies, host_proxies) == (
        "http://10.0.0.9:3142"
    )
    assert proxy_for_url("http://tls-only.lan/a.deb", proxies, host_proxies) == (
        "http://10.0.0.5:3142"
    )
    assert proxy_for_url("https://tls-only.lan/a.deb", proxies, host_proxies) == (
        "http://10.0.0.8:3142"
    )
    assert proxy_for_url("https://direct.lan/a.deb", proxies, host_proxies) == ""
    assert proxy_for_url("http://[bad::ipv6/a.deb", proxies, host_proxies) == ""
    assert proxy_for_url("http:///no-host", proxies, host_proxies) == (
        "http://10.0.0.5:3142"
    )

    assert effective_scheme_proxies(
        "http://special.lan/x.deb", proxies, host_proxies
    ) == {"http": "http://10.0.0.9:3142", "https": "http://10.0.0.9:3142"}
    assert effective_scheme_proxies(
        "http://direct.lan/x.deb", proxies, host_proxies
    ) == {"http": "", "https": ""}
    assert effective_scheme_proxies("http://[bad::ipv6/x", proxies, host_proxies) == (
        proxies
    )
    assert effective_scheme_proxies("http:///nohost", proxies, host_proxies) == proxies

    assert any_url_uses_proxy([], {"http": "", "https": ""}) is False
    assert any_url_uses_proxy([], {"http": "http://10.0.0.5:3142", "https": ""}) is True
    assert any_url_uses_proxy([], {"http": "", "https": "http://10.0.0.6:3142"}) is True
    assert (
        any_url_uses_proxy(["https://direct.lan/a.deb"], proxies, host_proxies) is False
    )
    assert (
        any_url_uses_proxy(["https://special.lan/a.deb"], proxies, host_proxies) is True
    )

    assert validate_apt_proxy("   ") == ""
    assert validate_apt_proxy(" DIRECT ") == "DIRECT"
    assert validate_apt_proxy(" FALSE ") == "false"
    with pytest.raises(MyAptError) as exc_bs:
        validate_apt_proxy(r"http://10.0.0.5:3142\bad")
    assert exc_bs.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
    assert proxy_has_credentials("http://user@10.0.0.5:3142") is True
    assert proxy_has_credentials("http://:pass@10.0.0.5:3142") is True
    assert proxy_has_credentials("http://10.0.0.5:3142") is False

    cred_cfg = MyAptConfig(download=DownloadConfig(proxy="http://u:p@10.0.0.5:3142"))
    assert prepare_proxy_exec_args((), cred_cfg) == ((), None)
    assert prepare_proxy_exec_args(("dpkg", "--configure", "-a"), cred_cfg) == (
        ("dpkg", "--configure", "-a"),
        None,
    )
    plain_cfg = MyAptConfig(download=DownloadConfig(proxy="http://10.0.0.5:3142"))
    assert prepare_proxy_exec_args(("apt-get", "update"), plain_cfg) == (
        ("apt-get", "update"),
        None,
    )
    cleanup_proxy_conf(None)
    temp_file = tmp_path / "ephem.conf"
    temp_file.write_text("x", encoding="utf-8")
    cleanup_proxy_conf(temp_file)
    assert not temp_file.exists()


def test_req006_worker_context_and_native_fallback_cache_accounting(
    tmp_path: Path,
) -> None:
    """REQ-006 / REQ-008: Verify _WorkerContext cloning/semaphores and native fallback cache accounting."""
    from myapt._http_fetch import HttpRequestOptions
    from myapt.downloader import _WorkerContext
    from myapt.net_guard import NetPolicy

    dl_cfg = DownloadConfig(max_connections_per_host=5, ppa_connections_per_host=2)
    base_opts = HttpRequestOptions(
        policy=NetPolicy(require_https=False, allow_private_lan=True),
        proxy_url="http://10.0.0.5:3142",
        max_bytes=4096,
    )
    ctx_default = _WorkerContext(dl_cfg, base_opts)
    assert ctx_default.proxies == {
        "http": "http://10.0.0.5:3142",
        "https": "http://10.0.0.5:3142",
    }
    assert ctx_default.opts_for("http://deb.debian.org/a.deb").max_bytes == 4096
    assert (
        ctx_default.opts_for("http://deb.debian.org/a.deb", max_bytes=128).max_bytes
        == 128
    )

    host_map = {("http", "direct.lan"): ""}
    ctx_custom = _WorkerContext(
        dl_cfg,
        base_opts,
        proxies={"http": "http://10.0.0.5:3142", "https": "http://10.0.0.6:3142"},
        host_proxies=host_map,
    )
    direct_opts = ctx_custom.opts_for("http://direct.lan/a.deb")
    assert direct_opts.proxy_url == ""
    assert direct_opts.proxies == {"http": "", "https": ""}
    cloned = ctx_custom.with_max_bytes(999)
    assert cloned.http_opts.max_bytes == 999
    assert cloned.proxies == ctx_custom.proxies
    assert cloned.host_proxies == host_map
    assert cloned._lock is ctx_custom._lock
    assert cloned._sems is ctx_custom._sems
    ppa_sem = ctx_custom.host_semaphore("https://ppa.launchpadcontent.net/x/y.deb")
    reg_sem = ctx_custom.host_semaphore("https://deb.debian.org/x.deb")
    assert ppa_sem._value == 2
    assert reg_sem._value == 5

    # apt-native fallback counts regular matching-size cached files, ignoring symlinks and size mismatches
    env = _dl_env(tmp_path / "native-acct")
    env.cache_dir.mkdir(parents=True)
    (env.cache_dir / "cached.deb").write_bytes(b"x" * 100)
    (env.cache_dir / "wrongsz.deb").write_bytes(b"x" * 50)
    target = tmp_path / "outside.deb"
    target.write_bytes(b"y" * 200)
    (env.cache_dir / "sym.deb").symlink_to(target)
    items = [
        DownloadItem(
            "https://mirror.example.com/cached.deb", "cached.deb", 100, "", ""
        ),
        DownloadItem(
            "https://mirror.example.com/wrongsz.deb", "wrongsz.deb", 100, "", ""
        ),
        DownloadItem("https://mirror.example.com/sym.deb", "sym.deb", 200, "", ""),
        DownloadItem("https://mirror.example.com/miss.deb", "miss.deb", 300, "", ""),
    ]
    env_res = DownloadEnv(
        cache_dir=env.cache_dir,
        auth_conf_file=env.auth_conf_file,
        auth_conf_dir=env.auth_conf_dir,
        apt_conf_file=env.apt_conf_file,
        apt_conf_dir=env.apt_conf_dir,
        allow_loopback=True,
        resolver=lambda _h, _p: ["93.184.216.34"],
        sleep_fn=lambda _s: None,
    )
    rep = fetch_all(items, MyAptConfig(), env=env_res)
    assert rep.download_engine == "apt-native"
    assert rep.fallback_reason == "missing_strong_checksum"
    assert rep.cached_count == 1
    assert rep.cached_bytes == 100
    assert rep.downloaded_count == 3
    assert rep.download_bytes == 600
    assert rep.proxy_used is False
    assert rep.duration_ms >= 0


def test_req008_req009_native_fallback_validates_proxy_ssrf_filenames_and_dedup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-008 / REQ-009: apt-native fallback validates active proxy URLs, rejects unsafe filenames, and deduplicates."""
    from myapt.downloader import _is_cached_size_match

    weak_item = DownloadItem("http://mirror.example.com/a.deb", "a.deb", 100, "", "")

    # 1. apt.conf.d proxy pointing to cloud metadata MUST fail exit 4 even on apt-native fallback
    env_imds_conf = _dl_env(tmp_path / "fb-imds-conf")
    env_imds_conf.apt_conf_dir.mkdir(parents=True)
    (env_imds_conf.apt_conf_dir / "10-proxy.conf").write_text(
        'Acquire::http::Proxy "http://169.254.169.254:80";\n', encoding="utf-8"
    )
    with pytest.raises(MyAptError) as exc_conf_proxy:
        fetch_all([weak_item], MyAptConfig(), env=env_imds_conf)
    assert exc_conf_proxy.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    # 2. [download].proxy hostname resolving to metadata IP MUST fail exit 4 on apt-native fallback
    env_imds_dns = DownloadEnv(
        cache_dir=tmp_path / "fb-imds-dns" / "archives",
        auth_conf_file=tmp_path / "no-auth",
        auth_conf_dir=tmp_path / "no-auth.d",
        apt_conf_file=tmp_path / "no-apt",
        apt_conf_dir=tmp_path / "no-apt.d",
        resolver=lambda _h, _p: ["169.254.169.254"],
    )
    cfg_host_proxy = MyAptConfig(
        download=DownloadConfig(proxy="http://evil-proxy.example:3142")
    )
    with pytest.raises(MyAptError) as exc_dns_proxy:
        fetch_all([weak_item], cfg_host_proxy, env=env_imds_dns)
    assert exc_dns_proxy.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    # 3. Traversal and absolute filenames MUST fail exit 4 before cache accounting on apt-native fallback
    env_safe = DownloadEnv(
        cache_dir=tmp_path / "fb-safe" / "archives",
        auth_conf_file=tmp_path / "no-auth",
        auth_conf_dir=tmp_path / "no-auth.d",
        apt_conf_file=tmp_path / "no-apt",
        apt_conf_dir=tmp_path / "no-apt.d",
        resolver=lambda _h, _p: ["93.184.216.34"],
    )
    for bad_name in ("../../etc/passwd", "/etc/passwd", ".hidden.deb"):
        bad_item = DownloadItem(
            "https://mirror.example.com/pkg.deb", bad_name, 50, "", ""
        )
        with pytest.raises(MyAptError) as exc_bad_name:
            fetch_all([bad_item], MyAptConfig(), env=env_safe)
        assert exc_bad_name.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    # 4. Duplicate items are deduplicated without double-counting and conflicting duplicates fail exit 4
    dup_a = DownloadItem("https://mirror.example.com/d.deb", "d.deb", 75, "", "")
    dup_b = DownloadItem("https://mirror.example.com/d.deb", "d.deb", 75, "", "")
    rep_dup = fetch_all([dup_a, dup_b], MyAptConfig(), env=env_safe)
    assert rep_dup.downloaded_count == 1
    assert rep_dup.download_bytes == 75

    dup_conflict = DownloadItem("https://mirror.example.com/d.deb", "d.deb", 99, "", "")
    with pytest.raises(MyAptError) as exc_conf:
        fetch_all([dup_a, dup_conflict], MyAptConfig(), env=env_safe)
    assert exc_conf.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    # 5. _is_cached_size_match returns False cleanly if lstat() raises OSError
    probe_file = tmp_path / "vanished.deb"
    probe_file.write_bytes(b"1234")
    orig_lstat = Path.lstat

    def _boom_lstat(self: Path) -> object:
        if self == probe_file:
            raise OSError("race deleted")
        return orig_lstat(self)

    monkeypatch.setattr(Path, "lstat", _boom_lstat)
    assert _is_cached_size_match(probe_file, 4) is False
