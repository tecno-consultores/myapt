# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Pure Python stdlib parallel & Range downloader with same-FS staging and SHA-256 verification."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import shutil
import ssl
import threading
import time
import urllib.parse
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path

from myapt._http_fetch import (
    STREAM_CHUNK_BYTES,
    HttpRequestOptions,
    probe_range_support,
    stream_to_file,
)
from myapt.errors import ExitCode, MyAptError
from myapt.models import DownloadConfig, DownloadItem, DownloadReport, MyAptConfig
from myapt.net_guard import DnsResolver, NetPolicy, validate_url

CONSERVATIVE_HOSTS: frozenset[str] = frozenset({"ppa.launchpadcontent.net"})
STRONG_DIGEST_ALGOS: frozenset[str] = frozenset({"SHA256", "SHA512"})
_PROXY_RE = re.compile(
    r'Acquire::https?::Proxy\s+"([^"]+)"\s*;',
    re.IGNORECASE,
)
_AUTH_MACHINE_RE = re.compile(r"^\s*machine\s+(\S+)", re.IGNORECASE)


@dataclass(frozen=True)
class DownloadEnv:
    """Injectable filesystem and transport boundaries for hermetic testing."""

    cache_dir: Path = Path("/var/cache/apt/archives")
    auth_conf_file: Path = Path("/etc/apt/auth.conf")
    auth_conf_dir: Path = Path("/etc/apt/auth.conf.d")
    apt_conf_file: Path = Path("/etc/apt/apt.conf")
    apt_conf_dir: Path = Path("/etc/apt/apt.conf.d")
    allow_loopback: bool = False
    resolver: DnsResolver | None = None
    ssl_context: ssl.SSLContext | None = None
    sleep_fn: Callable[[float], None] = time.sleep


def _has_traversal_token(filename: str) -> bool:
    return any(tok in filename for tok in ("/", "\\", ".."))


def validate_safe_filename(filename: str) -> str:
    """Reject empty, hidden, or path-traversal filenames before staging."""
    if not filename or filename.startswith("."):
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Unsafe artifact filename rejected: {filename!r}",
        )
    if _has_traversal_token(filename) or os.path.basename(filename) != filename:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Path traversal in artifact filename rejected: {filename!r}",
        )
    return filename


def _read_text_safe(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _parse_auth_hosts_text(text: str) -> set[str]:
    hosts: set[str] = set()
    for line in text.splitlines():
        match = _AUTH_MACHINE_RE.match(line)
        if match:
            hosts.add(match.group(1).strip().lower())
    return hosts


def detect_auth_conf_hosts(env: DownloadEnv) -> set[str]:
    """Collect hostnames configured in `/etc/apt/auth.conf` and `auth.conf.d/*`."""
    hosts: set[str] = set()
    if env.auth_conf_file.is_file():
        hosts.update(_parse_auth_hosts_text(_read_text_safe(env.auth_conf_file)))
    if env.auth_conf_dir.is_dir():
        for child in sorted(env.auth_conf_dir.iterdir()):
            if child.is_file():
                hosts.update(_parse_auth_hosts_text(_read_text_safe(child)))
    return hosts


def _extract_apt_proxy_from_text(text: str) -> str:
    for match in _PROXY_RE.finditer(text):
        candidate = match.group(1).strip()
        if candidate and candidate.lower() not in {"false", "direct"}:
            return candidate
    return ""


def _collect_apt_conf_files(env: DownloadEnv) -> list[Path]:
    files = [env.apt_conf_file] if env.apt_conf_file.is_file() else []
    if env.apt_conf_dir.is_dir():
        files.extend(p for p in sorted(env.apt_conf_dir.iterdir()) if p.is_file())
    return files


def _scan_apt_conf_for_proxy(env: DownloadEnv) -> str:
    for conf_file in _collect_apt_conf_files(env):
        found = _extract_apt_proxy_from_text(_read_text_safe(conf_file))
        if found:
            return found
    return ""


def detect_active_proxy(config: MyAptConfig, env: DownloadEnv) -> str:
    """Resolve active APT proxy from `[download].proxy` or `Acquire::http::Proxy`."""
    if config.download.proxy.strip():
        return config.download.proxy.strip()
    return _scan_apt_conf_for_proxy(env)


def _has_strong_digest(item: DownloadItem) -> bool:
    return bool(item.checksum) and item.checksum_type.upper() in STRONG_DIGEST_ALGOS


def _item_fallback_reason(item: DownloadItem, auth_hosts: set[str]) -> str:
    parsed = urllib.parse.urlsplit(item.url)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        return f"unsupported_scheme:{scheme}"
    if not _has_strong_digest(item):
        return "missing_strong_checksum"
    if (parsed.hostname or "").lower() in auth_hosts:
        return "apt_auth_conf_host"
    return ""


def check_apt_native_fallback(
    items: Sequence[DownloadItem],
    auth_hosts: set[str],
) -> str:
    """Return non-empty fallback reason if batch must be delegated to `apt-native`."""
    for item in items:
        reason = _item_fallback_reason(item, auth_hosts)
        if reason:
            return reason
    return ""


def compute_file_digest(path: Path, algo: str) -> str:
    """Stream-hash a file on disk using SHA-256 or SHA-512."""
    upper = algo.upper()
    if upper not in STRONG_DIGEST_ALGOS:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Unsupported checksum algorithm: {algo!r}",
        )
    hasher = hashlib.sha256() if upper == "SHA256" else hashlib.sha512()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(STREAM_CHUNK_BYTES)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest().lower()


def verify_file_integrity(path: Path, item: DownloadItem) -> bool:
    """Return True iff `path` exists as a regular file matching exact size and digest."""
    if not path.is_file() or path.is_symlink():
        return False
    if path.stat().st_size != item.size:
        return False
    actual = compute_file_digest(path, item.checksum_type)
    return hmac.compare_digest(actual, item.checksum.lower())


def should_use_range(
    item: DownloadItem,
    dl_cfg: DownloadConfig,
    *,
    proxy_used: bool,
) -> bool:
    """Return True iff item qualifies for multi-segment HTTP Range chunking."""
    if proxy_used or dl_cfg.range_chunks <= 1:
        return False
    if item.size < dl_cfg.range_min_bytes:
        return False
    host = (urllib.parse.urlsplit(item.url).hostname or "").lower()
    return host not in CONSERVATIVE_HOSTS


def compute_byte_ranges(size: int, chunks: int) -> list[tuple[int, int]]:
    """Split `size` bytes into `chunks` contiguous inclusive `(start, end)` ranges."""
    step = max(1, size // chunks)
    ranges: list[tuple[int, int]] = []
    start = 0
    for idx in range(chunks):
        end = size - 1 if idx == chunks - 1 else min(size - 1, start + step - 1)
        if start <= end:
            ranges.append((start, end))
        start = end + 1
    return ranges


def _assemble_parts(parts: Sequence[Path], dest: Path) -> None:
    with dest.open("wb") as out_handle:
        for part in parts:
            with part.open("rb") as in_handle:
                shutil.copyfileobj(in_handle, out_handle, length=STREAM_CHUNK_BYTES)
            part.unlink(missing_ok=True)


def _download_range_chunk(
    url: str,
    part_path: Path,
    byte_range: tuple[int, int],
    ctx: _WorkerContext,
) -> tuple[int, Path]:
    sem = ctx.host_semaphore(url)
    with sem:
        status, _ = stream_to_file(url, part_path, ctx.http_opts, byte_range=byte_range)
    return status, part_path


def _download_remaining_ranges(
    item: DownloadItem,
    staged_path: Path,
    rest: Sequence[tuple[int, int]],
    ctx: _WorkerContext,
) -> list[Path]:
    parts: list[Path] = []
    with ThreadPoolExecutor(max_workers=max(1, len(rest))) as pool:
        futures = [
            pool.submit(
                _download_range_chunk,
                item.url,
                staged_path.with_name(f"{staged_path.name}.part{i}"),
                brange,
                ctx,
            )
            for i, brange in enumerate(rest, start=1)
        ]
        for fut in futures:
            st, ppath = fut.result()
            if st != 206:
                raise MyAptError(
                    ExitCode.NETWORK_INTEGRITY_ERROR,
                    f"Unexpected HTTP {st} on Range segment for {item.filename}.",
                )
            parts.append(ppath)
    return parts


def _download_with_ranges(
    item: DownloadItem,
    staged_path: Path,
    ctx: _WorkerContext,
) -> bool:
    ranges = compute_byte_ranges(item.size, ctx.dl_cfg.range_chunks)
    first_part = staged_path.with_name(f"{staged_path.name}.part0")
    status0, _ = _download_range_chunk(item.url, first_part, ranges[0], ctx)
    if status0 == 200:
        os.replace(first_part, staged_path)
        return False
    if status0 != 206:
        first_part.unlink(missing_ok=True)
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Unexpected HTTP {status0} during Range download of {item.filename}.",
        )
    rest_parts = _download_remaining_ranges(item, staged_path, ranges[1:], ctx)
    _assemble_parts([first_part, *rest_parts], staged_path)
    return True


def _download_single(
    item: DownloadItem,
    staged_path: Path,
    ctx: _WorkerContext,
) -> None:
    sem = ctx.host_semaphore(item.url)
    with sem:
        stream_to_file(item.url, staged_path, ctx.http_opts)


class _WorkerContext:
    """Shared concurrency state and per-host semaphores for a download batch."""

    def __init__(
        self,
        dl_cfg: DownloadConfig,
        http_opts: HttpRequestOptions,
        *,
        proxy_used: bool,
    ) -> None:
        self.dl_cfg = dl_cfg
        self.http_opts = http_opts
        self.proxy_used = proxy_used
        self._lock = threading.Lock()
        self._sems: dict[str, threading.BoundedSemaphore] = {}

    def host_semaphore(self, url: str) -> threading.BoundedSemaphore:
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        with self._lock:
            if host not in self._sems:
                cap = (
                    self.dl_cfg.ppa_connections_per_host
                    if host in CONSERVATIVE_HOSTS
                    else self.dl_cfg.max_connections_per_host
                )
                self._sems[host] = threading.BoundedSemaphore(max(1, cap))
            return self._sems[host]


def _fetch_verify_and_promote(
    item: DownloadItem,
    staging_dir: Path,
    cache_dir: Path,
    ctx: _WorkerContext,
) -> tuple[int, bool]:
    staged = staging_dir / item.filename
    used_range = False
    if should_use_range(item, ctx.dl_cfg, proxy_used=ctx.proxy_used):
        if probe_range_support(item.url, item.size, ctx.http_opts):
            used_range = _download_with_ranges(item, staged, ctx)
        else:
            _download_single(item, staged, ctx)
    else:
        _download_single(item, staged, ctx)
    if not verify_file_integrity(staged, item):
        staged.unlink(missing_ok=True)
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Integrity check failed (size/{item.checksum_type}) for {item.filename}.",
            data={"filename": item.filename, "expected_size": item.size},
            hints=("Aborted before dpkg invocation; retry or inspect APT mirror.",),
        )
    os.chmod(staged, 0o644)
    os.replace(staged, cache_dir / item.filename)
    return item.size, used_range


def _partition_cached_items(
    items: Sequence[DownloadItem],
    cache_dir: Path,
) -> tuple[list[DownloadItem], int, int]:
    pending: list[DownloadItem] = []
    cached_count = 0
    cached_bytes = 0
    for item in items:
        validate_safe_filename(item.filename)
        if verify_file_integrity(cache_dir / item.filename, item):
            cached_count += 1
            cached_bytes += item.size
        else:
            pending.append(item)
    return pending, cached_count, cached_bytes


def _create_staging_dir(cache_dir: Path) -> Path:
    cache_dir.mkdir(parents=True, exist_ok=True)
    staging_dir = cache_dir / f".myapt-staging-{os.getpid()}"
    staging_dir.mkdir(mode=0o700, exist_ok=True)
    os.chmod(staging_dir, 0o700)
    return staging_dir


def _run_parallel_batch(
    pending: Sequence[DownloadItem],
    staging_dir: Path,
    cache_dir: Path,
    ctx: _WorkerContext,
) -> tuple[int, int, int]:
    dl_bytes = 0
    range_used = 0
    workers = min(ctx.dl_cfg.workers, max(1, len(pending)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            pool.submit(_fetch_verify_and_promote, item, staging_dir, cache_dir, ctx)
            for item in pending
        ]
        for fut in as_completed(futures):
            size_written, used_r = fut.result()
            dl_bytes += size_written
            range_used += 1 if used_r else 0
    return len(pending), dl_bytes, range_used


def fetch_all(
    items: Sequence[DownloadItem],
    config: MyAptConfig,
    *,
    env: DownloadEnv | None = None,
) -> DownloadReport:
    """Download missing `.deb` items in parallel with same-FS staging and SHA-256 check."""
    started = time.monotonic()
    active_env = DownloadEnv() if env is None else env
    proxy_url = detect_active_proxy(config, active_env)
    proxy_used = bool(proxy_url)
    auth_hosts = detect_auth_conf_hosts(active_env)
    fallback = check_apt_native_fallback(items, auth_hosts)
    if fallback:
        return DownloadReport(
            download_engine="apt-native",
            proxy_used=proxy_used,
            duration_ms=int((time.monotonic() - started) * 1000),
            fallback_reason=fallback,
        )
    policy = NetPolicy(
        require_https=config.download.require_https,
        allow_private_lan=True,
        allow_loopback=active_env.allow_loopback,
    )
    for item in items:
        validate_url(item.url, policy, resolver=active_env.resolver)
    pending, cached_count, cached_bytes = _partition_cached_items(
        items, active_env.cache_dir
    )
    if not pending:
        return DownloadReport(
            download_engine="stdlib",
            cached_count=cached_count,
            cached_bytes=cached_bytes,
            proxy_used=proxy_used,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    http_opts = HttpRequestOptions(
        policy=policy,
        timeout_sec=config.download.http_timeout_sec,
        retries=config.download.retries,
        proxy_url=proxy_url,
        resolver=active_env.resolver,
        ssl_context=active_env.ssl_context,
        sleep_fn=active_env.sleep_fn,
    )
    ctx = _WorkerContext(config.download, http_opts, proxy_used=proxy_used)
    staging_dir = _create_staging_dir(active_env.cache_dir)
    try:
        dl_count, dl_bytes, range_used = _run_parallel_batch(
            pending, staging_dir, active_env.cache_dir, ctx
        )
    finally:
        shutil.rmtree(staging_dir, ignore_errors=True)
    return DownloadReport(
        download_engine="stdlib",
        downloaded_count=dl_count,
        cached_count=cached_count,
        download_bytes=dl_bytes,
        cached_bytes=cached_bytes,
        range_used_count=range_used,
        proxy_used=proxy_used,
        duration_ms=int((time.monotonic() - started) * 1000),
    )
