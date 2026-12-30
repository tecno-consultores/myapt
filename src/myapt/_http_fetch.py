# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Hardened stdlib HTTP fetch, retry, HEAD probe, and bounded Range streaming helpers."""

from __future__ import annotations

import contextlib
import http.client
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from myapt import __version__
from myapt.errors import ExitCode, MyAptError, redact_secrets
from myapt.net_guard import DnsResolver, NetPolicy, build_safe_opener, validate_url

RETRYABLE_HTTP_CODES: frozenset[int] = frozenset({429, 502, 503, 504})
MAX_BACKOFF_SEC = 10.0
STREAM_CHUNK_BYTES = 65536
MAX_FETCH_BYTES = 2 * 1024 * 1024
_STREAM_TIMEOUT_MULTIPLIER = 20.0
_MIN_STREAM_TOTAL_TIMEOUT_SEC = 600.0
_USER_AGENT = f"myapt/{__version__} (Python-stdlib; Ops-11X)"


@dataclass(frozen=True)
class HttpRequestOptions:
    """Bounded HTTP request parameters."""

    policy: NetPolicy
    timeout_sec: int = 15
    retries: int = 3
    proxy_url: str = ""
    proxies: Mapping[str, str] | None = None
    resolver: DnsResolver | None = None
    ssl_context: ssl.SSLContext | None = None
    sleep_fn: Callable[[float], None] = time.sleep
    max_bytes: int | None = None
    expected_status: int | None = None


def _has_proxy_for_url(url: str, opts: HttpRequestOptions) -> bool:
    if opts.proxies is not None:
        scheme = urllib.parse.urlsplit(url).scheme.lower()
        return bool(opts.proxies.get(scheme))
    return bool(opts.proxy_url)


def _parse_retry_after(raw: str | None) -> float | None:
    if not raw:
        return None
    try:
        parsed = float(raw.strip())
    except ValueError:
        return None
    return min(MAX_BACKOFF_SEC, parsed) if parsed >= 0 else None


def _backoff_delay(attempt: int, retry_after: str | None = None) -> float:
    from_header = _parse_retry_after(retry_after)
    if from_header is not None:
        return from_header
    return min(MAX_BACKOFF_SEC, float(0.5 * (2**attempt)))


def _make_request(
    url: str,
    *,
    method: str = "GET",
    extra_headers: dict[str, str] | None = None,
) -> urllib.request.Request:
    headers = {"User-Agent": _USER_AGENT}
    if extra_headers:
        headers.update(extra_headers)
    return urllib.request.Request(  # noqa: S310
        url, headers=headers, method=method
    )


def _remaining_timeout(deadline: float, timeout_sec: int | float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0.0:
        raise TimeoutError(f"HTTP request exceeded total timeout of {timeout_sec}s")
    return remaining


def _check_deadline(deadline: float, timeout_sec: int | float) -> None:
    _remaining_timeout(deadline, timeout_sec)


def _extract_response_socket(resp: Any) -> Any:
    fp = getattr(resp, "fp", None)
    raw = getattr(fp, "raw", None)
    return getattr(raw, "_sock", None)


def _set_socket_timeout(resp: Any, timeout: float) -> None:
    sock = _extract_response_socket(resp)
    settimeout = getattr(sock, "settimeout", None)
    if callable(settimeout):
        settimeout(timeout)


def _stream_total_timeout(timeout_sec: int) -> float:
    return max(
        timeout_sec * _STREAM_TIMEOUT_MULTIPLIER,
        _MIN_STREAM_TOTAL_TIMEOUT_SEC,
    )


def _read_bounded_bytes(
    resp: Any,
    max_bytes: int,
    deadline: float,
    timeout_sec: int,
) -> bytes:
    chunks: list[bytes] = []
    total = 0
    read_fn = getattr(resp, "read1", resp.read)
    while True:
        remaining = _remaining_timeout(deadline, timeout_sec)
        _set_socket_timeout(resp, remaining)
        chunk = read_fn(min(STREAM_CHUNK_BYTES, max_bytes - total + 1))
        if not chunk:
            return b"".join(chunks)
        total += len(chunk)
        if total > max_bytes:
            raise MyAptError(
                ExitCode.NETWORK_INTEGRITY_ERROR,
                f"HTTP response exceeded maximum allowed size ({max_bytes} bytes).",
            )
        chunks.append(chunk)


def _open_once(
    req: urllib.request.Request,
    opts: HttpRequestOptions,
) -> tuple[int, dict[str, str], bytes]:
    deadline = time.monotonic() + opts.timeout_sec
    limit = MAX_FETCH_BYTES if opts.max_bytes is None else opts.max_bytes
    validate_url(
        req.full_url,
        opts.policy,
        resolver=opts.resolver,
        skip_dns_for_proxy=_has_proxy_for_url(req.full_url, opts),
    )
    opener = build_safe_opener(
        opts.policy,
        proxy_url=opts.proxies if opts.proxies is not None else opts.proxy_url,
        resolver=opts.resolver,
        ssl_context=opts.ssl_context,
    )
    with opener.open(req, timeout=opts.timeout_sec) as resp:  # nosec B310
        status = int(getattr(resp, "status", 200))
        headers = {k.lower(): v for k, v in resp.headers.items()}
        body = (
            b""
            if req.get_method() == "HEAD"
            else _read_bounded_bytes(resp, limit, deadline, opts.timeout_sec)
        )
        return status, headers, body


def _should_retry_http(code: int, attempt: int, max_retries: int) -> bool:
    return code in RETRYABLE_HTTP_CODES and attempt < max_retries


def _handle_fetch_http_error(
    exc: urllib.error.HTTPError,
    opts: HttpRequestOptions,
    attempt: int,
) -> tuple[int, dict[str, str], bytes] | None:
    raw_headers = exc.headers.items() if exc.headers else ()
    headers = {k.lower(): v for k, v in raw_headers}
    if _should_retry_http(exc.code, attempt, opts.retries):
        opts.sleep_fn(_backoff_delay(attempt, headers.get("retry-after")))
        return None
    return int(exc.code), headers, b""


def _close_http_error(exc: urllib.error.HTTPError) -> None:
    with contextlib.suppress(AttributeError, OSError):
        exc.close()


def _fetch_attempt(
    req: urllib.request.Request,
    opts: HttpRequestOptions,
    attempt: int,
) -> tuple[int, dict[str, str], bytes] | None:
    try:
        return _open_once(req, opts)
    except urllib.error.HTTPError as exc:
        try:
            return _handle_fetch_http_error(exc, opts, attempt)
        finally:
            _close_http_error(exc)
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        TimeoutError,
        OSError,
    ) as exc:
        if attempt < opts.retries:
            opts.sleep_fn(_backoff_delay(attempt))
            return None
        safe_url = redact_secrets(req.full_url)
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"HTTP request failed for {safe_url}: {exc}",
        ) from exc


def fetch_bytes(
    url: str,
    opts: HttpRequestOptions,
    *,
    method: str = "GET",
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """Execute validated HTTP(S) request with bounded retries and size limit."""
    for attempt in range(opts.retries + 1):
        req = _make_request(url, method=method, extra_headers=extra_headers)
        result = _fetch_attempt(req, opts, attempt)
        if result is not None:
            return result
    raise MyAptError(
        ExitCode.NETWORK_INTEGRITY_ERROR,
        f"Exhausted retries for {redact_secrets(url)}.",
    )


def _write_chunk_local(handle: Any, chunk: bytes, dest: Path) -> None:
    try:
        handle.write(chunk)
    except OSError as exc:
        raise MyAptError(
            ExitCode.GENERIC_ERROR,
            f"Local disk write failed for '{dest}': {exc}",
            hints=(
                "Free disk space or inspect permissions on the APT cache directory.",
            ),
        ) from exc


def _open_local_dest(dest: Path) -> Any:
    try:
        return dest.open("wb")
    except OSError as exc:
        raise MyAptError(
            ExitCode.GENERIC_ERROR,
            f"Unable to open local staging file '{dest}': {exc}",
            hints=(
                "Free disk space or inspect permissions on the APT cache directory.",
            ),
        ) from exc


@dataclass(frozen=True)
class _StreamLimits:
    max_bytes: int | None
    deadline: float
    idle_timeout_sec: int
    total_timeout_sec: float


def _stream_response_to_file(
    resp: Any,
    dest: Path,
    limits: _StreamLimits,
) -> int:
    total = 0
    read_fn = getattr(resp, "read1", resp.read)
    with _open_local_dest(dest) as handle:
        while True:
            remaining = _remaining_timeout(limits.deadline, limits.total_timeout_sec)
            _set_socket_timeout(resp, min(float(limits.idle_timeout_sec), remaining))
            chunk = read_fn(STREAM_CHUNK_BYTES)
            if not chunk:
                return total
            total += len(chunk)
            if limits.max_bytes is not None and total > limits.max_bytes:
                raise MyAptError(
                    ExitCode.NETWORK_INTEGRITY_ERROR,
                    f"Download exceeded expected size ({limits.max_bytes} bytes).",
                )
            _write_chunk_local(handle, chunk, dest)


def _stream_once(
    req: urllib.request.Request,
    dest: Path,
    opts: HttpRequestOptions,
) -> tuple[int, int, dict[str, str]]:
    total_timeout = _stream_total_timeout(opts.timeout_sec)
    deadline = time.monotonic() + total_timeout
    validate_url(
        req.full_url,
        opts.policy,
        resolver=opts.resolver,
        skip_dns_for_proxy=_has_proxy_for_url(req.full_url, opts),
    )
    opener = build_safe_opener(
        opts.policy,
        proxy_url=opts.proxies if opts.proxies is not None else opts.proxy_url,
        resolver=opts.resolver,
        ssl_context=opts.ssl_context,
    )
    with opener.open(req, timeout=opts.timeout_sec) as resp:  # nosec B310
        status = int(getattr(resp, "status", 200))
        headers = {k.lower(): v for k, v in resp.headers.items()}
        if opts.expected_status is not None and status != opts.expected_status:
            return status, 0, headers
        limits = _StreamLimits(
            opts.max_bytes, deadline, opts.timeout_sec, total_timeout
        )
        written = _stream_response_to_file(resp, dest, limits)
        return status, written, headers


def _handle_stream_http_error(
    exc: urllib.error.HTTPError,
    safe_url: str,
    opts: HttpRequestOptions,
    attempt: int,
) -> None:
    retry_after = exc.headers.get("Retry-After") if exc.headers else None
    if _should_retry_http(exc.code, attempt, opts.retries):
        opts.sleep_fn(_backoff_delay(attempt, retry_after))
        return
    raise MyAptError(
        ExitCode.NETWORK_INTEGRITY_ERROR,
        f"HTTP {exc.code} downloading {safe_url}.",
    ) from exc


def _handle_stream_net_error(
    exc: Exception,
    safe_url: str,
    opts: HttpRequestOptions,
    attempt: int,
) -> None:
    if attempt < opts.retries:
        opts.sleep_fn(_backoff_delay(attempt))
        return
    raise MyAptError(
        ExitCode.NETWORK_INTEGRITY_ERROR,
        f"Network error downloading {safe_url}: {exc}",
    ) from exc


def _stream_attempt(
    req: urllib.request.Request,
    dest: Path,
    opts: HttpRequestOptions,
    attempt: int,
) -> tuple[int, int, dict[str, str]] | None:
    safe_url = redact_secrets(req.full_url)
    try:
        return _stream_once(req, dest, opts)
    except MyAptError:
        dest.unlink(missing_ok=True)
        raise
    except urllib.error.HTTPError as exc:
        try:
            dest.unlink(missing_ok=True)
            _handle_stream_http_error(exc, safe_url, opts, attempt)
            return None
        finally:
            _close_http_error(exc)
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        TimeoutError,
        OSError,
    ) as exc:
        dest.unlink(missing_ok=True)
        _handle_stream_net_error(exc, safe_url, opts, attempt)
        return None


def stream_to_file_with_headers(
    url: str,
    dest: Path,
    opts: HttpRequestOptions,
    *,
    byte_range: tuple[int, int] | None = None,
) -> tuple[int, int, dict[str, str]]:
    """Stream HTTP(S) response into `dest` and return `(status, written, headers)`."""
    headers = (
        {"Range": f"bytes={byte_range[0]}-{byte_range[1]}"}
        if byte_range is not None
        else None
    )
    for attempt in range(opts.retries + 1):
        req = _make_request(url, method="GET", extra_headers=headers)
        result = _stream_attempt(req, dest, opts, attempt)
        if result is not None:
            return result
    raise MyAptError(
        ExitCode.NETWORK_INTEGRITY_ERROR,
        f"Exhausted retries downloading {redact_secrets(url)}.",
    )


def stream_to_file(
    url: str,
    dest: Path,
    opts: HttpRequestOptions,
    *,
    byte_range: tuple[int, int] | None = None,
) -> tuple[int, int]:
    """Stream an HTTP(S) GET (or Range GET) into `dest` with retries and size cap."""
    status, written, _ = stream_to_file_with_headers(
        url, dest, opts, byte_range=byte_range
    )
    return status, written


def with_max_bytes(
    opts: HttpRequestOptions, max_bytes: int | None
) -> HttpRequestOptions:
    """Return a copy of `opts` with updated `max_bytes` bound."""
    return replace(opts, max_bytes=max_bytes)


def _headers_confirm_range(headers: dict[str, str], expected_size: int) -> bool:
    if "bytes" not in headers.get("accept-ranges", "").lower():
        return False
    cl_raw = headers.get("content-length", "").strip()
    return (not cl_raw.isdigit()) or int(cl_raw) == expected_size


def probe_range_support(
    url: str,
    expected_size: int,
    opts: HttpRequestOptions,
) -> bool:
    """Issue a HEAD probe and return True iff server advertises byte Range support."""
    try:
        status, headers, _ = fetch_bytes(url, opts, method="HEAD")
    except MyAptError:
        return False
    return status == 200 and _headers_confirm_range(headers, expected_size)
