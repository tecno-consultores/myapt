# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Hardened stdlib HTTP fetch, retry, HEAD probe, and Range streaming helpers."""

from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from myapt.errors import ExitCode, MyAptError, redact_secrets
from myapt.net_guard import DnsResolver, NetPolicy, build_safe_opener, validate_url

RETRYABLE_HTTP_CODES: frozenset[int] = frozenset({429, 502, 503, 504})
MAX_BACKOFF_SEC = 10.0
STREAM_CHUNK_BYTES = 65536
_USER_AGENT = "myapt/0.1.0 (Python-stdlib; Ops-11X)"


@dataclass(frozen=True)
class HttpRequestOptions:
    """Bounded HTTP request parameters."""

    policy: NetPolicy
    timeout_sec: int = 15
    retries: int = 3
    proxy_url: str = ""
    resolver: DnsResolver | None = None
    ssl_context: ssl.SSLContext | None = None
    sleep_fn: Callable[[float], None] = time.sleep


def _backoff_delay(attempt: int) -> float:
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


def _open_once(
    req: urllib.request.Request,
    opts: HttpRequestOptions,
) -> tuple[int, dict[str, str], bytes]:
    validate_url(req.full_url, opts.policy, resolver=opts.resolver)
    opener = build_safe_opener(
        opts.policy,
        proxy_url=opts.proxy_url,
        resolver=opts.resolver,
        ssl_context=opts.ssl_context,
    )
    with opener.open(req, timeout=opts.timeout_sec) as resp:  # nosec B310
        status = int(getattr(resp, "status", 200))
        headers = {k.lower(): v for k, v in resp.headers.items()}
        body = b"" if req.get_method() == "HEAD" else resp.read()
        return status, headers, body


def _should_retry_http(code: int, attempt: int, max_retries: int) -> bool:
    return code in RETRYABLE_HTTP_CODES and attempt < max_retries


def _handle_fetch_http_error(
    exc: urllib.error.HTTPError,
    opts: HttpRequestOptions,
    attempt: int,
) -> tuple[int, dict[str, str], bytes] | None:
    if _should_retry_http(exc.code, attempt, opts.retries):
        opts.sleep_fn(_backoff_delay(attempt))
        return None
    return int(exc.code), {k.lower(): v for k, v in exc.headers.items()}, b""


def _fetch_attempt(
    req: urllib.request.Request,
    opts: HttpRequestOptions,
    attempt: int,
) -> tuple[int, dict[str, str], bytes] | None:
    try:
        return _open_once(req, opts)
    except urllib.error.HTTPError as exc:
        return _handle_fetch_http_error(exc, opts, attempt)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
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
    """Execute validated HTTP(S) request with bounded retries on 429/502/503/504."""
    req = _make_request(url, method=method, extra_headers=extra_headers)
    for attempt in range(opts.retries + 1):
        result = _fetch_attempt(req, opts, attempt)
        if result is not None:
            return result
    raise MyAptError(
        ExitCode.NETWORK_INTEGRITY_ERROR,
        f"Exhausted retries for {redact_secrets(url)}.",
    )


def _stream_response_to_file(resp: Any, dest: Path) -> int:
    total = 0
    with dest.open("wb") as handle:
        while True:
            chunk = resp.read(STREAM_CHUNK_BYTES)
            if not chunk:
                break
            handle.write(chunk)
            total += len(chunk)
    return total


def _stream_once(
    req: urllib.request.Request,
    dest: Path,
    opts: HttpRequestOptions,
) -> tuple[int, int]:
    validate_url(req.full_url, opts.policy, resolver=opts.resolver)
    opener = build_safe_opener(
        opts.policy,
        proxy_url=opts.proxy_url,
        resolver=opts.resolver,
        ssl_context=opts.ssl_context,
    )
    with opener.open(req, timeout=opts.timeout_sec) as resp:  # nosec B310
        status = int(getattr(resp, "status", 200))
        written = _stream_response_to_file(resp, dest)
        return status, written


def _stream_attempt(
    req: urllib.request.Request,
    dest: Path,
    opts: HttpRequestOptions,
    attempt: int,
) -> tuple[int, int] | None:
    safe_url = redact_secrets(req.full_url)
    try:
        return _stream_once(req, dest, opts)
    except urllib.error.HTTPError as exc:
        dest.unlink(missing_ok=True)
        if _should_retry_http(exc.code, attempt, opts.retries):
            opts.sleep_fn(_backoff_delay(attempt))
            return None
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"HTTP {exc.code} downloading {safe_url}.",
        ) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        dest.unlink(missing_ok=True)
        if attempt < opts.retries:
            opts.sleep_fn(_backoff_delay(attempt))
            return None
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Network error downloading {safe_url}: {exc}",
        ) from exc


def stream_to_file(
    url: str,
    dest: Path,
    opts: HttpRequestOptions,
    *,
    byte_range: tuple[int, int] | None = None,
) -> tuple[int, int]:
    """Stream an HTTP(S) GET (or Range GET) directly into `dest` with retries."""
    headers = (
        {"Range": f"bytes={byte_range[0]}-{byte_range[1]}"}
        if byte_range is not None
        else None
    )
    req = _make_request(url, method="GET", extra_headers=headers)
    for attempt in range(opts.retries + 1):
        result = _stream_attempt(req, dest, opts, attempt)
        if result is not None:
            return result
    raise MyAptError(
        ExitCode.NETWORK_INTEGRITY_ERROR,
        f"Exhausted retries downloading {redact_secrets(url)}.",
    )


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
