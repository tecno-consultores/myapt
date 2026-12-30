# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""HTTP Range multi-segment downloader and transparent single-stream fallback (REQ-007)."""

from __future__ import annotations

import os
import shutil
import threading
from collections.abc import Callable, Sequence
from concurrent.futures import Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Protocol

from myapt._http_fetch import (
    STREAM_CHUNK_BYTES,
    HttpRequestOptions,
    stream_to_file_with_headers,
)
from myapt.errors import ExitCode, MyAptError
from myapt.models import DownloadConfig, DownloadItem


class RangeWorkerPort(Protocol):
    """Minimal worker context contract required by HTTP Range chunking."""

    dl_cfg: DownloadConfig

    def host_semaphore(self, url: str) -> threading.BoundedSemaphore: ...

    def opts_for(
        self, url: str, *, max_bytes: int | None = None
    ) -> HttpRequestOptions: ...

    def with_max_bytes(self, max_bytes: int) -> RangeWorkerPort: ...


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


def content_range_matches(
    headers: dict[str, str],
    byte_range: tuple[int, int],
    total_size: int,
) -> bool:
    """Return True iff `Content-Range` matches the exact requested byte range."""
    cr = headers.get("content-range", "").strip()
    expected = f"bytes {byte_range[0]}-{byte_range[1]}/{total_size}"
    return cr.lower() == expected.lower()


def _assemble_parts(parts: Sequence[Path], dest: Path) -> None:
    try:
        with dest.open("wb") as out_handle:
            for part in parts:
                with part.open("rb") as in_handle:
                    shutil.copyfileobj(in_handle, out_handle, length=STREAM_CHUNK_BYTES)
                part.unlink(missing_ok=True)
    except OSError as exc:
        dest.unlink(missing_ok=True)
        raise MyAptError(
            ExitCode.GENERIC_ERROR,
            f"Failed assembling staged artifact '{dest.name}': {exc}",
        ) from exc


def _range_length(byte_range: tuple[int, int]) -> int:
    return byte_range[1] - byte_range[0] + 1


def _is_valid_range_chunk(
    status: int,
    length_ok: bool,
    headers: dict[str, str],
    chunk_spec: tuple[tuple[int, int], int],
) -> bool:
    brange, total_size = chunk_spec
    return (
        status == 206
        and length_ok
        and content_range_matches(headers, brange, total_size)
    )


@dataclass(frozen=True)
class _RangeChunkJob:
    url: str
    part_path: Path
    byte_range: tuple[int, int]
    require_206: bool = False


def _download_range_chunk(
    job: _RangeChunkJob,
    ctx: RangeWorkerPort,
) -> tuple[int, Path, dict[str, str], bool]:
    opts = ctx.opts_for(job.url)
    if job.require_206:
        opts = replace(opts, expected_status=206)
    sem = ctx.host_semaphore(job.url)
    try:
        with sem:
            status, written, headers = stream_to_file_with_headers(
                job.url, job.part_path, opts, byte_range=job.byte_range
            )
    except MyAptError as exc:
        if "HTTP 416" in exc.message:
            return 416, job.part_path, {}, False
        raise
    length_ok = written == _range_length(job.byte_range)
    return status, job.part_path, headers, length_ok


def _cleanup_parts(parts: Sequence[Path]) -> None:
    for part in parts:
        part.unlink(missing_ok=True)


def _build_part_paths(staged_path: Path, count: int) -> list[Path]:
    return [
        staged_path.with_name(f"{staged_path.name}.part{i}")
        for i in range(1, count + 1)
    ]


def _cancel_and_cleanup_parts(
    futures: Sequence[Future[tuple[int, Path, dict[str, str], bool]]],
    all_parts: Sequence[Path],
) -> None:
    for fut in futures:
        fut.cancel()
    wait(futures)
    _cleanup_parts(all_parts)


def _collect_range_parts(
    jobs: Sequence[
        tuple[tuple[int, int], Future[tuple[int, Path, dict[str, str], bool]]]
    ],
    total_size: int,
) -> list[Path] | None:
    parts: list[Path] = []
    for brange, fut in jobs:
        st, ppath, headers, length_ok = fut.result()
        if not _is_valid_range_chunk(st, length_ok, headers, (brange, total_size)):
            return None
        parts.append(ppath)
    return parts


def _download_remaining_ranges(
    item: DownloadItem,
    staged_path: Path,
    rest: Sequence[tuple[int, int]],
    ctx: RangeWorkerPort,
) -> list[Path] | None:
    part_paths = _build_part_paths(staged_path, len(rest))
    with ThreadPoolExecutor(max_workers=max(1, len(rest))) as pool:
        futs = [
            pool.submit(
                _download_range_chunk,
                _RangeChunkJob(item.url, ppath, brange, require_206=True),
                ctx.with_max_bytes(_range_length(brange)),
            )
            for brange, ppath in zip(rest, part_paths, strict=True)
        ]
        try:
            parts = _collect_range_parts(list(zip(rest, futs, strict=True)), item.size)
        except BaseException:
            _cancel_and_cleanup_parts(futs, part_paths)
            raise
        if parts is None:
            _cancel_and_cleanup_parts(futs, part_paths)
            return None
        return parts


def download_with_ranges(
    item: DownloadItem,
    staged_path: Path,
    ctx: RangeWorkerPort,
    fallback_single: Callable[[DownloadItem, Path, RangeWorkerPort], None],
) -> bool:
    """Download `item` via HTTP Range chunks or degrade cleanly to `fallback_single`."""
    bounded_ctx = ctx.with_max_bytes(item.size)
    ranges = compute_byte_ranges(item.size, bounded_ctx.dl_cfg.range_chunks)
    first_part = staged_path.with_name(f"{staged_path.name}.part0")
    st0, _, h0, len_ok0 = _download_range_chunk(
        _RangeChunkJob(item.url, first_part, ranges[0]), bounded_ctx
    )
    if st0 == 200:
        os.replace(first_part, staged_path)
        return False
    valid_first = _is_valid_range_chunk(st0, len_ok0, h0, (ranges[0], item.size))
    rest_parts = (
        _download_remaining_ranges(item, staged_path, ranges[1:], bounded_ctx)
        if valid_first
        else None
    )
    if rest_parts is None:
        first_part.unlink(missing_ok=True)
        fallback_single(item, staged_path, bounded_ctx)
        return False
    _assemble_parts([first_part, *rest_parts], staged_path)
    return True
