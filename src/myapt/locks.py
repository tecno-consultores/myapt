# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Read-only APT/dpkg lock holder inspection via `/proc` (zero kills, zero unlinks)."""

from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path

from myapt.errors import ExitCode, MyAptError
from myapt.models import LockInfo

DEFAULT_LOCK_PATHS: tuple[Path, ...] = (
    Path("/var/lib/dpkg/lock-frontend"),
    Path("/var/lib/dpkg/lock"),
    Path("/var/lib/apt/lists/lock"),
    Path("/var/cache/apt/archives/lock"),
)
DEFAULT_PROC_ROOT = Path("/proc")


def _parse_proc_lock_line(line: str) -> tuple[tuple[int, int, int], int] | None:
    parts = line.split()
    if len(parts) < 6 or parts[1] == "->":
        return None
    if parts[3] != "WRITE":
        return None
    try:
        pid = int(parts[4])
        maj_s, min_s, ino_s = parts[5].split(":")
        key = (int(maj_s, 16), int(min_s, 16), int(ino_s, 10))
    except ValueError:
        return None
    return key, pid


def _read_proc_locks(proc_root: Path) -> dict[tuple[int, int, int], int]:
    locks_file = proc_root / "locks"
    try:
        content = locks_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    mapping: dict[tuple[int, int, int], int] = {}
    for line in content.splitlines():
        parsed = _parse_proc_lock_line(line)
        if parsed is not None:
            key, pid = parsed
            mapping[key] = pid
    return mapping


def _read_process_name(proc_root: Path, pid: int) -> str | None:
    comm_path = proc_root / str(pid) / "comm"
    try:
        name = comm_path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None
    return name or None


def _file_dev_ino(path: Path) -> tuple[int, int, int] | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino)


def inspect_active_locks(
    lock_paths: Sequence[Path] = DEFAULT_LOCK_PATHS,
    *,
    proc_root: Path = DEFAULT_PROC_ROOT,
) -> list[LockInfo]:
    """Return active write-lock holders for APT/dpkg lock files strictly read-only."""
    proc_locks = _read_proc_locks(proc_root)
    if not proc_locks:
        return []
    active: list[LockInfo] = []
    for path in lock_paths:
        dev_ino = _file_dev_ino(path)
        if dev_ino is None or dev_ino not in proc_locks:
            continue
        pid = proc_locks[dev_ino]
        active.append(
            LockInfo(
                path=str(path),
                pid=pid,
                process=_read_process_name(proc_root, pid),
            )
        )
    return active


def build_lock_timeout_error(
    locks: Sequence[LockInfo],
    timeout_sec: int,
) -> MyAptError:
    """Build structured exit-1 error describing lock holders without mutating state."""
    holders = ", ".join(
        f"{item.path} (pid={item.pid}, process={item.process or 'unknown'})"
        for item in locks
    )
    detail = holders or "unknown holder"
    return MyAptError(
        ExitCode.GENERIC_ERROR,
        f"APT/dpkg lock timed out after {timeout_sec}s; active holder(s): {detail}",
        data={
            "lock_timeout_sec": timeout_sec,
            "active_locks": [item.to_dict() for item in locks],
        },
        hints=(
            "Wait for the active package manager process to finish and retry.",
            "Never delete /var/lib/dpkg/lock* files or SIGKILL dpkg manually.",
        ),
    )
