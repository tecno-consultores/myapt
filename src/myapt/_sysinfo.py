# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Shared read-only OS release and dpkg zstd detection helpers."""

from __future__ import annotations

import re
import subprocess  # nosec B404
from collections.abc import Callable, Sequence
from pathlib import Path

from myapt.models import AptCommandSpec

_DPKG_VER_RE = re.compile(r"version\s+(\d+)\.(\d+)\.(\d+)")
_MIN_ZSTD_DPKG = (1, 21, 18)

SysRunner = Callable[[AptCommandSpec], subprocess.CompletedProcess[str]]


def read_os_release_fields(path: Path) -> dict[str, str]:
    """Parse key=value entries from an os-release file."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    values: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line and not line.startswith("#"):
            key, val = line.split("=", 1)
            values[key.strip()] = val.strip().strip('"').strip("'")
    return values


def read_os_release(path: Path) -> tuple[str, str]:
    """Parse ID and VERSION_CODENAME from an os-release file."""
    values = read_os_release_fields(path)
    return values.get("ID", "unknown"), values.get("VERSION_CODENAME", "unknown")


def dpkg_version_supports_zstd(stdout: str) -> bool:
    """Return True if `dpkg --version` output is >= 1.21.18."""
    match = _DPKG_VER_RE.search(stdout)
    if not match:
        return False
    ver = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    return ver >= _MIN_ZSTD_DPKG


def _run_sys_cmd(
    runner: SysRunner,
    args: Sequence[str],
    env: dict[str, str],
) -> subprocess.CompletedProcess[str] | None:
    spec = AptCommandSpec(args=tuple(args), timeout_sec=10, env=env)
    try:
        return runner(spec)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None


def probe_dpkg_zstd(runner: SysRunner, env: dict[str, str]) -> bool:
    """Return True if local dpkg supports zstd compression."""
    ver_proc = _run_sys_cmd(runner, ["dpkg", "--version"], env)
    if ver_proc and ver_proc.returncode == 0:
        if dpkg_version_supports_zstd(ver_proc.stdout):
            return True
    help_proc = _run_sys_cmd(runner, ["dpkg-deb", "--help"], env)
    return bool(help_proc and "zstd" in help_proc.stdout.lower())
