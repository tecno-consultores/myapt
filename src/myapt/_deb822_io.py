# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""DEB822 rendering and atomic `0644` keyring/sources filesystem helpers."""

from __future__ import annotations

import contextlib
import errno
import os
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path

from myapt.errors import ExitCode, MyAptError
from myapt.openpgp import extract_canonical_armor

_MAX_LOCAL_KEY_BYTES = 2 * 1024 * 1024
_KEYRING_DIR_MODE = 0o755


@dataclass(frozen=True)
class Deb822Spec:
    """Validated fields for rendering a single DEB822 `.sources` stanza."""

    uri: str
    suite: str
    components: tuple[str, ...]
    keyring_path: Path
    arch: str | None = None


def ensure_single_line_field(label: str, value: str) -> str:
    """Reject newlines or control characters before writing a DEB822 stanza field."""
    if any(ch in ("\r", "\n") or ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise MyAptError(
            ExitCode.USAGE_ERROR,
            f"Forbidden newline/control character in DEB822 field '{label}'.",
        )
    return value


def render_deb822(spec: Deb822Spec) -> str:
    """Render a signed HostGrid-compatible DEB822 `.sources` stanza (zero Trusted: yes)."""
    uri = ensure_single_line_field("URIs", spec.uri)
    suite = ensure_single_line_field("Suites", spec.suite)
    comps = ensure_single_line_field("Components", " ".join(spec.components))
    signed_by = ensure_single_line_field("Signed-By", str(spec.keyring_path))
    lines = [
        "Types: deb",
        f"URIs: {uri}",
        f"Suites: {suite}",
        f"Components: {comps}",
    ]
    if spec.arch:
        arch = ensure_single_line_field("Architectures", spec.arch)
        lines.append(f"Architectures: {arch}")
    lines.append(f"Signed-By: {signed_by}")
    return "\n".join(lines) + "\n"


def _ensure_parent_dir_0755(parent: Path) -> None:
    existed = parent.exists()
    parent.mkdir(parents=True, exist_ok=True)
    if not existed:
        os.chmod(parent, _KEYRING_DIR_MODE)


def stage_temp_bytes_0644(target: Path, content: bytes) -> Path:
    """Write raw `content` bytes atomically to a fsynced `0644` sibling temp file."""
    if target.is_symlink():
        raise MyAptError(
            ExitCode.USAGE_ERROR, f"Refusing to overwrite symlink path: {target}"
        )
    try:
        _ensure_parent_dir_0755(target.parent)
        fd, tmp_name = tempfile.mkstemp(prefix=".myapt-apt-", dir=str(target.parent))
    except OSError as exc:
        raise MyAptError(
            ExitCode.GENERIC_ERROR, f"Failed preparing '{target}': {exc}"
        ) from exc
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o644)
    except OSError as exc:
        tmp_path.unlink(missing_ok=True)
        raise MyAptError(
            ExitCode.GENERIC_ERROR, f"Failed writing '{target}': {exc}"
        ) from exc
    return tmp_path


def stage_temp_0644(target: Path, content: str) -> Path:
    """Write `content` atomically to a fsynced `0644` sibling temp file."""
    return stage_temp_bytes_0644(target, content.encode("utf-8"))


def _read_backup_bytes(path: Path) -> bytes | None:
    try:
        return path.read_bytes() if path.is_file() and not path.is_symlink() else None
    except OSError:
        return None


def _restore_or_unlink(target: Path, backup: bytes | None) -> None:
    if backup is None:
        with contextlib.suppress(OSError):
            target.unlink(missing_ok=True)
        return
    restored: Path | None = None
    try:
        restored = stage_temp_bytes_0644(target, backup)
        os.replace(restored, target)
    except (MyAptError, OSError):
        if restored is not None:
            with contextlib.suppress(OSError):
                restored.unlink(missing_ok=True)


def write_key_and_sources(
    keyring_path: Path,
    armored_key: str,
    sources_path: Path,
    deb822_text: str,
) -> None:
    """Stage both `.asc` and `.sources` files then promote with backup-preserving rollback."""
    canonical_key = extract_canonical_armor(armored_key)
    key_tmp = stage_temp_0644(keyring_path, canonical_key)
    try:
        src_tmp = stage_temp_0644(sources_path, deb822_text)
    except MyAptError:
        key_tmp.unlink(missing_ok=True)
        raise
    prev_key = _read_backup_bytes(keyring_path)
    key_replaced = False
    try:
        os.replace(key_tmp, keyring_path)
        key_replaced = True
        os.replace(src_tmp, sources_path)
    except OSError as exc:
        key_tmp.unlink(missing_ok=True)
        src_tmp.unlink(missing_ok=True)
        if key_replaced:
            _restore_or_unlink(keyring_path, prev_key)
        raise MyAptError(
            ExitCode.GENERIC_ERROR, f"Failed installing APT files: {exc}"
        ) from exc


def _open_regular_nofollow(key_file: Path) -> int:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        return os.open(key_file, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise MyAptError(
                ExitCode.USAGE_ERROR, f"Refusing symlink key file: {key_file}"
            ) from exc
        raise MyAptError(
            ExitCode.USAGE_ERROR, f"Unable to open key file '{key_file}': {exc}"
        ) from exc


def _assert_regular_fd(fd: int, key_file: Path) -> None:
    try:
        st = os.fstat(fd)
    except OSError as exc:
        os.close(fd)
        raise MyAptError(
            ExitCode.USAGE_ERROR, f"Unable to stat key file '{key_file}': {exc}"
        ) from exc
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise MyAptError(
            ExitCode.USAGE_ERROR,
            f"Key file must be a regular file: {key_file}",
        )


def _read_regular_fd(fd: int, key_file: Path) -> bytes:
    _assert_regular_fd(fd, key_file)
    try:
        with os.fdopen(fd, "rb") as handle:
            return handle.read(_MAX_LOCAL_KEY_BYTES + 1)
    except OSError as exc:
        raise MyAptError(
            ExitCode.USAGE_ERROR, f"Unable to read key file '{key_file}': {exc}"
        ) from exc


def read_local_key_nofollow(key_file: Path) -> str:
    """Read a local ASCII-armored key strictly with `O_NOFOLLOW | O_NONBLOCK` and size cap."""
    fd = _open_regular_nofollow(key_file)
    raw = _read_regular_fd(fd, key_file)
    if len(raw) > _MAX_LOCAL_KEY_BYTES:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Key file exceeds maximum size ({_MAX_LOCAL_KEY_BYTES} bytes): {key_file}",
        )
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Key file is not ASCII-armored UTF-8 text: {key_file}",
        ) from exc
