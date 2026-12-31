# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Secure TOML configuration loader and writer (`O_NOFOLLOW`, perm/owner checks, strict schema)."""

from __future__ import annotations

import errno
import os
import re
import stat
import tempfile
import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from myapt._apt_conf import validate_apt_proxy
from myapt.errors import ExitCode, MyAptError
from myapt.models import (
    DEFAULT_PPA_SUITE_ORDER,
    DEFAULT_PROTECTED_PACKAGES,
    DefaultsConfig,
    DownloadConfig,
    HostGridConfig,
    LoggingConfig,
    MyAptConfig,
    PpaConfig,
    SafetyConfig,
)

DEFAULT_SYSTEM_CONFIG = Path("/etc/myapt/config.toml")
_MAX_CONFIG_BYTES = 1_048_576
_SUITE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}\Z")
_PKG_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]+(?::[a-z0-9-]+)?\Z")
_ALLOWED_SECTIONS = frozenset(
    {"defaults", "download", "ppa", "safety", "hostgrid", "logging"}
)
_SECTION_KEYS: dict[str, frozenset[str]] = {
    "defaults": frozenset(
        {
            "update_timeout_sec",
            "apt_timeout_sec",
            "lock_timeout_sec",
            "max_bytes",
            "no_recommends",
        }
    ),
    "download": frozenset(
        {
            "workers",
            "max_connections_per_host",
            "ppa_connections_per_host",
            "range_min_bytes",
            "range_chunks",
            "http_timeout_sec",
            "retries",
            "require_https",
            "proxy",
        }
    ),
    "ppa": frozenset({"non_ubuntu_suite_order"}),
    "safety": frozenset({"read_only", "allow_removals", "protected_packages"}),
    "hostgrid": frozenset({"respect_governance", "agent_config_path"}),
    "logging": frozenset({"dir", "max_log_files", "max_file_bytes"}),
}


def default_config() -> MyAptConfig:
    """Return built-in default configuration."""
    return MyAptConfig()


def _config_error(message: str, hint: str = "") -> MyAptError:
    hints = (hint,) if hint else ()
    return MyAptError(ExitCode.USAGE_ERROR, message, hints=hints)


def _ensure_section_table(raw: dict[str, Any], name: str) -> dict[str, Any]:
    val = raw.get(name, {})
    if not isinstance(val, dict):
        raise _config_error(f"Config section [{name}] must be a TOML table.")
    unknown = sorted(set(val) - _SECTION_KEYS[name])
    if unknown:
        raise _config_error(
            f"Unknown key(s) in [{name}]: {', '.join(unknown)}",
            hint="Remove unknown keys or run 'myapt init --force' to reset the config.",
        )
    return val


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _expect_int(
    table: dict[str, Any],
    key: str,
    default: int,
    bounds: tuple[int, int],
) -> int:
    if key not in table:
        return default
    val = table[key]
    if not _is_strict_int(val):
        raise _config_error(f"Config key '{key}' must be an integer.")
    low, high = bounds
    if not (low <= val <= high):
        raise _config_error(f"Config key '{key}' must be between {low} and {high}.")
    return int(val)


def _expect_bool(table: dict[str, Any], key: str, default: bool) -> bool:
    if key not in table:
        return default
    val = table[key]
    if not isinstance(val, bool):
        raise _config_error(f"Config key '{key}' must be a boolean.")
    return val


def _expect_str(
    table: dict[str, Any],
    key: str,
    default: str,
    *,
    allow_empty: bool = False,
) -> str:
    if key not in table:
        return default
    val = table[key]
    if not isinstance(val, str):
        raise _config_error(f"Config key '{key}' must be a string.")
    if not allow_empty and not val.strip():
        raise _config_error(f"Config key '{key}' must not be empty.")
    return val


def _expect_abs_path(table: dict[str, Any], key: str, default: str) -> str:
    val = _expect_str(table, key, default)
    if not Path(val).is_absolute():
        raise _config_error(f"Config key '{key}' must be an absolute path: {val!r}")
    return val


def _validate_nonempty_str(item: Any, key: str) -> str:
    if not isinstance(item, str) or not item.strip():
        raise _config_error(f"Config key '{key}' must contain non-empty strings.")
    return item.strip()


def _expect_str_list(
    table: dict[str, Any],
    key: str,
    default: tuple[str, ...],
) -> tuple[str, ...]:
    if key not in table:
        return default
    val = table[key]
    if not isinstance(val, list):
        raise _config_error(f"Config key '{key}' must be a list of strings.")
    return tuple(_validate_nonempty_str(item, key) for item in val)


def _parse_defaults(raw: dict[str, Any]) -> DefaultsConfig:
    sec = _ensure_section_table(raw, "defaults")
    d = DefaultsConfig()
    return DefaultsConfig(
        update_timeout_sec=_expect_int(
            sec, "update_timeout_sec", d.update_timeout_sec, (1, 120)
        ),
        apt_timeout_sec=_expect_int(
            sec, "apt_timeout_sec", d.apt_timeout_sec, (1, 7200)
        ),
        lock_timeout_sec=_expect_int(
            sec, "lock_timeout_sec", d.lock_timeout_sec, (0, 3600)
        ),
        max_bytes=_expect_int(sec, "max_bytes", d.max_bytes, (256, 1048576)),
        no_recommends=_expect_bool(sec, "no_recommends", d.no_recommends),
    )


def _validate_config_proxy(raw_proxy: str) -> str:
    if not raw_proxy.strip():
        return raw_proxy
    try:
        validate_apt_proxy(raw_proxy)
    except MyAptError as exc:
        raise _config_error(f"Invalid [download].proxy: {exc.message}") from exc
    return raw_proxy


def _parse_download(raw: dict[str, Any]) -> DownloadConfig:
    sec = _ensure_section_table(raw, "download")
    d = DownloadConfig()
    return DownloadConfig(
        workers=_expect_int(sec, "workers", d.workers, (1, 16)),
        max_connections_per_host=_expect_int(
            sec, "max_connections_per_host", d.max_connections_per_host, (1, 16)
        ),
        ppa_connections_per_host=_expect_int(
            sec, "ppa_connections_per_host", d.ppa_connections_per_host, (1, 8)
        ),
        range_min_bytes=_expect_int(
            sec, "range_min_bytes", d.range_min_bytes, (65536, 1073741824)
        ),
        range_chunks=_expect_int(sec, "range_chunks", d.range_chunks, (1, 8)),
        http_timeout_sec=_expect_int(
            sec, "http_timeout_sec", d.http_timeout_sec, (1, 300)
        ),
        retries=_expect_int(sec, "retries", d.retries, (0, 10)),
        require_https=_expect_bool(sec, "require_https", d.require_https),
        proxy=_validate_config_proxy(
            _expect_str(sec, "proxy", d.proxy, allow_empty=True)
        ),
    )


def _parse_ppa(raw: dict[str, Any]) -> PpaConfig:
    sec = _ensure_section_table(raw, "ppa")
    suites = _expect_str_list(sec, "non_ubuntu_suite_order", DEFAULT_PPA_SUITE_ORDER)
    if not suites:
        raise _config_error("Config key 'non_ubuntu_suite_order' must not be empty.")
    for suite in suites:
        if not _SUITE_RE.fullmatch(suite):
            raise _config_error(f"Invalid suite codename in [ppa]: {suite!r}")
    return PpaConfig(non_ubuntu_suite_order=suites)


def _validate_protected_packages(pkgs: tuple[str, ...]) -> tuple[str, ...]:
    for pkg in pkgs:
        if not _PKG_NAME_RE.fullmatch(pkg):
            raise _config_error(
                f"Invalid Debian package name in [safety].protected_packages: {pkg!r}"
            )
    return pkgs


def _parse_safety(raw: dict[str, Any]) -> SafetyConfig:
    sec = _ensure_section_table(raw, "safety")
    d = SafetyConfig()
    pkgs = _expect_str_list(sec, "protected_packages", DEFAULT_PROTECTED_PACKAGES)
    return SafetyConfig(
        read_only=_expect_bool(sec, "read_only", d.read_only),
        allow_removals=_expect_bool(sec, "allow_removals", d.allow_removals),
        protected_packages=_validate_protected_packages(pkgs),
    )


def _parse_hostgrid(raw: dict[str, Any]) -> HostGridConfig:
    sec = _ensure_section_table(raw, "hostgrid")
    d = HostGridConfig()
    return HostGridConfig(
        respect_governance=_expect_bool(
            sec, "respect_governance", d.respect_governance
        ),
        agent_config_path=_expect_abs_path(
            sec, "agent_config_path", d.agent_config_path
        ),
    )


def _parse_logging(raw: dict[str, Any]) -> LoggingConfig:
    sec = _ensure_section_table(raw, "logging")
    d = LoggingConfig()
    return LoggingConfig(
        dir=_expect_abs_path(sec, "dir", d.dir),
        max_log_files=_expect_int(sec, "max_log_files", d.max_log_files, (1, 1000)),
        max_file_bytes=_expect_int(
            sec, "max_file_bytes", d.max_file_bytes, (1024, 104857600)
        ),
    )


def _check_root_owner_and_group(st: os.stat_result, path: Path, uid: int) -> None:
    if uid != 0:
        return
    if st.st_uid != 0 or (st.st_mode & 0o020):
        raise _config_error(
            f"Refusing non-root-owned or group-writable config when running as root: {path}",
            hint=f"Fix ownership/permissions with: chown root:root {path} && chmod 0644 {path}",
        )


def _check_file_stat_security(st: os.stat_result, path: Path, uid: int) -> None:
    if not stat.S_ISREG(st.st_mode):
        raise _config_error(f"Config path is not a regular file: {path}")
    if st.st_mode & 0o002:
        mode_str = oct(st.st_mode & 0o777)
        raise _config_error(
            f"Refusing world-writable config file ({mode_str}): {path}",
            hint=f"Fix permissions with: chmod 0644 {path}",
        )
    _check_root_owner_and_group(st, path, uid)


def _open_secure_file(path: Path, *, euid: int | None = None) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise _config_error(
                f"Refusing to load symlink config file: {path}",
                hint="Replace the symlink with a regular file owned by root (0644).",
            ) from exc
        raise _config_error(f"Unable to open config file '{path}': {exc}") from exc
    uid = os.geteuid() if euid is None else euid
    return _read_verified_fd(fd, path, uid)


def _read_verified_fd(fd: int, path: Path, uid: int) -> str:
    try:
        _check_file_stat_security(os.fstat(fd), path, uid)
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            raw = handle.read(_MAX_CONFIG_BYTES + 1)
        if len(raw) > _MAX_CONFIG_BYTES:
            raise _config_error(
                f"Config file exceeds maximum size ({_MAX_CONFIG_BYTES} bytes): {path}"
            )
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _config_error(f"Config file is not valid UTF-8: {path}") from exc
    finally:
        if fd >= 0:
            os.close(fd)


def parse_config_toml(content: str, source_path: str | None = None) -> MyAptConfig:
    """Parse and strictly validate TOML configuration text."""
    try:
        raw = tomllib.loads(content)
    except tomllib.TOMLDecodeError as exc:
        raise _config_error(f"Invalid TOML syntax in config: {exc}") from exc
    unknown_sections = sorted(set(raw) - _ALLOWED_SECTIONS)
    if unknown_sections:
        raise _config_error(
            f"Unknown config section(s): {', '.join(unknown_sections)}",
            hint="Allowed sections: defaults, download, ppa, safety, hostgrid, logging.",
        )
    return MyAptConfig(
        defaults=_parse_defaults(raw),
        download=_parse_download(raw),
        ppa=_parse_ppa(raw),
        safety=_parse_safety(raw),
        hostgrid=_parse_hostgrid(raw),
        logging=_parse_logging(raw),
        source_path=source_path,
    )


def _path_present(path: Path) -> bool:
    try:
        os.lstat(path)
    except OSError:
        return False
    return True


def _safe_home_dir(
    active_env: Mapping[str, str],
    *,
    allow_passwd_fallback: bool,
) -> str | None:
    env_home = active_env.get("HOME", "").strip()
    if env_home:
        return env_home
    if not allow_passwd_fallback:
        return None
    try:
        return str(Path.home())
    except (RuntimeError, KeyError):
        return None


def _resolve_user_fallback(
    active_env: Mapping[str, str],
    euid: int | None,
    *,
    allow_passwd_fallback: bool = True,
) -> Path | None:
    uid = os.geteuid() if euid is None else euid
    if uid == 0:
        return None
    home = _safe_home_dir(active_env, allow_passwd_fallback=allow_passwd_fallback)
    if not home:
        return None
    user_cfg = Path(home) / ".config" / "myapt" / "config.toml"
    return user_cfg if _path_present(user_cfg) else None


def resolve_explicit_config_path(
    cli_path: str | None,
    active_env: Mapping[str, str],
) -> Path | None:
    """Resolve explicit config path from CLI `--config` or `MYAPT_CONFIG` env var."""
    explicit = cli_path or active_env.get("MYAPT_CONFIG", "").strip()
    return Path(explicit) if explicit else None


def resolve_config_path(
    cli_path: str | None = None,
    *,
    env: Mapping[str, str] | None = None,
    system_path: Path = DEFAULT_SYSTEM_CONFIG,
    euid: int | None = None,
) -> tuple[Path | None, bool]:
    """Resolve candidate config path and whether existence is mandatory."""
    active_env = os.environ if env is None else env
    explicit = resolve_explicit_config_path(cli_path, active_env)
    if explicit is not None:
        return explicit, True
    if _path_present(system_path):
        return system_path, True
    fallback = _resolve_user_fallback(
        active_env, euid, allow_passwd_fallback=(env is None)
    )
    return (fallback, True) if fallback is not None else (None, False)


def load_config(
    cli_path: str | None = None,
    *,
    env: Mapping[str, str] | None = None,
    system_path: Path = DEFAULT_SYSTEM_CONFIG,
    euid: int | None = None,
) -> MyAptConfig:
    """Resolve, securely open, and strictly validate `myapt` configuration."""
    path, _ = resolve_config_path(
        cli_path,
        env=env,
        system_path=system_path,
        euid=euid,
    )
    if path is None:
        return default_config()
    content = _open_secure_file(path, euid=euid)
    return parse_config_toml(content, source_path=str(path))


def render_default_toml() -> str:
    """Render canonical default `/etc/myapt/config.toml` content."""
    protected = ",\n".join(f'  "{pkg}"' for pkg in DEFAULT_PROTECTED_PACKAGES)
    suites = ", ".join(f'"{suite}"' for suite in DEFAULT_PPA_SUITE_ORDER)
    return (
        "# Default configuration for myapt (/etc/myapt/config.toml)\n\n"
        "[defaults]\n"
        "update_timeout_sec = 120\n"
        "apt_timeout_sec = 600\n"
        "lock_timeout_sec = 60\n"
        "max_bytes = 4096\n"
        "no_recommends = false\n\n"
        "[download]\n"
        "workers = 6\n"
        "max_connections_per_host = 4\n"
        "ppa_connections_per_host = 2\n"
        "range_min_bytes = 2097152\n"
        "range_chunks = 4\n"
        "http_timeout_sec = 30\n"
        "retries = 3\n"
        "require_https = false\n"
        'proxy = ""\n\n'
        "[ppa]\n"
        f"non_ubuntu_suite_order = [{suites}]\n\n"
        "[safety]\n"
        "read_only = false\n"
        "allow_removals = false\n"
        "protected_packages = [\n"
        f"{protected},\n"
        "]\n\n"
        "[hostgrid]\n"
        "respect_governance = true\n"
        'agent_config_path = "/etc/hostgrid/agent.json"\n\n'
        "[logging]\n"
        'dir = "/var/log/myapt"\n'
        "max_log_files = 50\n"
        "max_file_bytes = 5242880\n"
    )


def _write_atomic_config_file(target: Path) -> None:
    tmp_path: Path | None = None
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".myapt-cfg-", dir=str(target.parent))
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(render_default_toml())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, target)
    except OSError as exc:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise MyAptError(
            ExitCode.GENERIC_ERROR, f"Failed to write config file '{target}': {exc}"
        ) from exc


def write_default_config(target: Path, *, force: bool = False) -> Path:
    """Atomically write default `config.toml` (`0644`) without following symlinks."""
    if target.is_symlink():
        raise _config_error(f"Refusing to overwrite symlink config path: {target}")
    if target.is_dir():
        raise _config_error(f"Refusing to overwrite directory config path: {target}")
    if target.exists() and not force:
        raise MyAptError(
            ExitCode.PARTIAL_OR_MISSING,
            f"Config file already exists: {target}",
            hints=("Pass --force to overwrite the existing configuration file.",),
        )
    _write_atomic_config_file(target)
    return target
