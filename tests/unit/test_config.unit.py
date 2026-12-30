# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for secure TOML configuration loader and writer (REQ-002)."""

from __future__ import annotations

from pathlib import Path

import pytest

from myapt.config import (
    default_config,
    load_config,
    parse_config_toml,
    render_default_toml,
    resolve_config_path,
    write_default_config,
)
from myapt.errors import ExitCode, MyAptError


def test_req002_default_config_and_canonical_toml_roundtrip() -> None:
    """REQ-002: Canonical rendered TOML parses back to exact default values."""
    rendered = render_default_toml()
    parsed = parse_config_toml(rendered, source_path="/etc/myapt/config.toml")
    defaults = default_config()
    assert parsed.defaults == defaults.defaults
    assert parsed.download == defaults.download
    assert parsed.ppa == defaults.ppa
    assert parsed.safety == defaults.safety
    assert parsed.hostgrid == defaults.hostgrid
    assert parsed.logging == defaults.logging
    assert parsed.source_path == "/etc/myapt/config.toml"

    repo_cfg = Path("config/config.toml").read_text(encoding="utf-8")
    assert parse_config_toml(repo_cfg).download.workers == 6


def test_req002_load_valid_explicit_and_user_fallback(tmp_path: Path) -> None:
    """REQ-002: Explicit path, MYAPT_CONFIG, system path, and non-root fallback work."""
    cfg_file = tmp_path / "custom.toml"
    cfg_file.write_text(
        "[download]\nworkers = 4\nrequire_https = true\nproxy = 'http://10.0.0.5:3142'\n",
        encoding="utf-8",
    )
    cfg_file.chmod(0o644)

    loaded = load_config(str(cfg_file), env={})
    assert loaded.download.workers == 4
    assert loaded.download.require_https is True
    assert loaded.download.proxy == "http://10.0.0.5:3142"

    loaded_env = load_config(env={"MYAPT_CONFIG": str(cfg_file)})
    assert loaded_env.download.workers == 4

    user_dir = tmp_path / "home" / ".config" / "myapt"
    user_dir.mkdir(parents=True)
    user_cfg = user_dir / "config.toml"
    user_cfg.write_text("[defaults]\nmax_bytes = 2048\n", encoding="utf-8")
    user_cfg.chmod(0o600)

    missing_sys = tmp_path / "no-etc-config.toml"
    loaded_user = load_config(
        env={"HOME": str(tmp_path / "home")},
        system_path=missing_sys,
        euid=1000,
    )
    assert loaded_user.defaults.max_bytes == 2048

    root_path, required = resolve_config_path(
        env={"HOME": str(tmp_path / "home")},
        system_path=missing_sys,
        euid=0,
    )
    assert root_path is None
    assert required is False
    assert (
        load_config(
            env={"HOME": str(tmp_path / "home")},
            system_path=missing_sys,
            euid=0,
        ).defaults.max_bytes
        == 4096
    )

    # Root (euid=0) rejects non-root-owned config; non-root euid=1000 loads system_path
    with pytest.raises(MyAptError) as exc_owner:
        load_config(env={}, system_path=cfg_file, euid=0)
    assert exc_owner.value.exit_code == ExitCode.USAGE_ERROR
    assert "non-root-owned" in exc_owner.value.message.lower()

    sys_loaded = load_config(env={}, system_path=cfg_file, euid=1000)
    assert sys_loaded.download.workers == 4

    # Exact byte-for-byte parity between repository config/config.toml and render_default_toml()
    assert (
        Path("config/config.toml").read_text(encoding="utf-8") == render_default_toml()
    )


def test_req002_reject_symlink_world_writable_dir_and_bad_utf8(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-002: Reject symlinks (O_NOFOLLOW), world-writable files, dirs, and bad UTF-8."""
    real_file = tmp_path / "real.toml"
    real_file.write_text("[defaults]\nmax_bytes = 4096\n", encoding="utf-8")
    real_file.chmod(0o644)
    link_file = tmp_path / "link.toml"
    link_file.symlink_to(real_file)

    with pytest.raises(MyAptError) as exc_link:
        load_config(str(link_file), env={})
    assert exc_link.value.exit_code == ExitCode.USAGE_ERROR
    assert "symlink" in exc_link.value.message.lower()

    ww_file = tmp_path / "world.toml"
    ww_file.write_text("[defaults]\nmax_bytes = 4096\n", encoding="utf-8")
    ww_file.chmod(0o666)
    with pytest.raises(MyAptError) as exc_ww:
        load_config(str(ww_file), env={})
    assert exc_ww.value.exit_code == ExitCode.USAGE_ERROR
    assert "world-writable" in exc_ww.value.message.lower()

    with pytest.raises(MyAptError) as exc_dir:
        load_config(str(tmp_path), env={})
    assert exc_dir.value.exit_code == ExitCode.USAGE_ERROR

    bad_utf8 = tmp_path / "bad.toml"
    bad_utf8.write_bytes(b"\xff\xfe\x00")
    bad_utf8.chmod(0o644)
    with pytest.raises(MyAptError) as exc_utf:
        load_config(str(bad_utf8), env={})
    assert exc_utf.value.exit_code == ExitCode.USAGE_ERROR

    with pytest.raises(MyAptError) as exc_missing:
        load_config(str(tmp_path / "missing.toml"), env={})
    assert exc_missing.value.exit_code == ExitCode.USAGE_ERROR

    # Real FIFO does not hang (O_NONBLOCK) and is rejected as non-regular file.
    # Assert O_NONBLOCK/O_NOFOLLOW before delegating to real os.open so missing
    # O_NONBLOCK fails immediately instead of hanging in kernel space.
    import os
    from typing import Any

    orig_open = os.open
    seen_flags: list[int] = []

    def _guard_open(p: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        seen_flags.append(flags)
        assert flags & os.O_NONBLOCK, "O_NONBLOCK required to avoid FIFO hang"
        assert flags & os.O_NOFOLLOW, "O_NOFOLLOW required to reject symlinks"
        return orig_open(p, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", _guard_open)
    fifo_path = tmp_path / "pipe.toml"
    os.mkfifo(fifo_path)
    with pytest.raises(MyAptError) as exc_fifo:
        load_config(str(fifo_path), env={})
    assert exc_fifo.value.exit_code == ExitCode.USAGE_ERROR
    assert seen_flags
    monkeypatch.undo()

    # Oversized config (>1 MiB) is rejected
    big_cfg = tmp_path / "huge.toml"
    big_cfg.write_text("# " + ("x" * 1_050_000) + "\n", encoding="utf-8")
    big_cfg.chmod(0o644)
    with pytest.raises(MyAptError) as exc_big:
        load_config(str(big_cfg), env={})
    assert exc_big.value.exit_code == ExitCode.USAGE_ERROR

    # Root owner/group-writable security checks via fstat mock
    from myapt.config import _check_file_stat_security

    root_ok = os.stat_result((0o100644, 1, 1, 1, 0, 0, 10, 0, 0, 0))
    _check_file_stat_security(root_ok, real_file, 0)
    root_gw = os.stat_result((0o100664, 1, 1, 1, 0, 0, 10, 0, 0, 0))
    with pytest.raises(MyAptError) as exc_gw:
        _check_file_stat_security(root_gw, real_file, 0)
    assert exc_gw.value.exit_code == ExitCode.USAGE_ERROR


@pytest.mark.parametrize(
    "toml_text",
    [
        "broken = [",
        "[unknown_section]\nfoo = 1\n",
        "defaults = 'not-a-table'\n",
        "[defaults]\nunknown_key = 1\n",
        "[defaults]\nupdate_timeout_sec = 0\n",
        "[defaults]\nupdate_timeout_sec = 121\n",
        "[defaults]\napt_timeout_sec = 0\n",
        "[defaults]\napt_timeout_sec = 7201\n",
        "[defaults]\nlock_timeout_sec = -1\n",
        "[defaults]\nlock_timeout_sec = 3601\n",
        "[defaults]\nmax_bytes = 255\n",
        "[defaults]\nmax_bytes = 1048577\n",
        "[download]\nworkers = true\n",
        "[download]\nworkers = 0\n",
        "[download]\nworkers = 17\n",
        "[download]\nmax_connections_per_host = 0\n",
        "[download]\nmax_connections_per_host = 17\n",
        "[download]\nppa_connections_per_host = 0\n",
        "[download]\nppa_connections_per_host = 9\n",
        "[download]\nrange_min_bytes = 65535\n",
        "[download]\nrange_chunks = 0\n",
        "[download]\nrange_chunks = 9\n",
        "[download]\nhttp_timeout_sec = 0\n",
        "[download]\nhttp_timeout_sec = 301\n",
        "[download]\nretries = -1\n",
        "[download]\nretries = 11\n",
        "[logging]\nmax_log_files = 0\n",
        "[logging]\nmax_log_files = 1001\n",
        "[logging]\nmax_file_bytes = 1023\n",
        "[defaults]\nno_recommends = 'yes'\n",
        "[hostgrid]\nagent_config_path = 123\n",
        "[hostgrid]\nagent_config_path = '   '\n",
        "[hostgrid]\nagent_config_path = 'relative/agent.json'\n",
        "[logging]\ndir = 'relative/logs'\n",
        "[safety]\nprotected_packages = 'apt'\n",
        "[safety]\nprotected_packages = ['']\n",
        "[safety]\nprotected_packages = ['INVALID_PKG!']\n",
        "[ppa]\nnon_ubuntu_suite_order = []\n",
        "[ppa]\nnon_ubuntu_suite_order = ['BAD SUITE!']\n",
    ],
)
def test_req002_strict_toml_validation_errors(toml_text: str) -> None:
    """REQ-002: Invalid syntax, unknown keys/sections, wrong types, and bad ranges exit 2."""
    with pytest.raises(MyAptError) as exc_info:
        parse_config_toml(toml_text)
    assert exc_info.value.exit_code == ExitCode.USAGE_ERROR


def test_req002_exact_valid_bounds() -> None:
    """REQ-002: Exact inclusive min/max bounds parse cleanly."""
    low = parse_config_toml(
        "[defaults]\nupdate_timeout_sec=1\napt_timeout_sec=1\nlock_timeout_sec=0\nmax_bytes=256\n"
        "[download]\nworkers=1\nmax_connections_per_host=1\nppa_connections_per_host=1\n"
        "range_min_bytes=65536\nrange_chunks=1\nhttp_timeout_sec=1\nretries=0\n"
        "[logging]\nmax_log_files=1\nmax_file_bytes=1024\n"
    )
    assert low.defaults.lock_timeout_sec == 0
    assert low.defaults.max_bytes == 256
    assert low.download.workers == 1
    assert low.download.retries == 0
    assert low.logging.max_file_bytes == 1024

    high = parse_config_toml(
        "[defaults]\nupdate_timeout_sec=120\napt_timeout_sec=7200\nlock_timeout_sec=3600\nmax_bytes=1048576\n"
        "[download]\nworkers=16\nmax_connections_per_host=16\nppa_connections_per_host=8\n"
        "range_min_bytes=1073741824\nrange_chunks=8\nhttp_timeout_sec=300\nretries=10\n"
        "[logging]\nmax_log_files=1000\nmax_file_bytes=104857600\n"
    )
    assert high.defaults.update_timeout_sec == 120
    assert high.defaults.apt_timeout_sec == 7200
    assert high.download.workers == 16
    assert high.download.range_chunks == 8
    assert high.logging.max_log_files == 1000


def test_req002_write_default_config_atomic_and_guards(tmp_path: Path) -> None:
    """REQ-002: write_default_config writes 0644 atomically and respects force/symlink."""
    target = tmp_path / "etc" / "config.toml"
    written = write_default_config(target)
    assert written == target
    assert (target.stat().st_mode & 0o777) == 0o644

    with pytest.raises(MyAptError) as exc_exists:
        write_default_config(target, force=False)
    assert exc_exists.value.exit_code == ExitCode.PARTIAL_OR_MISSING

    assert write_default_config(target, force=True) == target

    symlink_target = tmp_path / "sym.toml"
    symlink_target.symlink_to(target)
    with pytest.raises(MyAptError) as exc_sym:
        write_default_config(symlink_target, force=True)
    assert exc_sym.value.exit_code == ExitCode.USAGE_ERROR


def test_req002_reject_dangling_symlinks_at_system_and_user_paths(
    tmp_path: Path,
) -> None:
    """REQ-002: Dangling symlinks at system_path or user config fail closed with exit 2."""
    dangling_sys = tmp_path / "dangling-system.toml"
    dangling_sys.symlink_to(tmp_path / "nonexistent-system-target.toml")
    with pytest.raises(MyAptError) as exc_sys:
        load_config(env={}, system_path=dangling_sys, euid=1000)
    assert exc_sys.value.exit_code == ExitCode.USAGE_ERROR
    assert "symlink" in exc_sys.value.message.lower()

    fake_home = tmp_path / "home-dangling"
    user_cfg_dir = fake_home / ".config" / "myapt"
    user_cfg_dir.mkdir(parents=True)
    dangling_user = user_cfg_dir / "config.toml"
    dangling_user.symlink_to(tmp_path / "nonexistent-user-target.toml")
    with pytest.raises(MyAptError) as exc_user:
        load_config(
            env={"HOME": str(fake_home)},
            system_path=tmp_path / "missing-system.toml",
            euid=1000,
        )
    assert exc_user.value.exit_code == ExitCode.USAGE_ERROR
    assert "symlink" in exc_user.value.message.lower()


def test_req002_proxy_validation_multiarch_protected_and_missing_home_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-002: Validate [download].proxy, accept pkg:arch in protected_packages, survive missing HOME."""
    from myapt.config import parse_config_toml

    parsed = parse_config_toml(
        '[download]\nproxy = "http://10.0.0.5:3142"\n'
        '[safety]\nprotected_packages = ["libc6:amd64", "openssh-server"]\n'
    )
    assert parsed.download.proxy == "http://10.0.0.5:3142"
    assert parsed.safety.protected_packages == ("libc6:amd64", "openssh-server")

    for bad_proxy in ("not-a-url", "http://169.254.169.254:80", "ftp://10.0.0.1:21"):
        with pytest.raises(MyAptError) as exc_bad:
            parse_config_toml(f'[download]\nproxy = "{bad_proxy}"\n')
        assert exc_bad.value.exit_code == ExitCode.USAGE_ERROR

    def _raise_no_home() -> Path:
        raise RuntimeError("Could not determine home directory.")

    monkeypatch.setattr(Path, "home", _raise_no_home)
    monkeypatch.delenv("HOME", raising=False)
    cfg = load_config(system_path=tmp_path / "absent.toml", euid=1000)
    assert cfg.source_path is None
