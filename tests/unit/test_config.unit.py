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

    sys_loaded = load_config(env={}, system_path=cfg_file, euid=0)
    assert sys_loaded.download.workers == 4


def test_req002_reject_symlink_world_writable_dir_and_bad_utf8(tmp_path: Path) -> None:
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


@pytest.mark.parametrize(
    "toml_text",
    [
        "broken = [",
        "[unknown_section]\nfoo = 1\n",
        "defaults = 'not-a-table'\n",
        "[defaults]\nunknown_key = 1\n",
        "[download]\nworkers = true\n",
        "[download]\nworkers = 99\n",
        "[defaults]\nno_recommends = 'yes'\n",
        "[hostgrid]\nagent_config_path = 123\n",
        "[hostgrid]\nagent_config_path = '   '\n",
        "[safety]\nprotected_packages = 'apt'\n",
        "[safety]\nprotected_packages = ['']\n",
        "[ppa]\nnon_ubuntu_suite_order = []\n",
        "[ppa]\nnon_ubuntu_suite_order = ['BAD SUITE!']\n",
    ],
)
def test_req002_strict_toml_validation_errors(toml_text: str) -> None:
    """REQ-002: Invalid syntax, unknown keys/sections, wrong types, and bad ranges exit 2."""
    with pytest.raises(MyAptError) as exc_info:
        parse_config_toml(toml_text)
    assert exc_info.value.exit_code == ExitCode.USAGE_ERROR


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
