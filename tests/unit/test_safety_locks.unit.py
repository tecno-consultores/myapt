# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for safety guardrails and read-only lock inspection (REQ-005, REQ-016..019)."""

from __future__ import annotations

import errno
import os
from pathlib import Path
from unittest.mock import patch

import pytest

from myapt.errors import ExitCode, MyAptError
from myapt.locks import (
    DEFAULT_LOCK_PATHS,
    build_lock_timeout_error,
    inspect_active_locks,
)
from myapt.models import (
    HostGridConfig,
    LockInfo,
    MyAptConfig,
    PlanResult,
    SafetyConfig,
    SafetyContext,
)
from myapt.safety import (
    enforce_plan_guards,
    enforce_pre_mutation_guards,
    is_hostgrid_enrolled,
    is_read_only_active,
    validate_package_spec,
    validate_package_specs,
)


@pytest.mark.parametrize(
    "valid",
    [
        "nginx",
        "ops-11x-target-host",
        "libstdc++6",
        "curl:amd64",
        "python3=3.12.3-0ubuntu2",
        "nginx/noble-security",
        "g++-13:arm64=13.2.0-23ubuntu4",
    ],
)
def test_req005_valid_debian_package_specs(valid: str) -> None:
    """REQ-005: Valid Debian package specifiers pass strict validation."""
    assert validate_package_spec(valid) == valid
    assert validate_package_specs([valid]) == (valid,)


@pytest.mark.parametrize(
    "invalid",
    [
        "",
        "-oAPT::Update::Pre-Invoke::=id",
        "--force-yes",
        "nginx; rm -rf /",
        "nginx\nid",
        "nginx\x00",
        "Nginx",
        "a",
        "pkg=1.0;id",
        "../evil",
    ],
)
def test_req005_reject_malicious_package_specs(invalid: str) -> None:
    """REQ-005: Flag injections, whitespace, control chars, and invalid names exit 2."""
    with pytest.raises(MyAptError) as exc_info:
        validate_package_spec(invalid)
    assert exc_info.value.exit_code == ExitCode.USAGE_ERROR


def test_req016_read_only_and_root_fail_fast() -> None:
    """REQ-016: MYAPT_READ_ONLY=1 and non-root euid fail fast with exit code 6."""
    cfg = MyAptConfig()
    assert is_read_only_active(cfg, {"MYAPT_READ_ONLY": "1"}) is True
    assert is_read_only_active(MyAptConfig(safety=SafetyConfig(read_only=True)), {})

    with pytest.raises(MyAptError) as exc_ro:
        enforce_pre_mutation_guards(
            cfg,
            SafetyContext(command="install", euid=0),
            {"MYAPT_READ_ONLY": "1"},
        )
    assert exc_ro.value.exit_code == ExitCode.GUARDRAIL_BLOCKED
    assert exc_ro.value.data == {"guardrail": "read_only", "command": "install"}
    assert exc_ro.value.message == "Command 'install' is blocked by read-only mode."
    assert exc_ro.value.hints == (
        "Unset MYAPT_READ_ONLY or set [safety].read_only = false.",
    )

    with pytest.raises(MyAptError) as exc_root:
        enforce_pre_mutation_guards(
            cfg,
            SafetyContext(command="install", euid=1000, dry_run=False),
            {},
        )
    assert exc_root.value.exit_code == ExitCode.GUARDRAIL_BLOCKED
    assert exc_root.value.data == {"guardrail": "root_required", "euid": 1000}
    assert (
        exc_root.value.message
        == "Command 'install' requires root privileges (euid=1000)."
    )
    assert exc_root.value.hints == ("Run as root or via sudo.",)

    # Dry-run bypasses root requirement while still respecting read-only
    enforce_pre_mutation_guards(
        cfg,
        SafetyContext(command="install", euid=1000, dry_run=True),
        {},
    )


def test_req018_hostgrid_day2_governance_guard(tmp_path: Path) -> None:
    """REQ-018: HostGrid agent.json blocks upgrade/remove/autoremove but allows install."""
    agent_json = tmp_path / "agent.json"
    agent_json.write_text('{"host_id":"node-1"}', encoding="utf-8")
    cfg = MyAptConfig(
        hostgrid=HostGridConfig(
            respect_governance=True,
            agent_config_path=str(agent_json),
        )
    )
    assert is_hostgrid_enrolled(cfg) is True

    for blocked_cmd in ("upgrade", "remove", "autoremove", "fix"):
        with pytest.raises(MyAptError) as exc_hg:
            enforce_pre_mutation_guards(
                cfg,
                SafetyContext(command=blocked_cmd, assume_yes=True, euid=0),
                {},
            )
        assert exc_hg.value.exit_code == ExitCode.GUARDRAIL_BLOCKED
        assert exc_hg.value.data == {
            "guardrail": "hostgrid_managed_host",
            "agent_config": str(agent_json),
        }
        assert (
            exc_hg.value.message
            == "Host is enrolled in HostGrid Day-2 governance; direct live upgrades and removals are blocked by OPS-DEPLOY-GATE-01."
        )
        assert exc_hg.value.hints == (
            "Create a governed PatchPlan via hostgrid-mcp (propose_patch_plan), or re-run with --allow-managed-host after explicit human authorization.",
        )

    # Explicit override permits managed-host mutation
    enforce_pre_mutation_guards(
        cfg,
        SafetyContext(command="upgrade", allow_managed_host=True, euid=0),
        {},
    )
    # install remains permitted on HostGrid-enrolled hosts
    enforce_pre_mutation_guards(
        cfg,
        SafetyContext(command="install", euid=0),
        {},
    )


def test_req018_hostgrid_enrolled_real_eacces_fail_closed(tmp_path: Path) -> None:
    """REQ-018: Real chmod 0o000 directory hits os.stat EACCES and fails closed."""
    if os.geteuid() == 0:
        pytest.skip("Root ignores chmod 0o000 directory permissions")
    locked_dir = tmp_path / "hostgrid-locked"
    locked_dir.mkdir(mode=0o700)
    locked_agent = locked_dir / "agent.json"
    locked_agent.write_text('{"host_id":"node-1"}', encoding="utf-8")
    cfg = MyAptConfig(
        hostgrid=HostGridConfig(
            respect_governance=True,
            agent_config_path=str(locked_agent),
        )
    )
    locked_dir.chmod(0o000)
    try:
        assert is_hostgrid_enrolled(cfg) is True
        with pytest.raises(MyAptError) as exc_hg:
            enforce_pre_mutation_guards(
                cfg,
                SafetyContext(command="upgrade", euid=0),
                {},
            )
        assert exc_hg.value.exit_code == ExitCode.GUARDRAIL_BLOCKED
        assert exc_hg.value.data["guardrail"] == "hostgrid_managed_host"
    finally:
        locked_dir.chmod(0o700)


def test_req018_hostgrid_enrolled_stat_error_branches(tmp_path: Path) -> None:
    """REQ-018: is_hostgrid_enrolled handles ENOENT, ENOTDIR, EACCES, and OSError."""
    missing_cfg = MyAptConfig(
        hostgrid=HostGridConfig(agent_config_path=str(tmp_path / "missing.json"))
    )
    assert is_hostgrid_enrolled(missing_cfg) is False

    regular_file = tmp_path / "not-a-dir"
    regular_file.write_text("x", encoding="utf-8")
    not_dir_cfg = MyAptConfig(
        hostgrid=HostGridConfig(agent_config_path=str(regular_file / "agent.json"))
    )
    assert is_hostgrid_enrolled(not_dir_cfg) is False

    with patch("os.stat", side_effect=PermissionError(errno.EACCES, "denied")):
        assert is_hostgrid_enrolled(missing_cfg) is True
    with patch("os.stat", side_effect=OSError(errno.EIO, "io-err")):
        assert is_hostgrid_enrolled(missing_cfg) is False


def test_req017_non_tty_removals_and_protected_packages() -> None:
    """REQ-017: Non-TTY remove/autoremove, unexpected removals, and protected pkgs exit 6."""
    cfg = MyAptConfig()
    with pytest.raises(MyAptError) as exc_tty:
        enforce_pre_mutation_guards(
            cfg,
            SafetyContext(command="remove", is_tty=False, assume_yes=False, euid=0),
            {},
        )
    assert exc_tty.value.exit_code == ExitCode.GUARDRAIL_BLOCKED
    assert exc_tty.value.data == {
        "guardrail": "non_tty_confirmation",
        "command": "remove",
    }
    assert (
        exc_tty.value.message
        == "Non-interactive 'remove' requires explicit --yes confirmation."
    )
    assert exc_tty.value.hints == (
        "Re-run 'myapt remove --yes' only after explicit user authorization.",
    )

    enforce_pre_mutation_guards(
        cfg,
        SafetyContext(command="remove", is_tty=False, assume_yes=True, euid=0),
        {},
    )

    plan_unexpected = PlanResult(
        operation="install",
        to_install=("new-pkg",),
        to_remove=("gitlab-runner",),
    )
    with pytest.raises(MyAptError) as exc_unexp:
        enforce_plan_guards(plan_unexpected, cfg, SafetyContext(command="install"))
    assert exc_unexp.value.exit_code == ExitCode.GUARDRAIL_BLOCKED
    assert exc_unexp.value.data["guardrail"] == "unexpected_removals"
    assert exc_unexp.value.data["to_remove"] == ["gitlab-runner"]

    # Test TTY bypass, config allow_removals, upgrade unexpected removals, and HostGrid respect_governance=False
    enforce_pre_mutation_guards(
        cfg,
        SafetyContext(command="autoremove", is_tty=True, assume_yes=False, euid=0),
        {},
    )
    enforce_pre_mutation_guards(
        MyAptConfig(
            hostgrid=HostGridConfig(
                respect_governance=False, agent_config_path="/nonexistent"
            )
        ),
        SafetyContext(command="upgrade", euid=0),
        {},
    )
    enforce_plan_guards(
        plan_unexpected,
        MyAptConfig(safety=SafetyConfig(allow_removals=True)),
        SafetyContext(command="upgrade"),
    )
    with pytest.raises(MyAptError) as exc_upg_rm:
        enforce_plan_guards(plan_unexpected, cfg, SafetyContext(command="upgrade"))
    assert exc_upg_rm.value.exit_code == ExitCode.GUARDRAIL_BLOCKED
    assert exc_upg_rm.value.data["guardrail"] == "unexpected_removals"
    assert "gitlab-runner" in exc_upg_rm.value.message

    plan_protected = PlanResult(
        operation="remove",
        to_remove=("openssh-server", "hostgrid-agent"),
    )
    with pytest.raises(MyAptError) as exc_prot:
        enforce_plan_guards(plan_protected, cfg, SafetyContext(command="remove"))
    assert exc_prot.value.exit_code == ExitCode.GUARDRAIL_BLOCKED
    assert exc_prot.value.data == {
        "guardrail": "protected_packages",
        "protected_packages": ["hostgrid-agent", "openssh-server"],
        "to_remove": ["openssh-server", "hostgrid-agent"],
    }
    assert (
        exc_prot.value.message
        == "Operation would remove protected package(s): hostgrid-agent, openssh-server"
    )
    assert exc_prot.value.hints == (
        "Inspect impact with 'myapt plan ... --json', or pass --allow-protected only after explicit human authorization.",
    )

    # H-03 & BUG-05: fix unexpected removals blocked and long removal list bounded
    many_rm = PlanResult(
        operation="install", to_remove=tuple(f"pkg-{i}" for i in range(25))
    )
    with pytest.raises(MyAptError) as exc_fix_rm:
        enforce_plan_guards(many_rm, cfg, SafetyContext(command="fix"))
    assert exc_fix_rm.value.exit_code == ExitCode.GUARDRAIL_BLOCKED
    assert "(+15 more)" in exc_fix_rm.value.message

    enforce_plan_guards(
        plan_protected,
        cfg,
        SafetyContext(command="remove", allow_protected=True),
    )


def test_req019_read_only_proc_lock_inspection(tmp_path: Path) -> None:
    """REQ-019: Inspects /proc/locks read-only to report PID and process name."""
    lock_file = tmp_path / "lock-frontend"
    lock_file.write_text("", encoding="utf-8")
    st = os.stat(lock_file)
    maj = f"{os.major(st.st_dev):02x}"
    minor = f"{os.minor(st.st_dev):02x}"

    proc_root = tmp_path / "proc"
    (proc_root / "4242").mkdir(parents=True)
    (proc_root / "4242" / "comm").write_text("unattended-upgr\n", encoding="utf-8")
    (proc_root / "locks").write_text(
        "\n".join(
            [
                f"1: POSIX  ADVISORY  WRITE 4242 {maj}:{minor}:{st.st_ino} 0 EOF",
                f"2: -> POSIX ADVISORY WRITE 9999 {maj}:{minor}:{st.st_ino} 0 EOF",
                f"3: POSIX  ADVISORY  READ  1111 {maj}:{minor}:{st.st_ino} 0 EOF",
                "4: BADLINE",
                "5: POSIX ADVISORY WRITE notanint 00:01:2 0 EOF",
            ]
        ),
        encoding="utf-8",
    )

    missing_lock = tmp_path / "missing-lock"
    locks = inspect_active_locks([lock_file, missing_lock], proc_root=proc_root)
    assert len(locks) == 1
    assert locks[0] == LockInfo(
        path=str(lock_file),
        pid=4242,
        process="unattended-upgr",
    )
    assert lock_file.exists()

    err = build_lock_timeout_error(locks, timeout_sec=60)
    assert err.exit_code == ExitCode.GENERIC_ERROR
    assert "4242" in err.message
    assert "unattended-upgr" in err.message
    assert err.data["active_locks"][0]["pid"] == 4242

    # Missing /proc/locks returns empty safely
    assert inspect_active_locks([lock_file], proc_root=tmp_path / "no-proc") == []
    # Missing comm falls back to None
    (proc_root / "4242" / "comm").unlink()
    assert inspect_active_locks([lock_file], proc_root=proc_root)[0].process is None
    assert DEFAULT_LOCK_PATHS == (
        Path("/var/lib/dpkg/lock-frontend"),
        Path("/var/lib/dpkg/lock"),
        Path("/var/lib/apt/lists/lock"),
        Path("/var/cache/apt/archives/lock"),
    )


def test_req017_protected_packages_multiarch_matching() -> None:
    """REQ-017: Protected package matching catches Multi-Arch names like libc6:amd64."""
    cfg = MyAptConfig()
    plan = PlanResult(
        operation="remove",
        to_remove=("libc6:amd64", "libc6:i386", "curl"),
    )
    with pytest.raises(MyAptError) as exc_ma:
        enforce_plan_guards(plan, cfg, SafetyContext(command="remove"))
    assert exc_ma.value.exit_code == ExitCode.GUARDRAIL_BLOCKED
    assert exc_ma.value.data["guardrail"] == "protected_packages"
    assert exc_ma.value.data["protected_packages"] == ["libc6:amd64", "libc6:i386"]

    arch_cfg = MyAptConfig(safety=SafetyConfig(protected_packages=("libfoo:i386",)))
    enforce_plan_guards(
        PlanResult(operation="remove", to_remove=("libfoo:amd64",)),
        arch_cfg,
        SafetyContext(command="remove"),
    )
    with pytest.raises(MyAptError) as exc_exact:
        enforce_plan_guards(
            PlanResult(operation="remove", to_remove=("libfoo:i386",)),
            arch_cfg,
            SafetyContext(command="remove"),
        )
    assert exc_exact.value.exit_code == ExitCode.GUARDRAIL_BLOCKED
    assert exc_exact.value.data["protected_packages"] == ["libfoo:i386"]


@pytest.mark.parametrize(
    "target_path",
    [
        "/etc/myapt/config.toml",
        "//etc/myapt/config.toml",
        str(Path("/", "tmp", "..", "etc", "myapt", "config.toml")),
        "/etc",
        None,
    ],
)
def test_req016_init_etc_paths_require_root(target_path: str | None) -> None:
    """REQ-016: Non-root init targeting /etc via canonical or traversal paths exits 6."""
    cfg = MyAptConfig()
    with pytest.raises(MyAptError) as exc_info:
        enforce_pre_mutation_guards(
            cfg,
            SafetyContext(command="init", euid=1000, target_path=target_path),
            {},
        )
    assert exc_info.value.exit_code == ExitCode.GUARDRAIL_BLOCKED
    assert exc_info.value.data["guardrail"] == "root_required"


def test_req016_init_target_path_symlink_cwd_and_safe_user_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-016: init catches symlinks/relative paths into /etc while allowing user paths."""
    cfg = MyAptConfig()

    # Symlink into /etc requires root
    etc_link = tmp_path / "etc-link"
    etc_link.symlink_to("/etc")
    with pytest.raises(MyAptError) as exc_sym:
        enforce_pre_mutation_guards(
            cfg,
            SafetyContext(
                command="init",
                euid=1000,
                target_path=str(etc_link / "myapt" / "config.toml"),
            ),
            {},
        )
    assert exc_sym.value.exit_code == ExitCode.GUARDRAIL_BLOCKED
    assert exc_sym.value.data["guardrail"] == "root_required"

    # Relative path and literal tilde path when cwd=/etc require root (no expanduser)
    monkeypatch.chdir("/etc")
    with pytest.raises(MyAptError) as exc_rel:
        enforce_pre_mutation_guards(
            cfg,
            SafetyContext(command="init", euid=1000, target_path="myapt/config.toml"),
            {},
        )
    assert exc_rel.value.exit_code == ExitCode.GUARDRAIL_BLOCKED
    assert exc_rel.value.data["guardrail"] == "root_required"

    with pytest.raises(MyAptError) as exc_tilde:
        enforce_pre_mutation_guards(
            cfg,
            SafetyContext(command="init", euid=1000, target_path="~/config.toml"),
            {},
        )
    assert exc_tilde.value.exit_code == ExitCode.GUARDRAIL_BLOCKED
    assert exc_tilde.value.data["guardrail"] == "root_required"

    # Normalized /etc path still requires root even when realpath points outside /etc
    monkeypatch.setattr(
        "os.path.realpath", lambda _p: str(tmp_path / "outside-etc.toml")
    )
    with pytest.raises(MyAptError) as exc_norm:
        enforce_pre_mutation_guards(
            cfg,
            SafetyContext(
                command="init", euid=1000, target_path="/etc/myapt/config.toml"
            ),
            {},
        )
    assert exc_norm.value.exit_code == ExitCode.GUARDRAIL_BLOCKED
    monkeypatch.undo()

    # Non-init command still requires root even with user target_path
    with pytest.raises(MyAptError) as exc_non_init:
        enforce_pre_mutation_guards(
            cfg,
            SafetyContext(
                command="update",
                euid=1000,
                target_path=str(tmp_path / "config.toml"),
            ),
            {},
        )
    assert exc_non_init.value.exit_code == ExitCode.GUARDRAIL_BLOCKED

    # Safe user paths outside /etc succeed without root
    enforce_pre_mutation_guards(
        cfg,
        SafetyContext(
            command="init",
            euid=1000,
            target_path=str(tmp_path / "myapt" / "config.toml"),
        ),
        {},
    )
    enforce_pre_mutation_guards(
        cfg,
        SafetyContext(
            command="init",
            euid=1000,
            target_path="/etc2/myapt/config.toml",
        ),
        {},
    )
