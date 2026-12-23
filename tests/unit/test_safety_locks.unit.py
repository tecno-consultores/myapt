# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for safety guardrails and read-only lock inspection (REQ-005, REQ-016..019)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from myapt.errors import ExitCode, MyAptError
from myapt.locks import build_lock_timeout_error, inspect_active_locks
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
    assert exc_ro.value.data["guardrail"] == "read_only"

    with pytest.raises(MyAptError) as exc_root:
        enforce_pre_mutation_guards(
            cfg,
            SafetyContext(command="install", euid=1000, dry_run=False),
            {},
        )
    assert exc_root.value.exit_code == ExitCode.GUARDRAIL_BLOCKED
    assert exc_root.value.data["guardrail"] == "root_required"
    assert "Run as root or via sudo" in exc_root.value.hints[0]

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

    for blocked_cmd in ("upgrade", "remove", "autoremove"):
        with pytest.raises(MyAptError) as exc_hg:
            enforce_pre_mutation_guards(
                cfg,
                SafetyContext(command=blocked_cmd, assume_yes=True, euid=0),
                {},
            )
        assert exc_hg.value.exit_code == ExitCode.GUARDRAIL_BLOCKED
        assert exc_hg.value.data["guardrail"] == "hostgrid_managed_host"
        assert "propose_patch_plan" in exc_hg.value.hints[0]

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
    assert exc_tty.value.data["guardrail"] == "non_tty_confirmation"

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

    enforce_plan_guards(
        plan_unexpected,
        cfg,
        SafetyContext(command="install", allow_removals=True),
    )

    plan_protected = PlanResult(
        operation="remove",
        to_remove=("openssh-server", "hostgrid-agent"),
    )
    with pytest.raises(MyAptError) as exc_prot:
        enforce_plan_guards(plan_protected, cfg, SafetyContext(command="remove"))
    assert exc_prot.value.exit_code == ExitCode.GUARDRAIL_BLOCKED
    assert exc_prot.value.data["guardrail"] == "protected_packages"
    assert exc_prot.value.data["protected_packages"] == [
        "hostgrid-agent",
        "openssh-server",
    ]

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
