# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for non-interactive APT runner, 0640 log rotation, and Fail-Verbose extractor (REQ-004, REQ-014, REQ-019, REQ-022)."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from myapt.apt_runner import (
    AptExecCall,
    RunnerEnv,
    detect_reboot_required,
    detect_services_to_restart,
    execute_apt,
    extract_diagnostics,
    raise_on_apt_failure,
    write_rotated_log,
)
from myapt.errors import ExitCode, MyAptError
from myapt.models import AptCommandSpec, LoggingConfig, MyAptConfig


def test_req022_rotated_log_0640_redaction_and_pruning(tmp_path: Path) -> None:
    """REQ-022: Logs are 0640, redact proxy credentials, cap size, and rotate <= max_log_files."""
    log_dir = tmp_path / "logs"
    cfg = LoggingConfig(dir=str(log_dir), max_log_files=3, max_file_bytes=200)
    paths: list[Path] = []
    for idx in range(5):
        body = f"run={idx} proxy=http://user:dummy-secret-99999@10.0.0.5:3142 " + (
            "X" * 300
        )
        written = Path(write_rotated_log("install", body, cfg))
        paths.append(written)
    remaining = sorted(log_dir.glob("*.log"))
    assert len(remaining) == 3
    newest = paths[-1]
    assert (newest.stat().st_mode & 0o777) == 0o640
    content = newest.read_text(encoding="utf-8")
    assert "dummy-secret-99999" not in content
    assert "http://***:***@10.0.0.5:3142" in content
    assert len(content.encode("utf-8")) <= 200


def test_req014_extract_diagnostics_and_hints() -> None:
    """REQ-014: Extracts high-signal dpkg/APT errors bounded by max_bytes with hints."""
    stderr = (
        "Setting up nginx (1.24.0) ...\n"
        "dpkg: error processing package nginx (--configure):\n"
        " installed nginx package post-installation script subprocess returned error exit status 1\n"
        "E: Sub-process /usr/bin/dpkg returned an error code (1)\n"
        "E: No space left on device\n"
        "W: NO_PUBKEY 12345678\n"
    )
    errors, hints, truncated = extract_diagnostics(
        "", stderr, max_bytes=4096, log_path="/var/log/myapt/run.log"
    )
    assert truncated is False
    assert any("dpkg: error" in e for e in errors)
    assert any("myapt fix" in h for h in hints)

    # Tiny byte budget triggers truncation
    many = "\n".join(f"E: failure line number {i} " + ("Z" * 80) for i in range(20))
    capped, _, was_trunc = extract_diagnostics("", many, max_bytes=300)
    assert was_trunc is True
    assert len(capped) < 20

    # Fallback when no known regex matches
    fb, _, _ = extract_diagnostics("line a\nline b\n", "", max_bytes=4096)
    assert fb == ("line a", "line b")


def test_req014_reboot_and_optional_needrestart(tmp_path: Path) -> None:
    """REQ-014: services_to_restart returns [] cleanly if needrestart is absent, parses if present."""
    marker = tmp_path / "reboot-required"
    assert detect_reboot_required(marker) is False
    marker.write_text("yes\n", encoding="utf-8")
    assert detect_reboot_required(marker) is True

    env_absent = RunnerEnv(which=lambda _c: None)
    assert detect_services_to_restart(env_absent) == []

    def nr_runner(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            list(spec.args),
            0,
            "NEEDRESTART-VER: 3.6\nNEEDRESTART-SVC: nginx.service\nNEEDRESTART-SVC: ssh.service\n",
            "",
        )

    env_present = RunnerEnv(which=lambda _c: "/usr/sbin/needrestart", runner=nr_runner)
    assert detect_services_to_restart(env_present) == ["nginx.service", "ssh.service"]

    def nr_err(_spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        raise OSError("boom")

    assert (
        detect_services_to_restart(
            RunnerEnv(which=lambda _c: "/usr/sbin/needrestart", runner=nr_err)
        )
        == []
    )


def test_req014_req019_execute_apt_timeout_lock_and_failure(tmp_path: Path) -> None:
    """REQ-014 / REQ-019: execute_apt logs output, handles timeout/missing binary, and diagnoses locks."""
    cfg = MyAptConfig(logging=LoggingConfig(dir=str(tmp_path / "logs")))

    ok_env = RunnerEnv(
        runner=lambda s: subprocess.CompletedProcess(list(s.args), 0, "ok\n", ""),
        log_dir_override=tmp_path / "logs",
    )
    out = execute_apt(AptExecCall(("apt-get", "clean"), "clean", 30), cfg, env=ok_env)
    assert out.returncode == 0
    assert Path(out.log_path).is_file()
    raise_on_apt_failure(out, cfg, stage="clean", env=ok_env)

    # Lock failure triggers read-only /proc inspection
    lock_file = tmp_path / "lock-frontend"
    lock_file.write_text("", encoding="utf-8")
    st = os.stat(lock_file)
    proc_root = tmp_path / "proc"
    (proc_root / "777").mkdir(parents=True)
    (proc_root / "777" / "comm").write_text("apt-get\n", encoding="utf-8")
    (proc_root / "locks").write_text(
        f"1: POSIX ADVISORY WRITE 777 {os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}:{st.st_ino} 0 EOF\n",
        encoding="utf-8",
    )
    lock_env = RunnerEnv(
        runner=lambda s: subprocess.CompletedProcess(
            list(s.args), 100, "", "E: Could not get lock /var/lib/dpkg/lock-frontend\n"
        ),
        proc_root=proc_root,
        lock_paths=(lock_file,),
        log_dir_override=tmp_path / "logs",
    )
    lock_out = execute_apt(
        AptExecCall(("apt-get", "update"), "update", 30), cfg, env=lock_env
    )
    with pytest.raises(MyAptError) as exc_lock:
        raise_on_apt_failure(lock_out, cfg, stage="update", env=lock_env)
    assert exc_lock.value.exit_code == ExitCode.GENERIC_ERROR
    assert "777" in exc_lock.value.message

    # Dpkg error produces Fail-Verbose bounded payload
    fail_env = RunnerEnv(
        runner=lambda s: subprocess.CompletedProcess(
            list(s.args),
            100,
            "",
            "dpkg: error processing package nginx (--configure)\nE: Sub-process /usr/bin/dpkg returned an error code (1)\n",
        ),
        log_dir_override=tmp_path / "logs",
    )
    fail_out = execute_apt(
        AptExecCall(("apt-get", "install"), "install", 30), cfg, env=fail_env
    )
    with pytest.raises(MyAptError) as exc_fail:
        raise_on_apt_failure(fail_out, cfg, stage="dpkg", env=fail_env)
    assert exc_fail.value.exit_code == ExitCode.GENERIC_ERROR
    assert exc_fail.value.data["stage"] == "dpkg"
    assert exc_fail.value.data["log_path"] == fail_out.log_path

    # Timeout and missing binary
    def raise_timeout(s: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(list(s.args), s.timeout_sec)

    with pytest.raises(MyAptError) as exc_to:
        execute_apt(
            AptExecCall(("apt-get", "update"), "update", 5),
            cfg,
            env=RunnerEnv(runner=raise_timeout, log_dir_override=tmp_path / "logs"),
        )
    assert exc_to.value.exit_code == ExitCode.GENERIC_ERROR

    def raise_missing(_s: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError("apt-get")

    with pytest.raises(MyAptError) as exc_nf:
        execute_apt(
            AptExecCall(("apt-get", "update"), "update", 5),
            cfg,
            env=RunnerEnv(runner=raise_missing, log_dir_override=tmp_path / "logs"),
        )
    assert exc_nf.value.exit_code == ExitCode.GENERIC_ERROR
