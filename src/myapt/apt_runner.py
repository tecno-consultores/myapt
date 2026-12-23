# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Non-interactive APT/dpkg runner, rotated 0640 log capture, and Fail-Verbose extractor."""

from __future__ import annotations

import os
import re
import shutil
import subprocess  # nosec B404
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from myapt.errors import ExitCode, MyAptError, redact_secrets
from myapt.locks import (
    DEFAULT_LOCK_PATHS,
    DEFAULT_PROC_ROOT,
    build_lock_timeout_error,
    inspect_active_locks,
)
from myapt.models import AptCommandSpec, AptRunOutcome, LoggingConfig, MyAptConfig

SubprocessRunner = Callable[[AptCommandSpec], subprocess.CompletedProcess[str]]

_DIAG_RE = re.compile(
    r"^(?:E:|dpkg: error|.*post-installation script|.*postinst|"
    r".*Unmet dependencies|.*Could not get lock|.*Unable to acquire|"
    r".*No space left on device|.*NO_PUBKEY|.*Hash Sum mismatch|"
    r".*Unable to locate package|.*Sub-process /usr/bin/dpkg)",
    re.IGNORECASE,
)
_LOCK_ERR_RE = re.compile(
    r"Could not get lock|Unable to acquire the dpkg|Unable to lock directory",
    re.IGNORECASE,
)
_NEEDRESTART_SVC_RE = re.compile(r"^NEEDRESTART-SVC:\s*(\S+)")
_SAFE_LABEL_RE = re.compile(r"[^a-z0-9_-]+")
_LOG_COUNTER = 0


def default_subprocess_runner(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
    """Run an APT/dpkg command with shell=False, bounded timeout, and captured output."""
    return subprocess.run(  # noqa: S603  # nosec B603
        list(spec.args),
        capture_output=True,
        text=True,
        timeout=spec.timeout_sec,
        env=spec.env,
        check=False,
    )


@dataclass(frozen=True)
class AptExecCall:
    """Parameters for a single non-interactive APT/dpkg subprocess execution."""

    args: tuple[str, ...]
    label: str
    timeout_sec: int


@dataclass(frozen=True)
class RunnerEnv:
    """Injectable OS hooks for non-interactive APT/dpkg execution."""

    runner: SubprocessRunner = default_subprocess_runner
    which: Callable[[str], str | None] = shutil.which
    reboot_required_path: Path = Path("/var/run/reboot-required")
    proc_root: Path = DEFAULT_PROC_ROOT
    lock_paths: tuple[Path, ...] = DEFAULT_LOCK_PATHS
    log_dir_override: Path | None = None


def build_noninteractive_env(
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build deterministic LXC-safe non-interactive environment for APT/dpkg."""
    env = dict(os.environ if base_env is None else base_env)
    env["DEBIAN_FRONTEND"] = "noninteractive"
    env["APT_LISTCHANGES_FRONTEND"] = "none"
    env["NEEDRESTART_MODE"] = "l"
    env["UCF_FORCE_CONFFOLD"] = "1"
    env["LC_ALL"] = "C"
    return env


def build_apt_base_args(config: MyAptConfig) -> list[str]:
    """Build mandatory non-interactive `apt-get` CLI flags (shell=False)."""
    return [
        "apt-get",
        "-o",
        "Dpkg::Options::=--force-confdef",
        "-o",
        "Dpkg::Options::=--force-confold",
        "-o",
        f"DPkg::Lock::Timeout={config.defaults.lock_timeout_sec}",
        "-o",
        "Dpkg::Progress-Fancy=0",
        "-o",
        "Acquire::Retries=3",
    ]


def _truncate_log_bytes(text: str, max_bytes: int) -> bytes:
    raw = text.encode("utf-8", errors="replace")
    if len(raw) <= max_bytes:
        return raw
    marker = b"\n...[truncated by myapt logging.max_file_bytes]...\n"
    budget = max(0, max_bytes - len(marker))
    half = budget // 2
    return raw[:half] + marker + raw[len(raw) - (budget - half) :]


def _prune_old_logs(log_dir: Path, max_files: int) -> None:
    logs = sorted(
        (p for p in log_dir.iterdir() if p.is_file() and p.suffix == ".log"),
        key=lambda p: (p.stat().st_mtime_ns, p.name),
    )
    excess = len(logs) - max_files
    for old_path in logs[: max(0, excess)]:
        old_path.unlink(missing_ok=True)


def write_rotated_log(
    label: str,
    content: str,
    log_cfg: LoggingConfig,
    *,
    log_dir_override: Path | None = None,
) -> str:
    """Write credential-redacted `0640` log file and enforce count/size rotation."""
    global _LOG_COUNTER
    _LOG_COUNTER += 1
    log_dir = Path(log_cfg.dir) if log_dir_override is None else log_dir_override
    safe_label = _SAFE_LABEL_RE.sub("-", label.lower()).strip("-") or "run"
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    log_path = log_dir / f"{stamp}-{safe_label}-{os.getpid()}-{_LOG_COUNTER}.log"
    redacted = redact_secrets(content)
    payload = _truncate_log_bytes(redacted, log_cfg.max_file_bytes)
    try:
        log_dir.mkdir(mode=0o750, parents=True, exist_ok=True)
        fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
        os.chmod(log_path, 0o640)
        _prune_old_logs(log_dir, log_cfg.max_log_files)
    except OSError:
        return ""
    return str(log_path)


def _match_diagnostic_lines(combined: str) -> list[str]:
    seen: set[str] = set()
    hits: list[str] = []
    for raw in combined.splitlines():
        line = redact_secrets(raw.strip())
        if line and _DIAG_RE.match(line) and line not in seen:
            seen.add(line)
            hits.append(line)
    return hits


def _fallback_tail_lines(combined: str) -> list[str]:
    tail = [
        redact_secrets(line.strip()) for line in combined.splitlines() if line.strip()
    ][-4:]
    return tail or ["APT/dpkg command exited with a non-zero status."]


def _cap_lines_to_bytes(
    lines: Sequence[str],
    max_bytes: int,
) -> tuple[tuple[str, ...], bool]:
    kept: list[str] = []
    used = 0
    truncated = False
    for line in lines:
        cost = len(line.encode("utf-8")) + 4
        if kept and used + cost > max_bytes:
            truncated = True
            break
        kept.append(line)
        used += cost
    return tuple(kept), truncated


_HINT_RULES: tuple[tuple[tuple[str, ...], str], ...] = (
    (
        ("dpkg: error", "postinst", "post-installation"),
        "Run 'myapt fix --json' after resolving the package script error.",
    ),
    (("no space left",), "Free disk space or run 'myapt clean --json'."),
    (("no_pubkey",), "Verify repository signing keyrings in /etc/apt/keyrings/."),
)


def _infer_hints(combined: str, log_path: str) -> tuple[str, ...]:
    lowered = combined.lower()
    hints = [
        hint
        for needles, hint in _HINT_RULES
        if any(needle in lowered for needle in needles)
    ]
    if log_path:
        hints.append(f"Inspect full log at {log_path}.")
    return tuple(hints[:2])


def extract_diagnostics(
    stdout: str,
    stderr: str,
    *,
    max_bytes: int = 4096,
    log_path: str = "",
) -> tuple[tuple[str, ...], tuple[str, ...], bool]:
    """Extract bounded high-signal error lines and actionable hints from APT output."""
    combined = f"{stdout}\n{stderr}"
    matched = _match_diagnostic_lines(combined)
    raw_lines = matched if matched else _fallback_tail_lines(combined)
    capped, truncated = _cap_lines_to_bytes(raw_lines, max(256, max_bytes))
    hints = _infer_hints(combined, log_path)
    return capped, hints, truncated


def detect_reboot_required(path: Path = Path("/var/run/reboot-required")) -> bool:
    """Return True if Debian/Ubuntu reboot-required marker exists."""
    return path.exists()


def _parse_needrestart_services(stdout: str) -> list[str]:
    services: list[str] = []
    for line in stdout.splitlines():
        match = _NEEDRESTART_SVC_RE.match(line.strip())
        if match:
            services.append(match.group(1))
    return sorted(set(services))


def detect_services_to_restart(env: RunnerEnv | None = None) -> list[str]:
    """Return services needing restart via optional `needrestart`, or `[]` if absent."""
    active = RunnerEnv() if env is None else env
    if active.which("needrestart") is None:
        return []
    spec = AptCommandSpec(
        args=("needrestart", "-b", "-r", "l"),
        timeout_sec=15,
        env=build_noninteractive_env(),
    )
    try:
        proc = active.runner(spec)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return []
    return _parse_needrestart_services(proc.stdout) if proc.returncode == 0 else []


def _format_log_content(
    args: Sequence[str],
    returncode: int,
    stdout: str,
    stderr: str,
) -> str:
    cmd_line = " ".join(args)
    return (
        f"$ {cmd_line}\n"
        f"exit_code={returncode}\n"
        f"--- stdout ---\n{stdout}\n"
        f"--- stderr ---\n{stderr}\n"
    )


def _check_lock_failure(
    combined: str,
    config: MyAptConfig,
    env: RunnerEnv,
) -> None:
    if not _LOCK_ERR_RE.search(combined):
        return
    active_locks = inspect_active_locks(env.lock_paths, proc_root=env.proc_root)
    raise build_lock_timeout_error(active_locks, config.defaults.lock_timeout_sec)


def execute_apt(
    call: AptExecCall,
    config: MyAptConfig,
    *,
    env: RunnerEnv | None = None,
) -> AptRunOutcome:
    """Execute a non-interactive APT/dpkg command and persist rotated `0640` log."""
    active = RunnerEnv() if env is None else env
    spec = AptCommandSpec(
        args=call.args,
        timeout_sec=call.timeout_sec,
        env=build_noninteractive_env(),
    )
    started = time.monotonic()
    try:
        proc = active.runner(spec)
    except FileNotFoundError as exc:
        raise MyAptError(
            ExitCode.GENERIC_ERROR,
            f"Required binary '{call.args[0]}' was not found in PATH.",
        ) from exc
    except subprocess.TimeoutExpired as exc:
        elapsed = int((time.monotonic() - started) * 1000)
        log_text = _format_log_content(
            call.args, 124, "", f"Timed out after {call.timeout_sec}s"
        )
        log_path = write_rotated_log(
            call.label,
            log_text,
            config.logging,
            log_dir_override=active.log_dir_override,
        )
        raise MyAptError(
            ExitCode.GENERIC_ERROR,
            f"Command '{call.label}' timed out after {call.timeout_sec}s.",
            data={"stage": call.label, "log_path": log_path, "duration_ms": elapsed},
            hints=("Check active locks with 'myapt doctor --json'.",),
        ) from exc
    elapsed = int((time.monotonic() - started) * 1000)
    log_text = _format_log_content(call.args, proc.returncode, proc.stdout, proc.stderr)
    log_path = write_rotated_log(
        call.label, log_text, config.logging, log_dir_override=active.log_dir_override
    )
    return AptRunOutcome(
        returncode=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
        log_path=log_path,
        duration_ms=elapsed,
    )


def raise_on_apt_failure(
    outcome: AptRunOutcome,
    config: MyAptConfig,
    *,
    stage: str,
    env: RunnerEnv | None = None,
) -> None:
    """Inspect non-zero APT/dpkg outcome and raise Fail-Verbose bounded MyAptError."""
    if outcome.returncode == 0:
        return
    active = RunnerEnv() if env is None else env
    combined = f"{outcome.stdout}\n{outcome.stderr}"
    _check_lock_failure(combined, config, active)
    errors, hints, truncated = extract_diagnostics(
        outcome.stdout,
        outcome.stderr,
        max_bytes=config.defaults.max_bytes,
        log_path=outcome.log_path,
    )
    raise MyAptError(
        ExitCode.GENERIC_ERROR,
        errors[0],
        data={
            "stage": stage,
            "log_path": outcome.log_path,
            "truncated": truncated,
            "errors_extra": list(errors[1:]),
        },
        hints=hints,
    )
