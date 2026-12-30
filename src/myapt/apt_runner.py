# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Non-interactive APT/dpkg runner, rotated 0640 log capture, and Fail-Verbose extractor."""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import signal
import subprocess  # nosec B404
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from myapt._apt_conf import (
    cleanup_proxy_conf,
    prepare_proxy_exec_args,
    proxy_has_credentials,
    validate_apt_proxy,
)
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
    r".*Unmet dependencies|.*Unable to acquire|"
    r".*No space left on device|.*NO_PUBKEY|.*Hash Sum mismatch|"
    r".*Unable to locate package|.*Sub-process /usr/bin/dpkg)",
    re.IGNORECASE,
)
_LOCK_ERR_RE = re.compile(
    r"(?m)^(?:E:\s*(?:Could not get lock|Unable to acquire the dpkg|Unable to lock directory)"
    r"|dpkg:\s*error:.*(?:status database is locked|frontend lock was locked))",
    re.IGNORECASE,
)
_OWN_LOG_NAME_RE = re.compile(r"^\d{8}T\d{6}Z-[a-z0-9_-]+-\d+-\d+\.log\Z")
_NEEDRESTART_SVC_RE = re.compile(r"^NEEDRESTART-SVC:\s*(\S+)")
_SAFE_LABEL_RE = re.compile(r"[^a-z0-9_-]+")
_LOG_COUNTER = 0
_LOG_COUNTER_LOCK = threading.Lock()
_TERM_GRACE_TIMEOUT_SEC = 2
_KILL_DRAIN_TIMEOUT_SEC = 5
_MAX_LOG_OPEN_ATTEMPTS = 16


def _close_proc_pipes(proc: subprocess.Popen[str]) -> None:
    for stream in (proc.stdout, proc.stderr):
        if stream is not None:
            stream.close()


def _signal_process_group(proc: subprocess.Popen[str], sig: signal.Signals) -> None:
    try:
        os.killpg(proc.pid, sig)
    except OSError:
        if sig == signal.SIGKILL:
            proc.kill()
        else:
            proc.terminate()


def _drain_after_kill(proc: subprocess.Popen[str]) -> tuple[str, str]:
    try:
        return proc.communicate(timeout=_KILL_DRAIN_TIMEOUT_SEC)
    except subprocess.TimeoutExpired as exc:
        _close_proc_pipes(proc)
        proc.poll()
        return _decode_partial(exc.stdout), _decode_partial(exc.stderr)


def _terminate_process_group(proc: subprocess.Popen[str]) -> tuple[str, str]:
    _signal_process_group(proc, signal.SIGTERM)
    try:
        return proc.communicate(timeout=_TERM_GRACE_TIMEOUT_SEC)
    except subprocess.TimeoutExpired:
        _signal_process_group(proc, signal.SIGKILL)
        return _drain_after_kill(proc)


def default_subprocess_runner(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
    """Run an APT/dpkg command with shell=False, session isolation, and graceful timeout."""
    proc = subprocess.Popen(  # noqa: S603  # nosec B603
        list(spec.args),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=spec.env,
        start_new_session=True,
    )
    try:
        stdout, stderr = proc.communicate(timeout=spec.timeout_sec)
    except subprocess.TimeoutExpired as exc:
        out, err = _terminate_process_group(proc)
        safe_args = [redact_secrets(arg) for arg in spec.args]
        raise subprocess.TimeoutExpired(
            safe_args, spec.timeout_sec, output=out, stderr=err
        ) from exc
    except BaseException:
        _terminate_process_group(proc)
        raise
    return subprocess.CompletedProcess(list(spec.args), proc.returncode, stdout, stderr)


@dataclass(frozen=True)
class AptExecCall:
    """Parameters for a single non-interactive APT/dpkg subprocess execution."""

    args: tuple[str, ...]
    label: str
    timeout_sec: int
    write_log: bool = True


@dataclass(frozen=True)
class RunnerEnv:
    """Injectable OS hooks for non-interactive APT/dpkg execution."""

    runner: SubprocessRunner = default_subprocess_runner
    which: Callable[[str], str | None] = shutil.which
    reboot_required_path: Path = Path("/var/run/reboot-required")
    proc_root: Path = DEFAULT_PROC_ROOT
    lock_paths: tuple[Path, ...] = DEFAULT_LOCK_PATHS
    log_dir_override: Path | None = None


_PROXY_ENV_KEYS: tuple[str, ...] = (
    "http_proxy",
    "https_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
)


def build_noninteractive_env(
    base_env: Mapping[str, str] | None = None,
    *,
    config: MyAptConfig | None = None,
) -> dict[str, str]:
    """Build deterministic LXC-safe non-interactive environment for APT/dpkg."""
    env = dict(os.environ if base_env is None else base_env)
    env["DEBIAN_FRONTEND"] = "noninteractive"
    env["APT_LISTCHANGES_FRONTEND"] = "none"
    env["NEEDRESTART_MODE"] = "l"
    env["UCF_FORCE_CONFFOLD"] = "1"
    env["LC_ALL"] = "C"
    if config is not None:
        proxy = validate_apt_proxy(config.download.proxy)
        if proxy.lower() in {"direct", "false"}:
            for key in _PROXY_ENV_KEYS:
                env.pop(key, None)
    return env


def build_apt_base_args(config: MyAptConfig) -> list[str]:
    """Build mandatory non-interactive `apt-get` CLI flags (shell=False)."""
    args = [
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
    proxy = validate_apt_proxy(config.download.proxy)
    if proxy and not proxy_has_credentials(proxy):
        args.extend(
            [
                "-o",
                f"Acquire::http::Proxy={proxy}",
                "-o",
                f"Acquire::https::Proxy={proxy}",
            ]
        )
    return args


def _truncate_log_bytes(text: str, max_bytes: int) -> bytes:
    raw = text.encode("utf-8", errors="replace")
    if len(raw) <= max_bytes:
        return raw
    marker = b"\n...[truncated by myapt logging.max_file_bytes]...\n"
    budget = max(0, max_bytes - len(marker))
    half = budget // 2
    return raw[:half] + marker + raw[len(raw) - (budget - half) :]


def _is_own_regular_log(path: Path) -> bool:
    if path.is_symlink() or not path.is_file():
        return False
    return bool(_OWN_LOG_NAME_RE.fullmatch(path.name))


def _safe_log_mtime_entry(path: Path) -> tuple[int, str, Path] | None:
    if not _is_own_regular_log(path):
        return None
    try:
        return path.stat().st_mtime_ns, path.name, path
    except OSError:
        return None


def _prune_old_logs(log_dir: Path, max_files: int) -> None:
    entries = [
        entry
        for p in log_dir.iterdir()
        if (entry := _safe_log_mtime_entry(p)) is not None
    ]
    entries.sort(key=lambda item: (item[0], item[1]))
    excess = len(entries) - max_files
    for _, _, old_path in entries[: max(0, excess)]:
        with contextlib.suppress(OSError):
            old_path.unlink(missing_ok=True)


def _next_log_seq() -> int:
    global _LOG_COUNTER
    with _LOG_COUNTER_LOCK:
        _LOG_COUNTER += 1
        return _LOG_COUNTER


_LOG_DIR_MODE = 0o750


def _ensure_log_dir_0750(log_dir: Path) -> None:
    existed = log_dir.exists()
    log_dir.mkdir(mode=_LOG_DIR_MODE, parents=True, exist_ok=True)
    if not existed:
        os.chmod(log_dir, _LOG_DIR_MODE)


def _open_exclusive_log(
    log_dir: Path,
    stamp: str,
    safe_label: str,
) -> tuple[int, Path]:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    pid = os.getpid()
    for _ in range(_MAX_LOG_OPEN_ATTEMPTS):
        seq = _next_log_seq()
        candidate = log_dir / f"{stamp}-{safe_label}-{pid}-{seq}.log"
        try:
            return os.open(candidate, flags, 0o640), candidate
        except FileExistsError:
            continue
    raise FileExistsError(f"Exhausted exclusive log filenames in {log_dir}")


def write_rotated_log(
    label: str,
    content: str,
    log_cfg: LoggingConfig,
    *,
    log_dir_override: Path | None = None,
) -> str:
    """Write credential-redacted `0640` log file and enforce count/size rotation."""
    log_dir = Path(log_cfg.dir) if log_dir_override is None else log_dir_override
    safe_label = _SAFE_LABEL_RE.sub("-", label.lower()).strip("-") or "run"
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    payload = _truncate_log_bytes(redact_secrets(content), log_cfg.max_file_bytes)
    try:
        _ensure_log_dir_0750(log_dir)
        fd, log_path = _open_exclusive_log(log_dir, stamp, safe_label)
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), 0o640)
            handle.write(payload)
    except OSError:
        return ""
    with contextlib.suppress(OSError):
        _prune_old_logs(log_dir, log_cfg.max_log_files)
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
    cmd_line = redact_secrets(" ".join(args))
    return (
        f"$ {cmd_line}\n"
        f"exit_code={returncode}\n"
        f"--- stdout ---\n{stdout}\n"
        f"--- stderr ---\n{stderr}\n"
    )


def is_lock_error_output(combined: str) -> bool:
    """Return True if combined APT/dpkg output indicates a lock acquisition failure."""
    return bool(_LOCK_ERR_RE.search(combined))


def _check_lock_failure(
    combined: str,
    config: MyAptConfig,
    env: RunnerEnv,
) -> None:
    if not is_lock_error_output(combined):
        return
    active_locks = inspect_active_locks(env.lock_paths, proc_root=env.proc_root)
    raise build_lock_timeout_error(active_locks, config.defaults.lock_timeout_sec)


def _decode_partial(raw: str | bytes | None) -> str:
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return raw or ""


def _handle_timeout_exc(
    exc: subprocess.TimeoutExpired,
    call: AptExecCall,
    config: MyAptConfig,
    active: RunnerEnv,
) -> MyAptError:
    partial_out = _decode_partial(exc.stdout)
    partial_err = _decode_partial(exc.stderr)
    err_note = f"{partial_err}\nTimed out after {call.timeout_sec}s".strip()
    log_text = _format_log_content(call.args, 124, partial_out, err_note)
    log_path = ""
    if call.write_log:
        log_path = write_rotated_log(
            call.label,
            log_text,
            config.logging,
            log_dir_override=active.log_dir_override,
        )
    active_locks = inspect_active_locks(active.lock_paths, proc_root=active.proc_root)
    if active_locks:
        return build_lock_timeout_error(active_locks, call.timeout_sec)
    return MyAptError(
        ExitCode.GENERIC_ERROR,
        f"Command '{call.label}' timed out after {call.timeout_sec}s.",
        data={"stage": call.label, "log_path": log_path, "timed_out": True},
        hints=("Check active locks with 'myapt doctor --json'.",),
    )


def execute_apt(
    call: AptExecCall,
    config: MyAptConfig,
    *,
    env: RunnerEnv | None = None,
) -> AptRunOutcome:
    """Execute a non-interactive APT/dpkg command and persist rotated `0640` log."""
    active = RunnerEnv() if env is None else env
    exec_args, proxy_conf = prepare_proxy_exec_args(call.args, config)
    spec = AptCommandSpec(
        args=exec_args,
        timeout_sec=call.timeout_sec,
        env=build_noninteractive_env(config=config),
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
        raise _handle_timeout_exc(exc, call, config, active) from exc
    finally:
        cleanup_proxy_conf(proxy_conf)
    elapsed = int((time.monotonic() - started) * 1000)
    log_path = ""
    if call.write_log:
        log_text = _format_log_content(
            call.args, proc.returncode, proc.stdout, proc.stderr
        )
        log_path = write_rotated_log(
            call.label,
            log_text,
            config.logging,
            log_dir_override=active.log_dir_override,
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
