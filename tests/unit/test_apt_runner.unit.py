# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for non-interactive APT runner, 0640 log rotation, and Fail-Verbose extractor (REQ-004, REQ-014, REQ-019, REQ-022)."""

from __future__ import annotations

import io
import os
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from myapt.apt_runner import (
    AptExecCall,
    RunnerEnv,
    _decode_partial,
    _format_log_content,
    _terminate_process_group,
    build_apt_base_args,
    build_noninteractive_env,
    default_subprocess_runner,
    detect_reboot_required,
    detect_services_to_restart,
    execute_apt,
    extract_diagnostics,
    raise_on_apt_failure,
    write_rotated_log,
)
from myapt.errors import ExitCode, MyAptError
from myapt.models import AptCommandSpec, DownloadConfig, LoggingConfig, MyAptConfig


def test_req022_rotated_log_0640_redaction_and_pruning(tmp_path: Path) -> None:
    """REQ-022 / H-05: Logs are 0640, redact secrets, cap size, rotate own logs, preserve foreign logs."""
    log_dir = tmp_path / "logs"
    log_dir.mkdir(parents=True)
    foreign_log = log_dir / "syslog.log"
    foreign_log.write_text("system log must survive\n", encoding="utf-8")
    cfg = LoggingConfig(dir=str(log_dir), max_log_files=3, max_file_bytes=200)
    paths: list[Path] = []
    for idx in range(5):
        body = f"run={idx} proxy=http://user:dummy-secret-99999@10.0.0.5:3142 " + (
            "X" * 300
        )
        written = Path(write_rotated_log("install", body, cfg))
        paths.append(written)
    assert foreign_log.exists()
    own_remaining = [p for p in log_dir.glob("*.log") if p != foreign_log]
    assert len(own_remaining) == 3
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

    # E-12: Waiting progress line followed by real error must NOT misclassify as lock error
    wait_env = RunnerEnv(
        runner=lambda s: subprocess.CompletedProcess(
            list(s.args),
            100,
            "Waiting for cache lock: Could not get lock /var/lib/dpkg/lock-frontend\n",
            "E: Unable to locate package ghost-pkg\n",
        ),
        proc_root=proc_root,
        lock_paths=(lock_file,),
        log_dir_override=tmp_path / "logs",
    )
    wait_out = execute_apt(
        AptExecCall(("apt-get", "install"), "install", 30), cfg, env=wait_env
    )
    with pytest.raises(MyAptError) as exc_wait:
        raise_on_apt_failure(wait_out, cfg, stage="install", env=wait_env)
    assert "Unable to locate package ghost-pkg" in exc_wait.value.message

    # E-12: dpkg frontend lock error triggers /proc inspection
    dpkg_lock_env = RunnerEnv(
        runner=lambda s: subprocess.CompletedProcess(
            list(s.args),
            2,
            "",
            "dpkg: error: dpkg frontend lock was locked by another process with pid 777\n",
        ),
        proc_root=proc_root,
        lock_paths=(lock_file,),
        log_dir_override=tmp_path / "logs",
    )
    dpkg_lock_out = execute_apt(
        AptExecCall(("dpkg", "--configure", "-a"), "fix-dpkg", 30),
        cfg,
        env=dpkg_lock_env,
    )
    with pytest.raises(MyAptError) as exc_dlock:
        raise_on_apt_failure(dpkg_lock_out, cfg, stage="dpkg", env=dpkg_lock_env)
    assert "777" in exc_dlock.value.message

    # Timeout preserves partial output in log and diagnoses active lock if present (E-13)
    def raise_timeout(s: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(
            list(s.args),
            s.timeout_sec,
            output="partial stdout\n",
            stderr="partial err\n",
        )

    with pytest.raises(MyAptError) as exc_to:
        execute_apt(
            AptExecCall(("apt-get", "update"), "update", 5),
            cfg,
            env=RunnerEnv(
                runner=raise_timeout,
                proc_root=tmp_path / "no-proc",
                lock_paths=(),
                log_dir_override=tmp_path / "logs",
            ),
        )
    assert exc_to.value.exit_code == ExitCode.GENERIC_ERROR
    assert "partial stdout" in Path(exc_to.value.data["log_path"]).read_text(
        encoding="utf-8"
    )

    with pytest.raises(MyAptError) as exc_to_lock:
        execute_apt(
            AptExecCall(("apt-get", "update"), "update", 5),
            cfg,
            env=RunnerEnv(
                runner=raise_timeout,
                proc_root=proc_root,
                lock_paths=(lock_file,),
                log_dir_override=tmp_path / "logs",
            ),
        )
    assert "777" in exc_to_lock.value.message

    def raise_missing(_s: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError("apt-get")

    with pytest.raises(MyAptError) as exc_nf:
        execute_apt(
            AptExecCall(("apt-get", "update"), "update", 5),
            cfg,
            env=RunnerEnv(runner=raise_missing, log_dir_override=tmp_path / "logs"),
        )
    assert exc_nf.value.exit_code == ExitCode.GENERIC_ERROR


def test_req004_default_subprocess_runner_real_execution_and_timeout(
    tmp_path: Path,
) -> None:
    """REQ-004 / E-13: Real default_subprocess_runner uses DEVNULL stdin and kills timed-out pgroup."""
    ok_spec = AptCommandSpec(
        args=(
            sys.executable,
            "-c",
            "import sys; data = sys.stdin.read(); print(f'runner-ok:{len(data)}')",
        ),
        timeout_sec=5,
        env=build_noninteractive_env(),
    )
    proc = default_subprocess_runner(ok_spec)
    assert proc.returncode == 0
    assert proc.stdout.strip() == "runner-ok:0"

    slow_spec = AptCommandSpec(
        args=(
            sys.executable,
            "-c",
            (
                "import sys, threading; "
                "print('partial-before-timeout', flush=True); "
                "threading.Event().wait(3)"
            ),
        ),
        timeout_sec=1,
        env=build_noninteractive_env(),
    )
    cfg = MyAptConfig(logging=LoggingConfig(dir=str(tmp_path / "timeout-logs")))
    with pytest.raises(MyAptError) as exc_real_to:
        execute_apt(
            AptExecCall(slow_spec.args, "real-slow", 1),
            cfg,
            env=RunnerEnv(
                proc_root=tmp_path / "no-proc",
                lock_paths=(),
                log_dir_override=tmp_path / "timeout-logs",
            ),
        )
    assert exc_real_to.value.exit_code == ExitCode.GENERIC_ERROR
    assert exc_real_to.value.data["timed_out"] is True
    log_txt = Path(exc_real_to.value.data["log_path"]).read_text(encoding="utf-8")
    assert "partial-before-timeout" in log_txt


class _FakePopen:
    def __init__(
        self,
        responses: list[tuple[str, str] | BaseException],
        *,
        returncode: int = 0,
    ) -> None:
        self.pid = 4242
        self.returncode = returncode
        self.stdout = io.StringIO()
        self.stderr = io.StringIO()
        self.comm_timeouts: list[float | None] = []
        self.terminated = False
        self.killed = False
        self.polled = False
        self._responses = list(responses)

    def communicate(self, timeout: float | None = None) -> tuple[str, str]:
        self.comm_timeouts.append(timeout)
        nxt = self._responses.pop(0)
        if isinstance(nxt, BaseException):
            raise nxt
        return nxt

    def terminate(self) -> None:
        self.terminated = True

    def kill(self) -> None:
        self.killed = True

    def poll(self) -> int | None:
        self.polled = True
        return self.returncode


def test_req004_popen_stdin_devnull_and_timeout_cmd_redaction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-004 / REQ-022: Popen passes stdin=DEVNULL and redacts proxy creds on TimeoutExpired."""
    seen_kwargs: dict[str, Any] = {}
    fake = _FakePopen(
        [
            subprocess.TimeoutExpired(["apt-get"], 3),
            ("grace-out", "grace-err"),
        ]
    )

    def _fake_popen(args: list[str], **kwargs: Any) -> _FakePopen:
        seen_kwargs["args"] = args
        seen_kwargs.update(kwargs)
        return fake

    monkeypatch.setattr(subprocess, "Popen", _fake_popen)
    monkeypatch.setattr(os, "killpg", lambda _pid, _sig: None)
    spec = AptCommandSpec(
        args=(
            "apt-get",
            "-o",
            "Acquire::http::Proxy=http://u:dummy-pw@10.0.0.5:3142",
            "update",
        ),
        timeout_sec=3,
        env={"LC_ALL": "C"},
    )
    with pytest.raises(subprocess.TimeoutExpired) as exc_to:
        default_subprocess_runner(spec)
    assert seen_kwargs["stdin"] == subprocess.DEVNULL
    assert seen_kwargs["stdout"] == subprocess.PIPE
    assert seen_kwargs["stderr"] == subprocess.PIPE
    assert seen_kwargs["text"] is True
    assert seen_kwargs["start_new_session"] is True
    assert fake.comm_timeouts == [3, 2]
    assert exc_to.value.output == "grace-out"
    assert exc_to.value.stderr == "grace-err"
    joined_cmd = " ".join(str(part) for part in exc_to.value.cmd)
    assert "dummy-pw" not in joined_cmd
    assert "http://***:***@10.0.0.5:3142" in joined_cmd


def test_req004_terminate_process_group_post_sigkill_timeout_and_fallbacks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-004: Post-SIGKILL drain enforces bounded 5s timeout, closes pipes, and handles OSError."""
    signals_sent: list[tuple[int, int]] = []
    monkeypatch.setattr(
        os, "killpg", lambda pid, sig: signals_sent.append((pid, int(sig)))
    )
    stuck_proc = _FakePopen(
        [
            subprocess.TimeoutExpired(["apt-get"], 2),
            subprocess.TimeoutExpired(
                ["apt-get"], 5, output=b"partial-out", stderr="partial-err"
            ),
        ]
    )
    out, err = _terminate_process_group(stuck_proc)  # type: ignore[arg-type]
    assert signals_sent == [(4242, int(signal.SIGTERM)), (4242, int(signal.SIGKILL))]
    assert stuck_proc.comm_timeouts == [2, 5]
    assert stuck_proc.stdout.closed is True
    assert stuck_proc.stderr.closed is True
    assert stuck_proc.polled is True
    assert (out, err) == ("partial-out", "partial-err")

    def _raise_killpg(_pid: int, _sig: int) -> None:
        raise ProcessLookupError("no such pgid")

    monkeypatch.setattr(os, "killpg", _raise_killpg)
    fallback_proc = _FakePopen(
        [
            subprocess.TimeoutExpired(["apt-get"], 2),
            ("killed-out", "killed-err"),
        ]
    )
    out2, err2 = _terminate_process_group(fallback_proc)  # type: ignore[arg-type]
    assert fallback_proc.terminated is True
    assert fallback_proc.killed is True
    assert fallback_proc.comm_timeouts == [2, 5]
    assert (out2, err2) == ("killed-out", "killed-err")


def test_req009_req022_build_apt_base_args_proxy_and_log_redaction(
    tmp_path: Path,
) -> None:
    """REQ-009 / REQ-022: Safe proxy forwarded via argv; credentialed proxy isolated to 0600 -c conf; SSRF rejected."""
    plain = build_apt_base_args(MyAptConfig())
    assert not any("Acquire::http::Proxy=" in arg for arg in plain)
    assert not any("Acquire::https::Proxy=" in arg for arg in plain)

    blank_proxy = build_apt_base_args(MyAptConfig(download=DownloadConfig(proxy="   ")))
    assert blank_proxy == plain

    # Non-credentialed LAN proxy is validated and forwarded in argv
    lan_proxy = "http://10.0.0.5:3142"
    cfg_lan = MyAptConfig(download=DownloadConfig(proxy=lan_proxy))
    with_lan = build_apt_base_args(cfg_lan)
    assert with_lan[-4:] == [
        "-o",
        f"Acquire::http::Proxy={lan_proxy}",
        "-o",
        f"Acquire::https::Proxy={lan_proxy}",
    ]

    # DIRECT / false APT proxy literals accepted cleanly
    direct_args = build_apt_base_args(
        MyAptConfig(download=DownloadConfig(proxy="direct"))
    )
    assert "Acquire::http::Proxy=DIRECT" in direct_args
    false_args = build_apt_base_args(
        MyAptConfig(download=DownloadConfig(proxy="false"))
    )
    assert "Acquire::http::Proxy=false" in false_args

    # Anti-SSRF metadata proxy and APT config quote injection fail closed exit 4
    for bad_proxy in (
        "http://169.254.169.254:80",
        "http://[fe80::1]:3142",
        'http://10.0.0.5:3142";',
        "ftp://10.0.0.5:21",
    ):
        with pytest.raises(MyAptError) as exc_bad:
            build_apt_base_args(MyAptConfig(download=DownloadConfig(proxy=bad_proxy)))
        assert exc_bad.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    # Credentialed proxy MUST NOT appear in argv; execute_apt writes ephemeral 0600 -c conf and cleans up
    proxy_url = "http://user:dummy-pw@10.0.0.5:3142"
    cfg = MyAptConfig(
        download=DownloadConfig(proxy=proxy_url),
        logging=LoggingConfig(dir=str(tmp_path / "logs")),
    )
    with_cred_base = build_apt_base_args(cfg)
    assert not any("dummy-pw" in arg for arg in with_cred_base)
    assert not any("Acquire::http::Proxy=" in arg for arg in with_cred_base)

    # _format_log_content still redacts any manually constructed credentialed args
    formatted = _format_log_content(
        ["apt-get", "-o", f"Acquire::http::Proxy={proxy_url}"], 0, "ok", ""
    )
    assert "dummy-pw" not in formatted
    assert "Acquire::http::Proxy=http://***:***@10.0.0.5:3142" in formatted

    seen_conf: list[tuple[Path, int, str, dict[str, str], tuple[str, ...]]] = []

    def _inspect_runner(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        assert not any("dummy-pw" in arg for arg in spec.args)
        c_idx = spec.args.index("-c")
        conf_path = Path(spec.args[c_idx + 1])
        mode = conf_path.stat().st_mode & 0o777
        seen_conf.append(
            (
                conf_path,
                mode,
                conf_path.read_text(encoding="utf-8"),
                spec.env,
                spec.args,
            )
        )
        return subprocess.CompletedProcess(list(spec.args), 0, "done\n", "")

    ok_env = RunnerEnv(
        runner=_inspect_runner,
        log_dir_override=tmp_path / "logs",
    )
    outcome = execute_apt(
        AptExecCall((*with_cred_base, "update"), "update", 30),
        cfg,
        env=ok_env,
    )
    assert len(seen_conf) == 1
    conf_path, conf_mode, conf_body, proc_env, exec_args = seen_conf[0]
    assert conf_mode == 0o600
    assert f'Acquire::http::Proxy "{proxy_url}";' in conf_body
    assert f'Acquire::https::Proxy "{proxy_url}";' in conf_body
    # Credentialed proxy MUST NOT leak into child process env (dpkg/apt-mark/maintainer scripts)
    assert "dummy-pw" not in proc_env.get("http_proxy", "")
    assert "dummy-pw" not in proc_env.get("https_proxy", "")
    assert exec_args[0:2] == ("apt-get", "-c")
    assert not conf_path.exists()
    log_text = Path(outcome.log_path).read_text(encoding="utf-8")
    assert "dummy-pw" not in log_text
    assert "Acquire::http::Proxy=" not in log_text

    # DIRECT / false proxy scrubs inherited http_proxy/https_proxy/HTTP_PROXY/HTTPS_PROXY
    scrubbed = build_noninteractive_env(
        {
            "http_proxy": "http://inherited:3142",
            "https_proxy": "http://inherited:3142",
            "HTTP_PROXY": "http://inherited:3142",
            "HTTPS_PROXY": "http://inherited:3142",
        },
        config=MyAptConfig(download=DownloadConfig(proxy="DIRECT")),
    )
    for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
        assert k not in scrubbed

    # default_subprocess_runner survives non-UTF-8 bytes (errors='replace') without UnicodeDecodeError
    raw_proc = default_subprocess_runner(
        AptCommandSpec(
            args=(
                sys.executable,
                "-c",
                "import sys; sys.stdout.buffer.write(b'ok-\\xff-byte\\n')",
            ),
            timeout_sec=5,
            env=build_noninteractive_env(),
        )
    )
    assert raw_proc.returncode == 0
    assert "ok-" in raw_proc.stdout
    assert "\ufffd" in raw_proc.stdout


def test_req014_req022_apt_runner_edge_cases(tmp_path: Path) -> None:
    """REQ-014 / REQ-022: Edge cases for write_log=False, log OSError, diagnostics, and needrestart."""
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("file", encoding="utf-8")
    assert write_rotated_log("!!!", "hello", LoggingConfig(dir=str(blocker))) == ""

    valid_dir = tmp_path / "sym-logs"
    sym_cfg = LoggingConfig(dir=str(valid_dir))
    sym_path = Path(write_rotated_log("!!!", "hello", sym_cfg))
    assert "-run-" in sym_path.name

    cfg = MyAptConfig(logging=LoggingConfig(dir=str(valid_dir)))
    no_log_env = RunnerEnv(
        runner=lambda s: subprocess.CompletedProcess(list(s.args), 0, "ok\n", ""),
        log_dir_override=tmp_path / "never-created",
    )
    res = execute_apt(
        AptExecCall(("apt-get", "-s", "upgrade"), "plan", 10, write_log=False),
        cfg,
        env=no_log_env,
    )
    assert res.log_path == ""
    assert not (tmp_path / "never-created").exists()

    empty_errs, empty_hints, empty_trunc = extract_diagnostics("", "", max_bytes=10)
    assert empty_errs == ("APT/dpkg command exited with a non-zero status.",)
    assert empty_hints == ()
    assert empty_trunc is False

    dedup_errs, pub_hints, _ = extract_diagnostics(
        "E: No space left on device\nE: No space left on device\nW: NO_PUBKEY ABC\n",
        "",
        log_path="/var/log/myapt/x.log",
    )
    assert dedup_errs == ("E: No space left on device", "W: NO_PUBKEY ABC")
    assert len(pub_hints) == 2
    assert any("myapt clean" in h for h in pub_hints)
    assert any("keyrings" in h for h in pub_hints)

    nr_fail = RunnerEnv(
        which=lambda _c: "/usr/sbin/needrestart",
        runner=lambda s: subprocess.CompletedProcess(
            list(s.args), 1, "NEEDRESTART-SVC: ssh.service\n", ""
        ),
    )
    assert detect_services_to_restart(nr_fail) == []
    assert _decode_partial(b"abc") == "abc"
    assert _decode_partial(None) == ""


def test_req022_write_rotated_log_symlink_refusal_0640_and_0750_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-022: Log dir created 0750, log file 0640 via O_EXCL|O_NOFOLLOW refusing symlinks."""
    from datetime import UTC, datetime

    log_dir = tmp_path / "fresh-logs"
    cfg = LoggingConfig(dir=str(log_dir), max_log_files=5, max_file_bytes=4096)

    old_umask = os.umask(0o077)
    try:
        first_path = Path(write_rotated_log("install", "first-entry", cfg))
    finally:
        os.umask(old_umask)
    assert (log_dir.stat().st_mode & 0o777) == 0o750
    assert (first_path.stat().st_mode & 0o777) == 0o640

    class _FixedDatetime:
        @staticmethod
        def now(_tz: object = None) -> datetime:
            return datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)

    monkeypatch.setattr("myapt.apt_runner.datetime", _FixedDatetime)
    victim = tmp_path / "victim.txt"
    victim.write_text("untouched", encoding="utf-8")
    planted = log_dir / f"20260102T030405Z-install-{os.getpid()}-9001.log"
    planted.symlink_to(victim)

    seqs = iter([9001, 9002])
    monkeypatch.setattr("myapt.apt_runner._next_log_seq", lambda: next(seqs))
    created = Path(write_rotated_log("install", "safe-log", cfg))
    assert victim.read_text(encoding="utf-8") == "untouched"
    assert planted.is_symlink()
    assert created.name == f"20260102T030405Z-install-{os.getpid()}-9002.log"
    assert (created.stat().st_mode & 0o777) == 0o640

    monkeypatch.setattr("myapt.apt_runner._next_log_seq", lambda: 9001)
    assert write_rotated_log("install", "blocked-all", cfg) == ""
    assert victim.read_text(encoding="utf-8") == "untouched"


def test_req022_prune_old_logs_ignores_symlinks(tmp_path: Path) -> None:
    """REQ-022: _prune_old_logs skips symlinks and prunes oldest regular logs."""
    from myapt.apt_runner import _prune_old_logs

    log_dir = tmp_path / "prune-dir"
    log_dir.mkdir()
    outside = tmp_path / "outside.log"
    outside.write_text("keep-me", encoding="utf-8")
    sym_log = log_dir / "20200101T000000Z-install-1-1.log"
    sym_log.symlink_to(outside)

    real_logs = [
        log_dir / f"2026010{idx}T000000Z-install-1-{idx}.log" for idx in (1, 2, 3)
    ]
    for idx, path in enumerate(real_logs):
        path.write_text(f"log-{idx}\n", encoding="utf-8")
        os.utime(path, (1000 + idx, 1000 + idx))

    _prune_old_logs(log_dir, max_files=2)
    assert sym_log.is_symlink()
    assert outside.read_text(encoding="utf-8") == "keep-me"
    assert not real_logs[0].exists()
    assert real_logs[1].exists()
    assert real_logs[2].exists()


def test_req022_prune_old_logs_survives_stat_and_prune_races(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-022: _prune_old_logs survives stat races and write_rotated_log keeps path."""
    from myapt.apt_runner import _prune_old_logs

    log_dir = tmp_path / "race-dir"
    log_dir.mkdir()
    log_a = log_dir / "20260101T000000Z-install-1-1.log"
    log_b = log_dir / "20260102T000000Z-install-1-2.log"
    raced = log_dir / "20260104T000000Z-install-1-4.log"
    log_a.write_text("log-1\n", encoding="utf-8")
    log_b.write_text("log-2\n", encoding="utf-8")
    raced.write_text("log-3\n", encoding="utf-8")
    os.utime(log_a, (1001, 1001))
    os.utime(log_b, (1002, 1002))
    os.utime(raced, (1003, 1003))

    real_stat = Path.stat
    stat_hits = {"n": 0}

    def _flaky_stat(self: Path, *, follow_symlinks: bool = True) -> os.stat_result:
        if self == log_a:
            stat_hits["n"] += 1
            raise FileNotFoundError(str(self))
        return real_stat(self, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(Path, "stat", _flaky_stat)
    _prune_old_logs(log_dir, max_files=1)
    assert stat_hits["n"] >= 1
    assert not log_b.exists()
    assert raced.exists()

    def _raise_prune(*_a: object) -> None:
        raise OSError("prune race")

    monkeypatch.setattr("myapt.apt_runner._prune_old_logs", _raise_prune)
    written = write_rotated_log(
        "update",
        "ok",
        LoggingConfig(dir=str(log_dir), max_log_files=1),
    )
    assert written != ""
    assert Path(written).is_file()


def test_req014_extract_diagnostics_truncates_hints_to_two() -> None:
    """REQ-014: Hint extraction caps total hints to at most 2 even when all rules match."""
    stderr = (
        "dpkg: error processing package nginx (--configure)\n"
        "E: No space left on device\n"
        "W: NO_PUBKEY 12345678\n"
    )
    _, hints, _ = extract_diagnostics(
        "", stderr, max_bytes=4096, log_path="/var/log/myapt/run.log"
    )
    assert len(hints) == 2
    assert any("myapt fix" in h for h in hints)
    assert any("myapt clean" in h for h in hints)


def _is_pid_dead_or_zombie(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    try:
        status_text = Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
    except FileNotFoundError:
        return True
    return "State:\tZ" in status_text


def _wait_pid_dead_or_zombie(pid: int, attempts: int = 50) -> bool:
    import threading

    gate = threading.Event()
    for _ in range(attempts):
        if _is_pid_dead_or_zombie(pid):
            return True
        gate.wait(0.02)
    return _is_pid_dead_or_zombie(pid)


def test_req004_real_pgroup_sigkill_escalation_cleans_grandchild(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-004: Real subprocess timeout escalates SIGTERM->SIGKILL and kills spawned grandchild."""
    monkeypatch.setattr("myapt.apt_runner._TERM_GRACE_TIMEOUT_SEC", 0.2)
    gc_pid_file = tmp_path / "grandchild.pid"
    gc_code = (
        "import signal, threading; "
        "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
        "threading.Event().wait(30)"
    )
    pid_path_str = str(gc_pid_file)
    parent_code = (
        "import pathlib, signal, subprocess, sys, threading; "
        "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
        f"gc = subprocess.Popen([sys.executable, '-c', {gc_code!r}]); "
        f"pathlib.Path({pid_path_str!r}).write_text(str(gc.pid), encoding='utf-8'); "
        "print('ready', flush=True); "
        "threading.Event().wait(30)"
    )
    spec = AptCommandSpec(
        args=(sys.executable, "-c", parent_code),
        timeout_sec=2,
        env=build_noninteractive_env(),
    )
    with pytest.raises(subprocess.TimeoutExpired) as exc_to:
        default_subprocess_runner(spec)
    assert "ready" in str(exc_to.value.output or "")
    gc_pid = int(gc_pid_file.read_text(encoding="utf-8").strip())
    assert _wait_pid_dead_or_zombie(gc_pid) is True
