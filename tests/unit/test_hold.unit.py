# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for v0.2.0 package hold/unhold, list --held, and trixie/resolute matrix (REQ-023..028)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from myapt._hold import HoldEnv, execute_hold_action
from myapt._queries import held_packages, installed_package_states, run_list
from myapt.apt_runner import RunnerEnv
from myapt.cli import main
from myapt.config import default_config
from myapt.errors import ExitCode, MyAptError
from myapt.models import (
    AptCommandSpec,
    HoldRequest,
    HostGridConfig,
    LoggingConfig,
    MyAptConfig,
    PpaAddRequest,
    SafetyConfig,
    SafetyContext,
)
from myapt.ops import OpsEnv, op_hold, op_unhold
from myapt.repos import RepoEnv, add_ppa
from myapt.safety import enforce_pre_mutation_guards
from myapt.views import SystemProbe, view_capabilities, view_context, view_list

_SAMPLE_DPKG_STATES = (
    "curl\tamd64\thold\tinstalled\t8.5.0-2\n"
    "nginx\tamd64\tinstall\tinstalled\t1.24.0-2\n"
    "zlib1g\ti386\thold\tinstalled\t1:1.3.dfsg-3\n"
    "zlib1g\tamd64\tinstall\tinstalled\t1:1.3.dfsg-3\n"
    "removed-pkg\tamd64\tdeinstall\tconfig-files\t1.0-1\n"
    "\tamd64\thold\tinstalled\t0.1\n"
    "malformed-line\n"
)


def _dispatch_state_cmd(
    spec: AptCommandSpec,
    states_stdout: str,
    native_arch: str,
    apt_mark_rc: int,
    apt_mark_stderr: str,
) -> subprocess.CompletedProcess[str]:
    if spec.args[0] == "dpkg" and "--print-architecture" in spec.args:
        return subprocess.CompletedProcess(
            list(spec.args), 0, stdout=f"{native_arch}\n", stderr=""
        )
    if spec.args[0] == "dpkg-query":
        return subprocess.CompletedProcess(
            list(spec.args), 0, stdout=states_stdout, stderr=""
        )
    if spec.args[0] == "apt-mark":
        return subprocess.CompletedProcess(
            list(spec.args), apt_mark_rc, stdout="", stderr=apt_mark_stderr
        )
    return subprocess.CompletedProcess(list(spec.args), 0, stdout="", stderr="")


def _state_runner(
    states_stdout: str,
    *,
    apt_mark_rc: int = 0,
    apt_mark_stderr: str = "",
    native_arch: str = "amd64",
    recorded: list[tuple[str, ...]] | None = None,
    recorded_specs: list[AptCommandSpec] | None = None,
) -> Any:
    def _run(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        if recorded is not None:
            recorded.append(spec.args)
        if recorded_specs is not None:
            recorded_specs.append(spec)
        return _dispatch_state_cmd(
            spec, states_stdout, native_arch, apt_mark_rc, apt_mark_stderr
        )

    return _run


def test_req023_held_packages_and_list_held_pagination(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-023: list --held parses dpkg-query read-only, sorts Multi-Arch, honors --limit & read-only."""
    recorded: list[tuple[str, ...]] = []
    runner = _state_runner(_SAMPLE_DPKG_STATES, recorded=recorded)

    items = held_packages(
        runner,
        strict=True,
        extra_dpkg_args=("--root=/r", "--admindir=/var/tmp/adm"),
    )
    assert items == [
        {"name": "curl", "version": "8.5.0-2", "arch": "amd64"},
        {"name": "zlib1g", "version": "1:1.3.dfsg-3", "arch": "i386"},
    ]
    assert "--admindir=/var/tmp/adm" in recorded[0]
    assert "--root=/r" not in recorded[0]

    # Two-token ("--admindir", adm2) preserved while "--admindir-extra=/x" is ignored
    adm2 = str(tmp_path / "adm2")
    recorded.clear()
    held_packages(
        runner,
        strict=True,
        extra_dpkg_args=("--admindir-extra=/x", "--admindir", adm2),
    )
    assert recorded[0][1:3] == ("--admindir", adm2)
    assert "--admindir-extra=/x" not in recorded[0]

    states = installed_package_states(runner)
    assert states["curl"] == "hold"
    assert states["curl:amd64"] == "hold"
    assert states["nginx"] == "install"
    # Multi-Arch: bare 'zlib1g' resolves to native amd64 ('install'), NOT foreign held i386
    assert states["zlib1g"] == "install"
    assert states["zlib1g:amd64"] == "install"
    assert states["zlib1g:i386"] == "hold"
    assert "removed-pkg" not in states

    # Package with arch=all or foreign-only arch resolves deterministically
    arch_all_states = installed_package_states(
        _state_runner(
            "tzdata\tall\thold\tinstalled\t2025a\n"
            "foreign-only\tarm64\thold\tinstalled\t1.0\n",
            native_arch="amd64",
        )
    )
    assert arch_all_states["tzdata"] == "hold"
    assert arch_all_states["foreign-only"] == "hold"

    direct = run_list("held", runner, limit=1)
    assert direct["filter"] == "held"
    assert direct["count"] == 1
    assert direct["total"] == 2
    assert direct["truncated"] is True

    probe = SystemProbe(
        os_release_path=tmp_path / "missing-os",
        sources_list_path=tmp_path / "missing.list",
        sources_dir=tmp_path / "missing.d",
        lock_paths=(),
        runner=runner,
    )
    listed = view_list("held", limit=10, probe=probe)
    assert listed["filter"] == "held"
    assert listed["count"] == 2

    rc = main(
        ["list", "--held", "--json"],
        env={"MYAPT_READ_ONLY": "1"},
        probe=probe,
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["command"] == "list"
    assert payload["data"]["filter"] == "held"
    assert payload["data"]["count"] == 2


def test_req023_held_packages_strict_and_non_strict_error() -> None:
    """REQ-023: dpkg-query error fails closed in strict mode and degrades to [] in non-strict mode."""

    def _fail_runner(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(list(spec.args), 1, stdout="", stderr="err")

    assert held_packages(_fail_runner, strict=False) == []
    with pytest.raises(MyAptError) as exc:
        held_packages(_fail_runner, strict=True)
    assert exc.value.exit_code == ExitCode.GENERIC_ERROR


class _DynamicHoldRunner:
    def __init__(self, initial_raw: str, *, native_arch: str = "amd64") -> None:
        self.raw = initial_raw
        self.native_arch = native_arch
        self.recorded: list[tuple[str, ...]] = []
        self.recorded_specs: list[AptCommandSpec] = []

    def _apply_apt_mark(self, args: tuple[str, ...]) -> None:
        if "hold" in args:
            self.raw = self.raw.replace(
                "nginx\tamd64\tinstall\tinstalled",
                "nginx\tamd64\thold\tinstalled",
            )
            if "zlib1g" in args:
                self.raw = self.raw.replace(
                    "zlib1g\tamd64\tinstall\tinstalled",
                    "zlib1g\tamd64\thold\tinstalled",
                )
        elif "unhold" in args:
            self.raw = self.raw.replace(
                "curl\tamd64\thold\tinstalled",
                "curl\tamd64\tinstall\tinstalled",
            )

    def __call__(self, spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        self.recorded.append(spec.args)
        self.recorded_specs.append(spec)
        if spec.args[0] == "dpkg" and "--print-architecture" in spec.args:
            return subprocess.CompletedProcess(
                list(spec.args), 0, stdout=f"{self.native_arch}\n", stderr=""
            )
        if spec.args[0] == "dpkg-query":
            return subprocess.CompletedProcess(
                list(spec.args), 0, stdout=self.raw, stderr=""
            )
        if spec.args[0] == "apt-mark":
            self._apply_apt_mark(spec.args)
            return subprocess.CompletedProcess(
                list(spec.args), 0, stdout="ok\n", stderr=""
            )
        return subprocess.CompletedProcess(list(spec.args), 0, stdout="", stderr="")


def test_req024_op_hold_unhold_dry_run_idempotent_and_failure(
    tmp_path: Path,
) -> None:
    """REQ-024: op_hold/op_unhold mutate via apt-mark, honor dry-run, 0640 logs, Multi-Arch, and idempotency."""
    log_dir = tmp_path / "logs"
    cfg = MyAptConfig(logging=LoggingConfig(dir=str(log_dir)))
    runner = _DynamicHoldRunner(_SAMPLE_DPKG_STATES)
    env = OpsEnv(
        runner_env=RunnerEnv(runner=runner, log_dir_override=log_dir),
        extra_apt_args=("-o", "Dir::State::status=/var/empty/s"),
    )

    dry = op_hold(HoldRequest(("nginx", "curl", "nginx"), dry_run=True), cfg, env=env)
    assert dry["action"] == "hold"
    assert dry["changed"] == ["nginx"]
    assert dry["already_in_state"] == ["curl"]
    assert dry["held_count"] == 3
    assert dry["dry_run"] is True
    assert dry["log_path"] == ""
    assert not log_dir.exists()
    assert not any(cmd[0] == "apt-mark" for cmd in runner.recorded)

    held = op_hold(HoldRequest(("nginx", "curl")), cfg, env=env)
    assert held["changed"] == ["nginx"]
    assert held["already_in_state"] == ["curl"]
    assert held["held_count"] == 3
    assert held["dry_run"] is False
    assert held["log_path"]
    log_file = Path(held["log_path"])
    assert log_file.is_file()
    assert (log_file.stat().st_mode & 0o777) == 0o640
    apt_specs = [sp for sp in runner.recorded_specs if sp.args[0] == "apt-mark"]
    assert [sp.args for sp in apt_specs] == [
        (
            "apt-mark",
            "-o",
            "DPkg::Lock::Timeout=60",
            "-o",
            "Dir::State::status=/var/empty/s",
            "hold",
            "--",
            "nginx",
        )
    ]
    assert apt_specs[0].timeout_sec == 120

    noop = op_hold(HoldRequest(("nginx",)), cfg, env=env)
    assert noop["changed"] == []
    assert noop["already_in_state"] == ["nginx"]
    assert noop["log_path"] == ""
    assert len([cmd for cmd in runner.recorded if cmd[0] == "apt-mark"]) == 1

    # Multi-Arch: bare zlib1g holds native amd64 even when zlib1g:i386 is held; zlib1g:i386 is already held
    ma_held = op_hold(HoldRequest(("zlib1g", "zlib1g:i386")), cfg, env=env)
    assert ma_held["changed"] == ["zlib1g"]
    assert ma_held["already_in_state"] == ["zlib1g:i386"]
    assert ma_held["held_count"] == 4

    dry_un = op_unhold(HoldRequest(("curl",), dry_run=True), cfg, env=env)
    assert dry_un["changed"] == ["curl"]
    assert dry_un["held_count"] == 3
    unheld = op_unhold(HoldRequest(("curl",)), cfg, env=env)
    assert unheld["changed"] == ["curl"]
    assert unheld["held_count"] == 3
    assert Path(unheld["log_path"]).is_file()

    # Unhold idempotency: already unheld curl performs 0 apt-mark calls
    prev_mark_count = len([cmd for cmd in runner.recorded if cmd[0] == "apt-mark"])
    un_noop = op_unhold(HoldRequest(("curl",)), cfg, env=env)
    assert un_noop["changed"] == []
    assert un_noop["already_in_state"] == ["curl"]
    assert un_noop["log_path"] == ""
    assert (
        len([cmd for cmd in runner.recorded if cmd[0] == "apt-mark"]) == prev_mark_count
    )

    # Zero floor on _projected_held_count during unhold dry-run when held_packages < delta
    from myapt._hold import _projected_held_count

    assert _projected_held_count("unhold", 0, 2) == 0

    fail_env = OpsEnv(
        runner_env=RunnerEnv(
            runner=_state_runner(
                _SAMPLE_DPKG_STATES,
                apt_mark_rc=1,
                apt_mark_stderr="E: Unable to write",
            ),
            log_dir_override=log_dir,
        )
    )
    with pytest.raises(MyAptError) as exc_fail:
        op_hold(HoldRequest(("nginx",)), cfg, env=fail_env)
    assert exc_fail.value.exit_code == ExitCode.GENERIC_ERROR
    assert exc_fail.value.data["stage"] == "apt"


def test_req025_hold_unhold_guardrails_readonly_root_and_hostgrid(
    tmp_path: Path,
) -> None:
    """REQ-025: hold/unhold blocked exit 6 under read-only, non-root, and HostGrid without override."""
    hg_file = tmp_path / "agent.json"
    hg_file.write_text('{"enrolled":true}', encoding="utf-8")
    hg_cfg = MyAptConfig(hostgrid=HostGridConfig(agent_config_path=str(hg_file)))
    ro_cfg = MyAptConfig(safety=SafetyConfig(read_only=True))

    for cmd in ("hold", "unhold"):
        with pytest.raises(MyAptError) as exc_env_ro:
            enforce_pre_mutation_guards(
                default_config(),
                SafetyContext(command=cmd, euid=0),
                {"MYAPT_READ_ONLY": "1"},
            )
        assert exc_env_ro.value.exit_code == ExitCode.GUARDRAIL_BLOCKED

        with pytest.raises(MyAptError) as exc_cfg_ro:
            enforce_pre_mutation_guards(ro_cfg, SafetyContext(command=cmd, euid=0), {})
        assert exc_cfg_ro.value.exit_code == ExitCode.GUARDRAIL_BLOCKED

        with pytest.raises(MyAptError) as exc_nonroot:
            enforce_pre_mutation_guards(
                default_config(), SafetyContext(command=cmd, euid=1000), {}
            )
        assert exc_nonroot.value.exit_code == ExitCode.GUARDRAIL_BLOCKED

        with pytest.raises(MyAptError) as exc_hg:
            enforce_pre_mutation_guards(hg_cfg, SafetyContext(command=cmd, euid=0), {})
        assert exc_hg.value.exit_code == ExitCode.GUARDRAIL_BLOCKED
        assert exc_hg.value.data.get("guardrail") == "hostgrid_managed_host"

        # Explicit --allow-managed-host overrides HostGrid block
        enforce_pre_mutation_guards(
            hg_cfg,
            SafetyContext(command=cmd, euid=0, allow_managed_host=True),
            {},
        )


def test_req026_hold_unhold_rejects_missing_invalid_and_empty_packages(
    tmp_path: Path,
) -> None:
    """REQ-026: Uninstalled/invalid/empty package specs fail closed exit 2 with 0 apt-mark calls."""
    recorded: list[tuple[str, ...]] = []
    env = HoldEnv(
        runner_env=RunnerEnv(
            runner=_state_runner(_SAMPLE_DPKG_STATES, recorded=recorded)
        )
    )
    cfg = default_config()

    with pytest.raises(MyAptError) as exc_act:
        execute_hold_action("pin", HoldRequest(("nginx",)), cfg, env)
    assert exc_act.value.exit_code == ExitCode.USAGE_ERROR

    with pytest.raises(MyAptError) as exc_empty:
        execute_hold_action("hold", HoldRequest(()), cfg, env)
    assert exc_empty.value.exit_code == ExitCode.USAGE_ERROR

    with pytest.raises(MyAptError) as exc_bad:
        execute_hold_action("hold", HoldRequest(("-oBad=1",)), cfg, env)
    assert exc_bad.value.exit_code == ExitCode.USAGE_ERROR

    with pytest.raises(MyAptError) as exc_miss:
        execute_hold_action("hold", HoldRequest(("nginx", "nonexistent-pkg")), cfg, env)
    assert exc_miss.value.exit_code == ExitCode.USAGE_ERROR
    assert exc_miss.value.data["missing"] == ["nonexistent-pkg"]
    assert not any(cmd[0] == "apt-mark" for cmd in recorded)


def test_req024_req027_cli_hold_unhold_context_and_capabilities(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-024 / REQ-027: context exposes held_count <=4KB, capabilities & CLI dispatch hold/unhold."""
    probe = SystemProbe(
        os_release_path=tmp_path / "missing-os",
        sources_list_path=tmp_path / "missing.list",
        sources_dir=tmp_path / "missing.d",
        lock_paths=(),
        runner=_state_runner(_SAMPLE_DPKG_STATES),
    )
    ctx = view_context(default_config(), probe)
    assert ctx["held_count"] == 2
    assert len(json.dumps(ctx, separators=(",", ":")).encode("utf-8")) <= 4096

    caps = view_capabilities(default_config())
    names = {item["name"] for item in caps["subcommands"]}
    assert "hold" in names
    assert "unhold" in names
    list_entry = next(item for item in caps["subcommands"] if item["name"] == "list")
    assert "--held" in list_entry["flags"]

    monkeypatch.setattr("myapt.safety._check_root_privileges", lambda *_a: None)
    monkeypatch.setattr(
        "myapt.cli.op_hold",
        lambda req, _cfg, env=None: {
            "action": "hold",
            "changed": list(req.packages),
            "already_in_state": [],
            "held_count": 1,
            "dry_run": req.dry_run,
            "log_path": "",
        },
    )
    monkeypatch.setattr(
        "myapt.cli.op_unhold",
        lambda req, _cfg, env=None: {
            "action": "unhold",
            "changed": list(req.packages),
            "already_in_state": [],
            "held_count": 0,
            "dry_run": req.dry_run,
            "log_path": "",
        },
    )

    rc_hold = main(["hold", "nginx", "--quiet-ok", "--json"], env={}, probe=probe)
    assert rc_hold == 0
    raw_hold = capsys.readouterr().out.strip()
    assert len(raw_hold.encode("utf-8")) <= 512
    hold_doc = json.loads(raw_hold)
    assert hold_doc["command"] == "hold"
    assert hold_doc["data"]["changed"] == ["nginx"]
    assert hold_doc["data"]["already_in_state"] == []
    assert hold_doc["data"]["held_count"] == 1
    assert hold_doc["data"]["dry_run"] is False
    assert hold_doc["data"]["log_path"] == ""

    rc_unhold = main(["unhold", "nginx", "--dry-run", "--json"], env={}, probe=probe)
    assert rc_unhold == 0
    unhold_doc = json.loads(capsys.readouterr().out)
    assert unhold_doc["command"] == "unhold"
    assert unhold_doc["data"]["dry_run"] is True


def test_req028_debian_trixie_and_ubuntu_resolute_matrix(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-028: Debian 13 (trixie) & Ubuntu 26.04 (resolute) os-release, zstd, and PPA matrix."""
    trixie_os = tmp_path / "os-trixie"
    trixie_os.write_text(
        'ID=debian\nVERSION_ID="13"\nVERSION_CODENAME=trixie\n', encoding="utf-8"
    )
    resolute_os = tmp_path / "os-resolute"
    resolute_os.write_text(
        'ID=ubuntu\nVERSION_ID="26.04"\nVERSION_CODENAME=resolute\nUBUNTU_CODENAME=resolute\n',
        encoding="utf-8",
    )

    for os_file, exp_distro, exp_code in (
        (trixie_os, "debian", "trixie"),
        (resolute_os, "ubuntu", "resolute"),
    ):
        probe = SystemProbe(
            os_release_path=os_file,
            sources_list_path=tmp_path / "missing.list",
            sources_dir=tmp_path / "missing.d",
            lock_paths=(),
            runner=_state_runner(""),
        )
        ctx = view_context(default_config(), probe)
        assert ctx["distro"] == exp_distro
        assert ctx["codename"] == exp_code

    # Ubuntu 26.04 (resolute) fails closed exit 2 when local dpkg lacks zstd support
    def _old_dpkg(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            list(spec.args),
            0,
            stdout="Debian 'dpkg' version 1.20.9 (amd64).\n",
            stderr="",
        )

    monkeypatch.setattr("myapt.repos._probe_ppa_suite", lambda *_a: "resolute")
    env_no_zstd = RepoEnv(
        os_release_path=resolute_os,
        sources_list_path=tmp_path / "s.list",
        sources_dir=tmp_path / "s.d",
        keyrings_dir=tmp_path / "k.d",
        runner=_old_dpkg,
    )
    with pytest.raises(MyAptError) as exc_zstd:
        add_ppa(
            PpaAddRequest("sinfallas/stuff", dry_run=True),
            default_config(),
            env=env_no_zstd,
        )
    assert exc_zstd.value.exit_code == ExitCode.USAGE_ERROR
    assert "zstd" in exc_zstd.value.message.lower()

    # Debian 13 (trixie) falling back to noble/jammy also fails closed exit 2 without zstd
    monkeypatch.setattr("myapt.repos._probe_ppa_suite", lambda *_a: "noble")
    env_trixie_no_zstd = RepoEnv(
        os_release_path=trixie_os,
        sources_list_path=tmp_path / "t.list",
        sources_dir=tmp_path / "t.d",
        keyrings_dir=tmp_path / "tk.d",
        runner=_old_dpkg,
    )
    with pytest.raises(MyAptError) as exc_trixie_zstd:
        add_ppa(
            PpaAddRequest("sinfallas/stuff", dry_run=True),
            default_config(),
            env=env_trixie_no_zstd,
        )
    assert exc_trixie_zstd.value.exit_code == ExitCode.USAGE_ERROR
    assert "zstd" in exc_trixie_zstd.value.message.lower()
