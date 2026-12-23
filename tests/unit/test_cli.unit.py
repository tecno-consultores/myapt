# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for CLI parsing, Dual-UX dispatch, and Wave-1 guardrails (REQ-001..005, REQ-013, REQ-015..018)."""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

import pytest

from myapt.cli import main
from myapt.errors import ExitCode
from myapt.models import AptCommandSpec
from myapt.views import SystemProbe

_CLI_STUB_OUTPUTS: dict[tuple[str, ...], str] = {
    ("dpkg", "--print-architecture"): "amd64\n",
    ("dpkg", "--version"): "version 1.22.6",
    ("dpkg", "--audit"): "",
    ("apt-cache", "search"): "curl - transfer tool\n",
    ("apt-cache", "policy"): "curl:\n  Installed: 8.5\n  Candidate: 8.5\n",
    ("dpkg-query", "-W"): "curl\t8.5\tinstall ok installed\n",
}
_DEFAULT_SIM_OUT = (
    "Inst curl (8.5 Ubuntu:24.04/noble [amd64])\nNeed to get 100 kB of archives.\n"
)


def _cli_stub_runner(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
    out = _CLI_STUB_OUTPUTS.get(spec.args[:2], _DEFAULT_SIM_OUT)
    return subprocess.CompletedProcess(list(spec.args), 0, out, "")


def _probe_for_cli(tmp_path: Path) -> SystemProbe:
    os_rel = tmp_path / "os-release"
    os_rel.write_text("ID=ubuntu\nVERSION_CODENAME=noble\n", encoding="utf-8")
    sources_dir = tmp_path / "sources.list.d"
    sources_dir.mkdir(exist_ok=True)
    keyrings_dir = tmp_path / "keyrings"
    keyrings_dir.mkdir(exist_ok=True)
    return SystemProbe(
        os_release_path=os_rel,
        sources_list_path=tmp_path / "sources.list",
        sources_dir=sources_dir,
        keyrings_dir=keyrings_dir,
        reboot_required_path=tmp_path / "reboot-required",
        apt_cache_dir=tmp_path,
        root_dir=tmp_path,
        proc_root=tmp_path / "no-proc",
        lock_paths=(),
        runner=_cli_stub_runner,
        which=lambda c: f"/usr/bin/{c}",
        disk_free_bytes=lambda _p: 1024 * 1024 * 1024,
    )


def test_req001_help_and_version_fast_english(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-001: --help exits 0 in <=2s strictly in English; bare invocation exits 0."""
    start = time.monotonic()
    with pytest.raises(SystemExit) as exc_help:
        main(["--help"], env={})
    elapsed = time.monotonic() - start
    assert exc_help.value.code == 0
    assert elapsed <= 2.0
    out = capsys.readouterr().out
    assert "Common options" in out
    assert "AI / Automation options" in out

    assert main([], env={}) == 0
    assert "usage: myapt" in capsys.readouterr().out

    with pytest.raises(SystemExit) as exc_ver:
        main(["--version"], env={})
    assert exc_ver.value.code == 0
    assert "myapt 0.1.0" in capsys.readouterr().out


def test_req003_req015_readonly_subcommands_dual_ux(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-003 / REQ-013 / REQ-015: All read-only subcommands emit valid minified JSON."""
    probe = _probe_for_cli(tmp_path)
    cfg = tmp_path / "cfg.toml"
    cfg.write_text("[defaults]\nmax_bytes = 4096\n", encoding="utf-8")
    cfg.chmod(0o644)

    commands = [
        ["--config", str(cfg), "capabilities", "--command", "repo", "--json"],
        ["--config", str(cfg), "--json", "context"],
        ["--config", str(cfg), "doctor", "--json"],
        ["--config", str(cfg), "plan", "install", "curl", "--json"],
        ["--config", str(cfg), "search", "curl", "--json"],
        ["--config", str(cfg), "policy", "curl", "--json"],
        ["--config", str(cfg), "list", "--installed", "--json"],
        ["--config", str(cfg), "list", "--upgradable", "--json"],
        ["--config", str(cfg), "list", "--manual", "--json"],
        ["--config", str(cfg), "list", "--security", "--json"],
        ["--config", str(cfg), "ppa", "list", "--json"],
        ["--config", str(cfg), "repo", "list", "--json"],
    ]
    for argv in commands:
        rc = main(argv, env={}, probe=probe)
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["schema_version"] == "1.0"
        assert payload["ok"] is True

    # MYAPT_JSON=1 without --json flag
    rc_env = main(
        ["--config", str(cfg), "context"], env={"MYAPT_JSON": "1"}, probe=probe
    )
    assert rc_env == 0
    assert json.loads(capsys.readouterr().out)["command"] == "context"

    # Human compact mode without --json
    rc_human = main(["--config", str(cfg), "context"], env={}, probe=probe)
    assert rc_human == 0
    assert "[OK] myapt context" in capsys.readouterr().out


def test_req003_req005_usage_and_max_bytes_errors(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-003 / REQ-005: Unknown flags, tiny --max-bytes, and bad package names exit 2."""
    probe = _probe_for_cli(tmp_path)
    rc_bad = main(["--unknown-flag", "--json"], env={}, probe=probe)
    assert rc_bad == ExitCode.USAGE_ERROR
    assert json.loads(capsys.readouterr().out)["exit_code"] == 2

    rc_tiny = main(["context", "--max-bytes", "32", "--json"], env={}, probe=probe)
    assert rc_tiny == ExitCode.USAGE_ERROR
    assert json.loads(capsys.readouterr().out)["exit_code"] == 2

    rc_inj = main(["install", "--", "-oBad=1", "--json"], env={}, probe=probe)
    assert rc_inj == ExitCode.USAGE_ERROR
    assert json.loads(capsys.readouterr().out)["exit_code"] == 2


def test_req016_req017_req018_mutating_guardrails_via_cli(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-016 / REQ-017 / REQ-018: CLI enforces READ_ONLY, HostGrid, non-TTY, and root."""
    probe = _probe_for_cli(tmp_path)
    agent_json = tmp_path / "agent.json"
    agent_json.write_text("{}", encoding="utf-8")
    cfg = tmp_path / "cfg.toml"
    cfg.write_text(
        f'[hostgrid]\nrespect_governance = true\nagent_config_path = "{agent_json}"\n',
        encoding="utf-8",
    )
    cfg.chmod(0o644)

    # Read-only blocks mutations immediately with exit 6
    rc_ro = main(
        ["--config", str(cfg), "update", "--json"],
        env={"MYAPT_READ_ONLY": "1"},
        probe=probe,
    )
    assert rc_ro == ExitCode.GUARDRAIL_BLOCKED
    assert json.loads(capsys.readouterr().out)["data"]["guardrail"] == "read_only"

    # HostGrid blocks upgrade with exit 6
    rc_hg = main(["--config", str(cfg), "upgrade", "--json"], env={}, probe=probe)
    assert rc_hg == ExitCode.GUARDRAIL_BLOCKED
    assert (
        json.loads(capsys.readouterr().out)["data"]["guardrail"]
        == "hostgrid_managed_host"
    )

    # Non-root install fails fast with exit 6
    monkeypatch.setattr("os.geteuid", lambda: 1000)
    rc_root = main(
        ["--config", str(cfg), "install", "curl", "--json"], env={}, probe=probe
    )
    assert rc_root == ExitCode.GUARDRAIL_BLOCKED
    assert json.loads(capsys.readouterr().out)["data"]["guardrail"] == "root_required"

    # Dry-run init succeeds without root; root init writes config.toml
    init_target = tmp_path / "out" / "config.toml"
    rc_dry = main(
        ["init", "--config", str(init_target), "--dry-run", "--json"],
        env={},
        probe=probe,
    )
    assert rc_dry == 0
    assert json.loads(capsys.readouterr().out)["data"]["dry_run"] is True
    assert not init_target.exists()

    monkeypatch.setattr("os.geteuid", lambda: 0)
    rc_init = main(
        ["init", "--config", str(init_target), "--json"],
        env={},
        probe=probe,
    )
    assert rc_init == 0
    assert json.loads(capsys.readouterr().out)["data"]["written"] is True
    assert init_target.exists()

    # Wave 2-3 backend placeholder returns structured exit 1 after guardrails pass
    rc_wave = main(
        [
            "--config",
            str(cfg),
            "agent-init",
            "--write",
            str(tmp_path / "AGENTS.md"),
            "--json",
        ],
        env={},
        probe=probe,
    )
    assert rc_wave == ExitCode.GENERIC_ERROR
    assert json.loads(capsys.readouterr().out)["exit_code"] == 1
