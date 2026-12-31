# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for CLI parsing, Dual-UX dispatch, and Wave-1 guardrails (REQ-001..005, REQ-013, REQ-015..018)."""

from __future__ import annotations

import json
import runpy
import subprocess
import sys
import time
from pathlib import Path

import pytest

from myapt import __version__
from myapt.cli import main
from myapt.errors import ExitCode, MyAptError
from myapt.models import AptCommandSpec, PpaAddRequest, RepoAddRequest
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

    assert main(["--json"], env={}) == 0
    help_doc = json.loads(capsys.readouterr().out)
    assert help_doc["command"] == "help"
    assert help_doc["ok"] is True

    with pytest.raises(SystemExit) as exc_ver:
        main(["--version"], env={})
    assert exc_ver.value.code == 0
    assert f"myapt {__version__}" in capsys.readouterr().out

    with pytest.raises(SystemExit) as exc_sub_ver:
        main(["context", "--version"], env={})
    assert exc_sub_ver.value.code == 0
    assert f"myapt {__version__}" in capsys.readouterr().out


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
    """REQ-003 / REQ-005: Unknown flags, bad --max-bytes, bad packages exit 2 with right command."""
    probe = _probe_for_cli(tmp_path)
    cfg = tmp_path / "cfg.toml"
    cfg.write_text("[defaults]\nmax_bytes = 4096\n", encoding="utf-8")
    cfg.chmod(0o644)

    rc_bad = main(
        ["--config", str(cfg), "--unknown-flag", "--json"], env={}, probe=probe
    )
    assert rc_bad == ExitCode.USAGE_ERROR
    assert json.loads(capsys.readouterr().out)["exit_code"] == 2

    rc_tiny = main(
        ["--config", str(cfg), "context", "--max-bytes", "32", "--json"],
        env={},
        probe=probe,
    )
    assert rc_tiny == ExitCode.USAGE_ERROR
    err_tiny = json.loads(capsys.readouterr().out)
    assert err_tiny["exit_code"] == 2
    assert err_tiny["command"] == "context"

    rc_huge = main(
        ["--config", str(cfg), "context", "--max-bytes", "9999999", "--json"],
        env={},
        probe=probe,
    )
    assert rc_huge == ExitCode.USAGE_ERROR
    assert json.loads(capsys.readouterr().out)["exit_code"] == 2

    rc_inj = main(
        ["--config", str(cfg), "install", "--json", "--", "-oBad=1"],
        env={},
        probe=probe,
    )
    assert rc_inj == ExitCode.USAGE_ERROR
    inj_doc = json.loads(capsys.readouterr().out)
    assert inj_doc["exit_code"] == 2
    assert inj_doc["command"] == "install"

    # --quiet-ok without --json emits compact <=512B JSON on success
    rc_q = main(
        ["--config", str(cfg), "capabilities", "--quiet-ok"], env={}, probe=probe
    )
    assert rc_q == 0
    q_raw = capsys.readouterr().out.strip()
    assert len(q_raw.encode("utf-8")) <= 512
    assert json.loads(q_raw)["ok"] is True

    # capabilities --max-bytes 1800 trims subcommands instead of collapsing to empty
    rc_cap_trim = main(
        ["--config", str(cfg), "capabilities", "--max-bytes", "1800", "--json"],
        env={},
        probe=probe,
    )
    assert rc_cap_trim == 0
    cap_raw = capsys.readouterr().out.strip()
    assert len(cap_raw.encode("utf-8")) <= 1800
    cap_doc = json.loads(cap_raw)
    assert cap_doc["data"]["truncated"] is True
    assert "subcommands" in cap_doc["data"]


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

    # Read-only blocks mutations immediately with exit 6 and reports canonical command (not config path)
    rc_ro = main(
        ["--config", str(cfg), "update", "--json"],
        env={"MYAPT_READ_ONLY": "1"},
        probe=probe,
    )
    assert rc_ro == ExitCode.GUARDRAIL_BLOCKED
    ro_doc = json.loads(capsys.readouterr().out)
    assert ro_doc["command"] == "update"
    assert ro_doc["data"]["guardrail"] == "read_only"

    # HostGrid blocks upgrade AND fix with exit 6
    for blocked in ("upgrade", "fix"):
        rc_hg = main(["--config", str(cfg), blocked, "--json"], env={}, probe=probe)
        assert rc_hg == ExitCode.GUARDRAIL_BLOCKED
        hg_doc = json.loads(capsys.readouterr().out)
        assert hg_doc["command"] == blocked
        assert hg_doc["data"]["guardrail"] == "hostgrid_managed_host"

    # Non-root install fails fast with exit 6
    monkeypatch.setattr("os.geteuid", lambda: 1000)
    rc_root = main(
        ["--config", str(cfg), "install", "curl", "--json"], env={}, probe=probe
    )
    assert rc_root == ExitCode.GUARDRAIL_BLOCKED
    assert json.loads(capsys.readouterr().out)["data"]["guardrail"] == "root_required"

    # Non-root init targeting /etc/myapt/config.toml fails fast with exit 6; user path succeeds
    rc_sys_init = main(["init", "--json"], env={}, probe=probe)
    assert rc_sys_init == ExitCode.GUARDRAIL_BLOCKED
    assert json.loads(capsys.readouterr().out)["data"]["guardrail"] == "root_required"

    # Dry-run init succeeds without root; MYAPT_CONFIG + init --force repairs broken config!
    init_target = tmp_path / "out" / "config.toml"
    rc_dry = main(
        ["init", "--config", str(init_target), "--dry-run", "--json"],
        env={},
        probe=probe,
    )
    assert rc_dry == 0
    assert json.loads(capsys.readouterr().out)["data"]["dry_run"] is True
    assert not init_target.exists()

    init_target.parent.mkdir(parents=True, exist_ok=True)
    init_target.write_text("broken = [\n", encoding="utf-8")
    init_target.chmod(0o666)
    rc_repair = main(
        ["init", "--force", "--json"],
        env={"MYAPT_CONFIG": str(init_target)},
        probe=probe,
    )
    assert rc_repair == 0
    assert json.loads(capsys.readouterr().out)["data"]["written"] is True
    assert (init_target.stat().st_mode & 0o777) == 0o644

    # agent-init --write works; --check --write works even under MYAPT_READ_ONLY=1
    agents_file = tmp_path / "AGENTS.md"
    rc_agent = main(
        ["--config", str(cfg), "agent-init", "--write", str(agents_file), "--json"],
        env={},
        probe=probe,
    )
    assert rc_agent == 0
    agent_doc = json.loads(capsys.readouterr().out)
    assert agent_doc["command"] == "agent-init --write"
    assert agent_doc["data"]["updated"] is True
    assert agents_file.exists()

    rc_chk_ro = main(
        [
            "--config",
            str(cfg),
            "agent-init",
            "--check",
            "--write",
            str(agents_file),
            "--json",
        ],
        env={"MYAPT_READ_ONLY": "1"},
        probe=probe,
    )
    assert rc_chk_ro == 0
    chk_doc = json.loads(capsys.readouterr().out)
    assert chk_doc["command"] == "agent-init"
    assert chk_doc["data"]["present"] is True

    # Unexpected internal exception still produces valid JSON envelope (exit 1, no traceback)
    def boom(*_args: object, **_kwargs: object) -> object:
        raise RuntimeError("boom-secret http://u:dummy-pw-999@10.0.0.1:3142")

    monkeypatch.setattr("myapt.cli.view_capabilities", boom)
    rc_boom = main(
        ["--config", str(cfg), "capabilities", "--max-bytes", "300", "--json"],
        env={},
        probe=probe,
    )
    assert rc_boom == ExitCode.GENERIC_ERROR
    boom_raw = capsys.readouterr().out.strip()
    assert len(boom_raw.encode("utf-8")) <= 300
    boom_doc = json.loads(boom_raw)
    assert boom_doc["ok"] is False
    assert "dummy-pw-999" not in boom_raw


def test_req016_init_blocked_by_config_read_only(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-016: Valid config with [safety].read_only = true blocks init and init --force."""
    probe = _probe_for_cli(tmp_path)
    ro_cfg = tmp_path / "ro-config.toml"
    original = "[safety]\nread_only = true\n"
    ro_cfg.write_text(original, encoding="utf-8")
    ro_cfg.chmod(0o644)

    for argv, env in (
        (["init", "--config", str(ro_cfg), "--json"], {}),
        (["init", "--config", str(ro_cfg), "--force", "--json"], {}),
        (["init", "--force", "--json"], {"MYAPT_CONFIG": str(ro_cfg)}),
    ):
        rc = main(argv, env=env, probe=probe)
        assert rc == ExitCode.GUARDRAIL_BLOCKED
        doc = json.loads(capsys.readouterr().out)
        assert doc["command"] == "init"
        assert doc["data"]["guardrail"] == "read_only"
        assert ro_cfg.read_text(encoding="utf-8") == original


@pytest.mark.parametrize(
    ("raw_argv", "expected_cmd"),
    [
        (("update", "--json"), "update"),
        (("install", "curl", "--json"), "install"),
        (("upgrade", "--json"), "upgrade"),
        (("remove", "curl", "--yes", "--json"), "remove"),
        (("autoremove", "--yes", "--json"), "autoremove"),
        (("clean", "--json"), "clean"),
        (("fix", "--json"), "fix"),
        (("hold", "curl", "--json"), "hold"),
        (("unhold", "curl", "--json"), "unhold"),
        (("ppa", "add", "sinfallas/stuff", "--json"), "ppa add"),
        (("ppa", "remove", "sinfallas/stuff", "--json"), "ppa remove"),
        (
            (
                "repo",
                "add",
                "demo",
                "--uri",
                "https://repo.example.com",
                "--suite",
                "noble",
                "--components",
                "main",
                "--key-file",
                "{key_file}",
                "--json",
            ),
            "repo add",
        ),
        (("repo", "remove", "demo", "--json"), "repo remove"),
        (("init", "--force", "--json"), "init"),
        (("agent-init", "--write", "{agents_file}", "--json"), "agent-init --write"),
    ],
)
def test_req016_read_only_env_blocks_all_mutating_commands(
    raw_argv: tuple[str, ...],
    expected_cmd: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-016: MYAPT_READ_ONLY=1 blocks every mutating command with exit 6 and 0 writes."""
    probe = _probe_for_cli(tmp_path)
    cfg = tmp_path / "cfg.toml"
    cfg.write_text("[defaults]\nmax_bytes = 4096\n", encoding="utf-8")
    cfg.chmod(0o644)
    init_target = tmp_path / "unwritten-init.toml"
    agents_file = tmp_path / "AGENTS.md"
    key_file = tmp_path / "demo.asc"
    cfg_path = init_target if expected_cmd == "init" else cfg
    rendered = [
        tok.format(agents_file=str(agents_file), key_file=str(key_file))
        for tok in raw_argv
    ]
    rc = main(
        ["--config", str(cfg_path), *rendered],
        env={"MYAPT_READ_ONLY": "1"},
        probe=probe,
    )
    assert rc == ExitCode.GUARDRAIL_BLOCKED
    doc = json.loads(capsys.readouterr().out)
    assert doc["command"] == expected_cmd
    assert doc["data"]["guardrail"] == "read_only"
    assert not init_target.exists()
    assert not agents_file.exists()


def test_req010_ppa_add_and_remove_dispatch_via_cli(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-010: ppa add and ppa remove dispatch through cli.main with post-add update."""
    probe = _probe_for_cli(tmp_path)
    cfg = tmp_path / "cfg.toml"
    cfg.write_text("[defaults]\nmax_bytes = 4096\n", encoding="utf-8")
    cfg.chmod(0o644)
    monkeypatch.setattr("myapt.safety._check_root_privileges", lambda *_a, **_k: None)

    seen_add: list[PpaAddRequest] = []
    seen_rm: list[tuple[str, bool, bool]] = []
    update_calls: list[int] = []

    def fake_add_ppa(
        req: PpaAddRequest,
        _config: object,
        *,
        env: object = None,
    ) -> dict[str, object]:
        _ = env
        seen_add.append(req)
        return {"ppa": req.slug, "suite": req.suite or "noble"}

    def fake_remove_ppa(
        slug: str,
        *,
        keep_key: bool = False,
        dry_run: bool = False,
        env: object = None,
    ) -> dict[str, object]:
        _ = env
        seen_rm.append((slug, keep_key, dry_run))
        return {"ppa": slug, "key_removed": not keep_key}

    def fake_op_update(_config: object, *, env: object = None) -> dict[str, object]:
        _ = env
        update_calls.append(1)
        return {"updated": True}

    monkeypatch.setattr("myapt.cli.add_ppa", fake_add_ppa)
    monkeypatch.setattr("myapt.cli.remove_ppa", fake_remove_ppa)
    monkeypatch.setattr("myapt.cli.op_update", fake_op_update)

    rc_add = main(
        [
            "--config",
            str(cfg),
            "ppa",
            "add",
            "sinfallas/stuff",
            "--suite",
            "noble",
            "--json",
        ],
        env={},
        probe=probe,
    )
    assert rc_add == 0
    add_doc = json.loads(capsys.readouterr().out)
    assert add_doc["command"] == "ppa add"
    assert add_doc["data"]["updated"] is True
    assert seen_add[-1] == PpaAddRequest(
        slug="sinfallas/stuff", suite="noble", dry_run=False
    )
    assert len(update_calls) == 1

    rc_noup = main(
        [
            "--config",
            str(cfg),
            "ppa",
            "add",
            "sinfallas/stuff",
            "--no-update",
            "--json",
        ],
        env={},
        probe=probe,
    )
    assert rc_noup == 0
    assert "updated" not in json.loads(capsys.readouterr().out)["data"]
    assert len(update_calls) == 1

    rc_rm = main(
        [
            "--config",
            str(cfg),
            "ppa",
            "remove",
            "sinfallas/stuff",
            "--keep-key",
            "--json",
        ],
        env={},
        probe=probe,
    )
    assert rc_rm == 0
    rm_doc = json.loads(capsys.readouterr().out)
    assert rm_doc["command"] == "ppa remove"
    assert rm_doc["data"]["key_removed"] is False
    assert seen_rm == [("sinfallas/stuff", True, False)]

    def fail_update(_config: object, *, env: object = None) -> dict[str, object]:
        _ = env
        raise MyAptError(ExitCode.GENERIC_ERROR, "apt update failed")

    monkeypatch.setattr("myapt.cli.op_update", fail_update)
    rc_partial = main(
        ["--config", str(cfg), "ppa", "add", "sinfallas/stuff", "--json"],
        env={},
        probe=probe,
    )
    assert rc_partial == ExitCode.PARTIAL_OR_MISSING
    partial_doc = json.loads(capsys.readouterr().out)
    assert partial_doc["data"]["updated"] is False
    assert "apt update failed" in partial_doc["data"]["update_error"]


def test_req012_repo_add_and_remove_dispatch_via_cli(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-012: repo add/remove dispatch with key-url, fingerprint, arch, and post-add update."""
    probe = _probe_for_cli(tmp_path)
    cfg = tmp_path / "cfg.toml"
    cfg.write_text("[defaults]\nmax_bytes = 4096\n", encoding="utf-8")
    cfg.chmod(0o644)
    monkeypatch.setattr("myapt.safety._check_root_privileges", lambda *_a, **_k: None)

    fpr = "A" * 40
    seen_reqs: list[RepoAddRequest] = []
    update_calls: list[int] = []

    def fake_add_repo(req: RepoAddRequest, *, env: object = None) -> dict[str, object]:
        _ = env
        seen_reqs.append(req)
        return {"name": req.name, "uri": req.uri, "fingerprint": req.key_fingerprint}

    def fake_remove_repo(
        name: str,
        *,
        keep_key: bool = False,
        dry_run: bool = False,
        env: object = None,
    ) -> dict[str, object]:
        _ = (keep_key, dry_run, env)
        return {"name": name, "key_removed": True}

    def fake_op_update(_config: object, *, env: object = None) -> dict[str, object]:
        _ = env
        update_calls.append(1)
        return {"updated": True}

    monkeypatch.setattr("myapt.cli.add_repo", fake_add_repo)
    monkeypatch.setattr("myapt.cli.remove_repo", fake_remove_repo)
    monkeypatch.setattr("myapt.cli.op_update", fake_op_update)

    base_args = [
        "--config",
        str(cfg),
        "repo",
        "add",
        "vendor",
        "--uri",
        "https://repo.example.com/apt",
        "--suite",
        "noble",
        "--components",
        "main,contrib",
        "--key-url",
        "https://repo.example.com/key.asc",
        "--key-fingerprint",
        fpr,
        "--arch",
        "amd64",
    ]
    rc_add = main([*base_args, "--json"], env={}, probe=probe)
    assert rc_add == 0
    doc_add = json.loads(capsys.readouterr().out)
    assert doc_add["command"] == "repo add"
    assert doc_add["data"]["updated"] is True
    assert len(update_calls) == 1
    assert seen_reqs[-1] == RepoAddRequest(
        name="vendor",
        uri="https://repo.example.com/apt",
        suite="noble",
        components=("main", "contrib"),
        key_url="https://repo.example.com/key.asc",
        key_fingerprint=fpr,
        key_file=None,
        arch="amd64",
        dry_run=False,
    )

    rc_noup = main([*base_args, "--no-update", "--json"], env={}, probe=probe)
    assert rc_noup == 0
    assert "updated" not in json.loads(capsys.readouterr().out)["data"]
    assert len(update_calls) == 1

    rc_rm = main(
        ["--config", str(cfg), "repo", "remove", "vendor", "--json"],
        env={},
        probe=probe,
    )
    assert rc_rm == 0
    assert json.loads(capsys.readouterr().out)["data"]["name"] == "vendor"


def test_req018_hostgrid_blocks_day2_and_allows_override_and_install(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-018: HostGrid blocks upgrade/remove/autoremove/fix, allows --allow-managed-host & install."""
    probe = _probe_for_cli(tmp_path)
    agent_json = tmp_path / "agent.json"
    agent_json.write_text("{}", encoding="utf-8")
    cfg = tmp_path / "cfg.toml"
    cfg.write_text(
        f'[hostgrid]\nrespect_governance = true\nagent_config_path = "{agent_json}"\n',
        encoding="utf-8",
    )
    cfg.chmod(0o644)
    monkeypatch.setattr("myapt.safety._check_root_privileges", lambda *_a, **_k: None)
    monkeypatch.setattr("myapt.cli.op_upgrade", lambda *_a, **_k: {"upgraded": 1})
    monkeypatch.setattr("myapt.cli.op_remove", lambda *_a, **_k: {"removed": 1})
    monkeypatch.setattr("myapt.cli.op_install", lambda *_a, **_k: {"installed": 1})
    monkeypatch.setattr("myapt.cli.op_hold", lambda *_a, **_k: {"changed": ["curl"]})
    monkeypatch.setattr("myapt.cli.op_unhold", lambda *_a, **_k: {"changed": ["curl"]})

    for blocked_argv, expected_cmd in (
        (["upgrade", "--json"], "upgrade"),
        (["remove", "curl", "--yes", "--json"], "remove"),
        (["autoremove", "--yes", "--json"], "autoremove"),
        (["fix", "--json"], "fix"),
        (["hold", "curl", "--json"], "hold"),
        (["unhold", "curl", "--json"], "unhold"),
    ):
        rc = main(["--config", str(cfg), *blocked_argv], env={}, probe=probe)
        assert rc == ExitCode.GUARDRAIL_BLOCKED
        doc = json.loads(capsys.readouterr().out)
        assert doc["command"] == expected_cmd
        assert doc["data"]["guardrail"] == "hostgrid_managed_host"

    for allowed_argv, expected_cmd in (
        (["hold", "curl", "--allow-managed-host", "--json"], "hold"),
        (["unhold", "curl", "--allow-managed-host", "--json"], "unhold"),
    ):
        rc_allow = main(["--config", str(cfg), *allowed_argv], env={}, probe=probe)
        assert rc_allow == 0
        assert json.loads(capsys.readouterr().out)["command"] == expected_cmd

    rc_bad_hold = main(
        [
            "--config",
            str(cfg),
            "hold",
            "--allow-managed-host",
            "--",
            "-oBad=1",
            "--json",
        ],
        env={},
        probe=probe,
    )
    assert rc_bad_hold == ExitCode.USAGE_ERROR
    capsys.readouterr()

    rc_upg_ok = main(
        ["--config", str(cfg), "upgrade", "--allow-managed-host", "--json"],
        env={},
        probe=probe,
    )
    assert rc_upg_ok == 0
    assert json.loads(capsys.readouterr().out)["data"]["upgraded"] == 1

    rc_rm_ok = main(
        [
            "--config",
            str(cfg),
            "remove",
            "curl",
            "--yes",
            "--allow-managed-host",
            "--json",
        ],
        env={},
        probe=probe,
    )
    assert rc_rm_ok == 0
    assert json.loads(capsys.readouterr().out)["data"]["removed"] == 1

    rc_inst_ok = main(
        ["--config", str(cfg), "install", "curl", "--json"],
        env={},
        probe=probe,
    )
    assert rc_inst_ok == 0
    assert json.loads(capsys.readouterr().out)["data"]["installed"] == 1


def test_req017_non_tty_remove_and_autoremove_via_cli(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-017: Non-TTY remove and autoremove require --yes (exit 6 without, exit 0 with)."""
    probe = _probe_for_cli(tmp_path)
    cfg = tmp_path / "cfg.toml"
    cfg.write_text("[defaults]\nmax_bytes = 4096\n", encoding="utf-8")
    cfg.chmod(0o644)
    monkeypatch.setattr("myapt.safety._check_root_privileges", lambda *_a, **_k: None)
    monkeypatch.setattr("myapt.cli._is_stdin_tty", lambda: False)
    monkeypatch.setattr("myapt.cli.op_remove", lambda *_a, **_k: {"removed": 1})
    monkeypatch.setattr("myapt.cli.op_autoremove", lambda *_a, **_k: {"removed": 2})

    for argv, expected_cmd in (
        (["remove", "curl", "--json"], "remove"),
        (["autoremove", "--json"], "autoremove"),
    ):
        rc = main(["--config", str(cfg), *argv], env={}, probe=probe)
        assert rc == ExitCode.GUARDRAIL_BLOCKED
        doc = json.loads(capsys.readouterr().out)
        assert doc["command"] == expected_cmd
        assert doc["data"]["guardrail"] == "non_tty_confirmation"

    rc_rm = main(
        ["--config", str(cfg), "remove", "curl", "--yes", "--json"],
        env={},
        probe=probe,
    )
    assert rc_rm == 0
    assert json.loads(capsys.readouterr().out)["data"]["removed"] == 1

    rc_auto = main(
        ["--config", str(cfg), "autoremove", "--yes", "--json"],
        env={},
        probe=probe,
    )
    assert rc_auto == 0
    assert json.loads(capsys.readouterr().out)["data"]["removed"] == 2


def test_req003_cli_human_stderr_pretty_no_color_and_interrupt(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-003: Human errors go to stderr; --pretty, --no-color, KeyboardInterrupt, BrokenPipe work."""
    probe = _probe_for_cli(tmp_path)
    cfg = tmp_path / "cfg.toml"
    cfg.write_text("[defaults]\nmax_bytes = 4096\n", encoding="utf-8")
    cfg.chmod(0o644)

    rc_err = main(
        ["--config", str(cfg), "install", "--", "-oBad=1"], env={}, probe=probe
    )
    captured = capsys.readouterr()
    assert rc_err == ExitCode.USAGE_ERROR
    assert captured.out == ""
    assert "[FAIL] myapt install (exit 2)" in captured.err

    rc_pretty = main(
        ["--config", str(cfg), "context", "--json", "--pretty"],
        env={},
        probe=probe,
    )
    assert rc_pretty == 0
    pretty_raw = capsys.readouterr().out
    assert "\n  " in pretty_raw
    pretty_doc = json.loads(pretty_raw)
    assert pretty_doc["errors"] == []
    assert pretty_doc["hints"] == []

    rc_nc = main(["--config", str(cfg), "context", "--no-color"], env={}, probe=probe)
    assert rc_nc == 0
    nc_out = capsys.readouterr().out
    assert "[OK] myapt context" in nc_out
    assert "\x1b[" not in nc_out

    def raise_kb(*_a: object, **_k: object) -> object:
        raise KeyboardInterrupt

    monkeypatch.setattr("myapt.cli.view_context", raise_kb)
    rc_kb = main(["--config", str(cfg), "context", "--json"], env={}, probe=probe)
    assert rc_kb == ExitCode.GENERIC_ERROR
    kb_doc = json.loads(capsys.readouterr().out)
    assert kb_doc["ok"] is False
    assert "interrupted" in kb_doc["errors"][0].lower()

    def raise_pipe(*_a: object, **_k: object) -> object:
        raise BrokenPipeError

    monkeypatch.setattr("myapt.cli.view_context", raise_pipe)
    rc_pipe = main(["--config", str(cfg), "context", "--json"], env={}, probe=probe)
    assert rc_pipe == ExitCode.OK


def test_req004_req015_cli_list_security_forwards_custom_config(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-004 / REQ-015: CLI list --security forwards --config lock timeout to apt-get."""
    cfg = tmp_path / "custom.toml"
    cfg.write_text("[defaults]\nlock_timeout_sec = 15\n", encoding="utf-8")
    cfg.chmod(0o644)

    captured: list[tuple[str, ...]] = []

    def recording_runner(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        captured.append(spec.args)
        return subprocess.CompletedProcess(
            list(spec.args),
            0,
            "Inst openssl [1.0] (1.1 Debian:12/bookworm-security [amd64])\n",
            "",
        )

    base = _probe_for_cli(tmp_path)
    probe = SystemProbe(
        os_release_path=base.os_release_path,
        sources_list_path=base.sources_list_path,
        sources_dir=base.sources_dir,
        keyrings_dir=base.keyrings_dir,
        reboot_required_path=base.reboot_required_path,
        apt_cache_dir=base.apt_cache_dir,
        root_dir=base.root_dir,
        proc_root=base.proc_root,
        lock_paths=(),
        runner=recording_runner,
        which=base.which,
        disk_free_bytes=base.disk_free_bytes,
    )
    rc = main(
        ["--config", str(cfg), "list", "--security", "--json"],
        env={},
        probe=probe,
    )
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["command"] == "list"
    assert doc["data"]["items"] == [{"name": "openssl"}]
    assert len(captured) == 1
    assert "DPkg::Lock::Timeout=15" in captured[0]


def test_req015_req020_exit5_doctor_and_agent_init_diagnostics(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-015 / REQ-020: Exit-5 doctor and agent-init --check emit errors, hints, and stderr."""
    cfg = tmp_path / "cfg.toml"
    cfg.write_text("[defaults]\nmax_bytes = 4096\n", encoding="utf-8")
    cfg.chmod(0o644)

    base = _probe_for_cli(tmp_path)
    bad_probe = SystemProbe(
        os_release_path=base.os_release_path,
        sources_list_path=base.sources_list_path,
        sources_dir=base.sources_dir,
        keyrings_dir=base.keyrings_dir,
        reboot_required_path=base.reboot_required_path,
        apt_cache_dir=base.apt_cache_dir,
        root_dir=base.root_dir,
        proc_root=base.proc_root,
        lock_paths=(),
        runner=base.runner,
        which=lambda _c: None,
        disk_free_bytes=base.disk_free_bytes,
    )

    rc_doc_json = main(
        ["--config", str(cfg), "doctor", "--json"], env={}, probe=bad_probe
    )
    assert rc_doc_json == ExitCode.PARTIAL_OR_MISSING
    doc_payload = json.loads(capsys.readouterr().out)
    assert doc_payload["ok"] is False
    assert doc_payload["errors"]
    assert "apt_get" in doc_payload["errors"][0]
    assert doc_payload["hints"]

    rc_doc_human = main(["--config", str(cfg), "doctor"], env={}, probe=bad_probe)
    doc_cap = capsys.readouterr()
    assert rc_doc_human == ExitCode.PARTIAL_OR_MISSING
    assert doc_cap.out == ""
    assert "[FAIL] myapt doctor (exit 5)" in doc_cap.err
    assert "apt_get" in doc_cap.err
    assert "hint:" in doc_cap.err

    missing_md = tmp_path / "MISSING_AGENTS.md"
    rc_chk_json = main(
        [
            "--config",
            str(cfg),
            "agent-init",
            "--check",
            "--write",
            str(missing_md),
            "--json",
        ],
        env={},
        probe=base,
    )
    assert rc_chk_json == ExitCode.PARTIAL_OR_MISSING
    chk_payload = json.loads(capsys.readouterr().out)
    assert chk_payload["command"] == "agent-init"
    assert chk_payload["ok"] is False
    assert str(missing_md) in chk_payload["errors"][0]
    assert f"myapt agent-init --write {missing_md}" in chk_payload["hints"][0]

    rc_chk_human = main(
        ["--config", str(cfg), "agent-init", "--check", "--write", str(missing_md)],
        env={},
        probe=base,
    )
    chk_cap = capsys.readouterr()
    assert rc_chk_human == ExitCode.PARTIAL_OR_MISSING
    assert chk_cap.out == ""
    assert "[FAIL] myapt agent-init (exit 5)" in chk_cap.err
    assert str(missing_md) in chk_cap.err
    assert "myapt agent-init --write" in chk_cap.err

    rc_emit = main(["--config", str(cfg), "agent-init", "--json"], env={}, probe=base)
    assert rc_emit == 0
    assert json.loads(capsys.readouterr().out)["command"] == "agent-init"


def test_req003_early_argv_scanning_and_bare_max_bytes_validation(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """REQ-003: Early argv scanners honor --/value flags/nested commands; bare --max-bytes validates range."""
    from myapt._cli_parser import early_json_options, guess_command

    opts = early_json_options(["search", "--", "--json", "--max-bytes", "512"], {})
    assert opts.json_output is False
    assert opts.max_bytes == 4096

    last_mb = early_json_options(
        ["--max-bytes", "512", "--max-bytes", "1024", "context"], {}
    )
    assert last_mb.max_bytes == 1024
    assert guess_command(["ppa", "add", "--bad", "--json"]) == "ppa add"
    assert guess_command(["repo", "remove", "demo"]) == "repo remove"

    rc_bad = main(
        ["--max-bytes", "10", "--json"], env={}, probe=_probe_for_cli(tmp_path)
    )
    assert rc_bad == ExitCode.USAGE_ERROR
    err_doc = json.loads(capsys.readouterr().out)
    assert err_doc["ok"] is False
    assert err_doc["exit_code"] == int(ExitCode.USAGE_ERROR)


def test_req003_cli_broken_pipe_on_stdout_write_returns_ok(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-003: BrokenPipeError raised during stdout write exits cleanly with 0."""
    probe = _probe_for_cli(tmp_path)
    cfg = tmp_path / "cfg.toml"
    cfg.write_text("[defaults]\nmax_bytes = 4096\n", encoding="utf-8")
    cfg.chmod(0o644)

    class _BrokenPipeStream:
        def write(self, _text: str) -> int:
            raise BrokenPipeError("broken pipe")

        def flush(self) -> None:
            pass

    monkeypatch.setattr(sys, "stdout", _BrokenPipeStream())
    rc_ok = main(["--config", str(cfg), "context", "--json"], env={}, probe=probe)
    assert rc_ok == int(ExitCode.OK)

    rc_err = main(
        ["--config", str(cfg), "install", "--json", "--", "-oBad=1"],
        env={},
        probe=probe,
    )
    assert rc_err == int(ExitCode.USAGE_ERROR)


def test_req001_python_module_entrypoint(monkeypatch: pytest.MonkeyPatch) -> None:
    """REQ-001: python -m myapt delegates sys.argv[1:] to myapt.cli.main and exits 0."""
    seen: list[list[str]] = []

    def fake_main(argv: list[str] | None = None) -> int:
        seen.append(list(argv or []))
        return 0

    monkeypatch.setattr("myapt.cli.main", fake_main)
    monkeypatch.setattr(sys, "argv", ["myapt", "context", "--json"])
    with pytest.raises(SystemExit) as exc_info:
        runpy.run_module("myapt", run_name="__main__")
    assert exc_info.value.code == 0
    assert seen == [["context", "--json"]]
