# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for APT lifecycle ops and G5 packaging invariants (REQ-014, REQ-017, REQ-021)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import tomllib
from pathlib import Path

import pytest

from myapt.apt_runner import RunnerEnv
from myapt.cli import main
from myapt.downloader import DownloadEnv
from myapt.errors import ExitCode, MyAptError
from myapt.models import (
    AptCommandSpec,
    AutoremoveRequest,
    DownloadConfig,
    FixRequest,
    InstallRequest,
    LoggingConfig,
    MyAptConfig,
    PlanResult,
    RemoveRequest,
    UpgradeRequest,
)
from myapt.ops import (
    OpsEnv,
    _apply_upgrade,
    _UpgradePlan,
    op_autoremove,
    op_clean,
    op_fix,
    op_install,
    op_remove,
    op_update,
    op_upgrade,
)


def _fake_ops_run(
    spec: AptCommandSpec,
    cache_dir: Path,
    calls: list[tuple[str, ...]],
    outputs: dict[str, str],
) -> subprocess.CompletedProcess[str]:
    calls.append(spec.args)
    if "clean" in spec.args or "autoclean" in spec.args:
        for deb in cache_dir.glob("*.deb"):
            deb.unlink()
        return subprocess.CompletedProcess(list(spec.args), 0, "", "")
    joined = " ".join(spec.args)
    matched = next((out for key, out in outputs.items() if key in joined), "")
    return subprocess.CompletedProcess(list(spec.args), 0, matched, "")


def _make_ops_env(
    tmp_path: Path,
    calls: list[tuple[str, ...]],
    outputs: dict[str, str],
) -> OpsEnv:
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    log_dir = tmp_path / "logs"
    return OpsEnv(
        runner_env=RunnerEnv(
            runner=lambda spec: _fake_ops_run(spec, cache_dir, calls, outputs),
            which=lambda _c: None,
            reboot_required_path=tmp_path / "no-reboot",
            log_dir_override=log_dir,
        ),
        download_env=DownloadEnv(
            cache_dir=cache_dir,
            auth_conf_file=tmp_path / "no-auth",
            auth_conf_dir=tmp_path / "no-auth.d",
            apt_conf_file=tmp_path / "no-apt",
            apt_conf_dir=tmp_path / "no-apt.d",
            allow_loopback=True,
            sleep_fn=lambda _s: None,
        ),
    )


def test_req014_install_no_auto_update_and_optin_update_clean(tmp_path: Path) -> None:
    """REQ-014: install skips update by default; --update --clean runs single-call flow."""
    calls: list[tuple[str, ...]] = []
    blob = b"cached-deb-bytes"
    sha = hashlib.sha256(blob).hexdigest()
    env = _make_ops_env(
        tmp_path,
        calls,
        {
            "-s install": "Inst curl (8.5 Ubuntu:24.04/noble [amd64])\n",
            "--print-uris": f"'http://127.0.0.1/curl.deb' curl.deb {len(blob)} SHA256:{sha}\n",
        },
    )
    (env.download_env.cache_dir / "curl.deb").write_bytes(blob)
    cfg = MyAptConfig(logging=LoggingConfig(dir=str(tmp_path / "logs")))

    # Default install does NOT call apt-get update
    res = op_install(InstallRequest(("curl",)), cfg, env=env)
    assert res["installed"] == 1
    assert res["services_to_restart"] == []
    assert res["download_engine"] == "stdlib"
    assert not any("update" in c for c in calls)
    assert any("--no-download" in c for c in calls)

    # Dry-run writes 0 log files and download-only with apt-native runs apt-get --download-only
    dry_log_dir = tmp_path / "dry-logs"
    dry_env = _make_ops_env(
        tmp_path / "dry",
        [],
        {"-s install": "Inst curl (8.5 Ubuntu:24.04/noble [amd64])\n"},
    )
    dry_env = OpsEnv(
        runner_env=RunnerEnv(
            runner=dry_env.runner_env.runner,
            which=lambda _c: None,
            reboot_required_path=tmp_path / "no-reboot",
            log_dir_override=dry_log_dir,
        ),
        download_env=dry_env.download_env,
    )
    dry = op_install(InstallRequest(("curl",), dry_run=True), cfg, env=dry_env)
    assert dry["dry_run"] is True
    assert not dry_log_dir.exists()

    dl_only = op_install(InstallRequest(("curl",), download_only=True), cfg, env=env)
    assert dl_only["download_only"] is True

    native_calls: list[tuple[str, ...]] = []
    native_env = _make_ops_env(
        tmp_path / "native-dl",
        native_calls,
        {
            "-s install": "Inst curl (8.5 Ubuntu:24.04/noble [amd64])\n",
            "--print-uris": "'http://127.0.0.1/curl.deb' curl.deb 16 MD5SUM:deadbeef\n",
        },
    )
    dl_native = op_install(
        InstallRequest(("curl",), download_only=True), cfg, env=native_env
    )
    assert dl_native["download_only"] is True
    assert dl_native["download_engine"] == "apt-native"
    assert any("--download-only" in c for c in native_calls)

    # Opt-in --update --clean invokes update AND frees cached .deb bytes
    calls.clear()
    res_uc = op_install(
        InstallRequest(("curl",), update=True, clean=True, no_recommends=True),
        cfg,
        env=env,
    )
    assert any("update" in c for c in calls)
    assert any("--no-install-recommends" in c for c in calls)
    assert res_uc["freed_bytes"] == len(blob)


def test_req014_upgrade_remove_autoremove_clean_fix_and_cli(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-014 / REQ-017: Lifecycle ops execute non-interactively and respect guardrails."""
    calls: list[tuple[str, ...]] = []
    env = _make_ops_env(
        tmp_path,
        calls,
        {
            "-s upgrade": "Inst openssl [3.0] (3.1 Ubuntu:24.04/noble-security [amd64])\n",
            "-s install --only-upgrade": (
                "Inst openssl [3.0] (3.1 Ubuntu:24.04/noble-security [amd64])\n"
            ),
            "-s full-upgrade": "Inst openssl [3.0] (3.1 Ubuntu:24.04/noble-security [amd64])\n",
            "-s remove": "Remv old-pkg [1.0]\n",
            "-s purge": "Purg old-pkg [1.0]\n",
            "-s autoremove": "Remv orphan-pkg [1.0]\n",
            "--print-uris": "",
        },
    )
    cfg = MyAptConfig(logging=LoggingConfig(dir=str(tmp_path / "logs")))

    assert op_update(cfg, dry_run=True, env=env)["dry_run"] is True
    upd = op_update(cfg, env=env)
    assert upd["updated"] is True
    assert upd["upgradable"] == 1
    assert upd["security_upgradable"] == 1

    assert op_upgrade(UpgradeRequest(dry_run=True), cfg, env=env)["dry_run"] is True
    upg = op_upgrade(UpgradeRequest(security_only=True), cfg, env=env)
    assert upg["upgraded"] == 1
    assert op_upgrade(UpgradeRequest(full=True), cfg, env=env)["upgraded"] == 1

    # E-02: Non-security removal in full `-s upgrade` must NOT block `--security-only`
    sec_env = _make_ops_env(
        tmp_path / "sec-only",
        [],
        {
            "-s upgrade": (
                "Inst openssl [3.0] (3.1 Ubuntu:24.04/noble-security [amd64])\n"
                "Remv unrelated-nonsec [1.0]\n"
            ),
            "-s install --only-upgrade": (
                "Inst openssl [3.0] (3.1 Ubuntu:24.04/noble-security [amd64])\n"
            ),
            "--print-uris": "",
        },
    )
    assert (
        op_upgrade(UpgradeRequest(security_only=True), cfg, env=sec_env)["upgraded"]
        == 1
    )
    assert (
        op_upgrade(
            UpgradeRequest(security_only=True),
            cfg,
            env=_make_ops_env(tmp_path / "nosec", [], {"-s upgrade": ""}),
        )["upgraded"]
        == 0
    )

    # No-op upgrade when 0 packages upgradable
    empty_env = _make_ops_env(tmp_path / "empty", [], {"-s upgrade": ""})
    assert op_upgrade(UpgradeRequest(), cfg, env=empty_env)["upgraded"] == 0

    assert (
        op_remove(RemoveRequest(("old-pkg",), dry_run=True), cfg, env=env)["dry_run"]
        is True
    )
    rm = op_remove(
        RemoveRequest(("old-pkg",), purge=True, autoremove=True), cfg, env=env
    )
    assert rm["removed"] == 1
    assert rm["purged"] is True

    assert (
        op_autoremove(AutoremoveRequest(dry_run=True), cfg, env=env)["dry_run"] is True
    )
    auto = op_autoremove(AutoremoveRequest(purge=True), cfg, env=env)
    assert auto["removed"] == 1

    (env.download_env.cache_dir / "temp.deb").write_bytes(b"0123456789")
    assert op_clean(cfg, dry_run=True, env=env)["reclaimable_bytes"] == 10
    cleaned = op_clean(cfg, autoclean=True, env=env)
    assert cleaned["freed_bytes"] == 10

    assert op_fix(cfg, dry_run=True, env=env)["dry_run"] is True
    assert op_fix(cfg, env=env)["fixed"] is True

    # op_fix blocks unexpected removals and protected packages (H-03)
    fix_rm_env = _make_ops_env(
        tmp_path / "fix-guard", [], {"-s -f install": "Remv openssh-server [1:9.6]\n"}
    )
    with pytest.raises(MyAptError) as exc_fix_prot:
        op_fix(cfg, env=fix_rm_env)
    assert exc_fix_prot.value.exit_code == ExitCode.GUARDRAIL_BLOCKED
    assert exc_fix_prot.value.data["guardrail"] == "protected_packages"

    from myapt.models import FixRequest

    assert (
        op_fix(
            cfg,
            request=FixRequest(allow_removals=True, allow_protected=True),
            env=fix_rm_env,
        )["fixed"]
        is True
    )

    # Unexpected removal guardrail blocks install before download
    rm_env = _make_ops_env(
        tmp_path / "guard", [], {"-s install": "Inst new (1.0)\nRemv victim [1.0]\n"}
    )
    with pytest.raises(MyAptError) as exc_rm:
        op_install(InstallRequest(("new",)), cfg, env=rm_env)
    assert exc_rm.value.exit_code == ExitCode.GUARDRAIL_BLOCKED

    # Hermetic CLI dispatch wiring for lifecycle ops under root (with explicit root-exempt dry-run or config)
    hg_cfg = tmp_path / "hermetic.toml"
    hg_cfg.write_text(
        f'[hostgrid]\nrespect_governance = false\nagent_config_path = "{tmp_path / "no-hg.json"}"\n',
        encoding="utf-8",
    )
    hg_cfg.chmod(0o644)
    monkeypatch.setattr("myapt.cli.OpsEnv", lambda: env)
    monkeypatch.setattr("myapt.config._check_root_owner_and_group", lambda *_a: None)
    monkeypatch.setattr("os.geteuid", lambda: 0)
    for argv in (
        ["--config", str(hg_cfg), "update", "--json"],
        ["--config", str(hg_cfg), "install", "curl", "--dry-run", "--json"],
        ["--config", str(hg_cfg), "upgrade", "--dry-run", "--json"],
        ["--config", str(hg_cfg), "remove", "old-pkg", "--yes", "--dry-run", "--json"],
        ["--config", str(hg_cfg), "autoremove", "--yes", "--dry-run", "--json"],
        ["--config", str(hg_cfg), "clean", "--dry-run", "--json"],
        ["--config", str(hg_cfg), "fix", "--dry-run", "--json"],
    ):
        rc = main(argv, env={})
        assert rc == 0
        assert json.loads(capsys.readouterr().out)["ok"] is True


def test_req021_packaging_guard_g5_invariants() -> None:
    """REQ-021: Verify .deb-only Launchpad PPA Guard G5 invariants (Architecture: all, 0 aria2/gnupg/debconf)."""
    pyproj = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
    assert pyproj["build-system"]["requires"] == ["setuptools>=61.0"]
    assert pyproj["project"]["license"] == {"text": "MIT"}
    assert pyproj["project"]["dependencies"] == []
    assert pyproj["project"]["scripts"]["myapt"] == "myapt.cli:main"

    control = Path("debian/control").read_text(encoding="utf-8")
    dep_section = control.split("Description:", 1)[0].lower()
    assert "Architecture: all" in control
    assert "python3 (>= 3.11)" in control
    for forbidden in ("aria2", "software-properties-common", "gnupg", "debconf"):
        assert forbidden not in dep_section

    rules = Path("debian/rules").read_text(encoding="utf-8")
    assert "PYBUILD_NAME=myapt" in rules
    assert "PYBUILD_DISABLE=test" in rules
    assert not Path("debian/templates").exists()
    assert not Path("debian/config").exists()


def test_req004_req014_req017_op_fix_live_order_and_dry_run_readonly(
    tmp_path: Path,
) -> None:
    """REQ-004/014/017: Live op_fix runs dpkg --force-conf* --configure -a before -s -f install; dry-run stays RO."""
    cfg = MyAptConfig(logging=LoggingConfig(dir=str(tmp_path / "logs")))

    # Live order: dpkg --force-confdef --force-confold --configure -a -> -s -f install -> -y -f install
    live_calls: list[tuple[str, ...]] = []
    live_env = _make_ops_env(tmp_path / "live", live_calls, {})
    res = op_fix(cfg, env=live_env)
    assert res["fixed"] is True
    assert len(live_calls) == 3
    assert live_calls[0] == (
        "dpkg",
        "--force-confdef",
        "--force-confold",
        "--configure",
        "-a",
    )
    assert live_calls[1][0] == "apt-get"
    assert live_calls[1][-3:] == ("-s", "-f", "install")
    assert live_calls[2][0] == "apt-get"
    assert live_calls[2][-3:] == ("-y", "-f", "install")

    # Guardrail blocks -y -f install AFTER dpkg --configure -a and -s -f install
    guard_calls: list[tuple[str, ...]] = []
    guard_env = _make_ops_env(
        tmp_path / "guard",
        guard_calls,
        {"-s -f install": "Remv victim-pkg [1.0]\n"},
    )
    with pytest.raises(MyAptError) as exc_rm:
        op_fix(cfg, env=guard_env)
    assert exc_rm.value.exit_code == ExitCode.GUARDRAIL_BLOCKED
    assert exc_rm.value.data["guardrail"] == "unexpected_removals"
    assert len(guard_calls) == 2
    assert guard_calls[0][0] == "dpkg"
    assert guard_calls[1][-3:] == ("-s", "-f", "install")

    # Dry-run stays strictly read-only (0 dpkg calls, 0 log writes) and still enforces guards
    dry_calls: list[tuple[str, ...]] = []
    dry_log_dir = tmp_path / "fix-dry-logs"
    dry_base = _make_ops_env(tmp_path / "dry", dry_calls, {})
    dry_env = OpsEnv(
        runner_env=RunnerEnv(
            runner=dry_base.runner_env.runner,
            which=lambda _c: None,
            reboot_required_path=tmp_path / "no-reboot",
            log_dir_override=dry_log_dir,
        ),
        download_env=dry_base.download_env,
    )
    dry_res = op_fix(cfg, request=FixRequest(dry_run=True), env=dry_env)
    assert dry_res["dry_run"] is True
    assert len(dry_calls) == 1
    assert dry_calls[0][-3:] == ("-s", "-f", "install")
    assert not dry_log_dir.exists()

    # Failing dpkg --configure -a stops immediately at stage="dpkg"
    fail_calls: list[tuple[str, ...]] = []

    def _fail_dpkg(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        fail_calls.append(spec.args)
        return subprocess.CompletedProcess(
            list(spec.args), 1, "", "dpkg: error processing package broken\n"
        )

    fail_env = OpsEnv(
        runner_env=RunnerEnv(
            runner=_fail_dpkg,
            which=lambda _c: None,
            log_dir_override=tmp_path / "fail-logs",
        )
    )
    with pytest.raises(MyAptError) as exc_dpkg:
        op_fix(cfg, env=fail_env)
    assert exc_dpkg.value.exit_code == ExitCode.GENERIC_ERROR
    assert exc_dpkg.value.data["stage"] == "dpkg"
    assert len(fail_calls) == 1


def _find_call_with_token(
    calls: list[tuple[str, ...]],
    token: str,
) -> tuple[str, ...]:
    for call in calls:
        if token in call:
            return call
    raise AssertionError(f"Missing expected token {token!r} in {calls!r}")


def test_req014_req017_op_upgrade_security_only_targets_and_kept_back(
    tmp_path: Path,
) -> None:
    """REQ-014/017: security_only passes initial targets (not transitive deps) and keeps kept_back."""
    cfg = MyAptConfig(logging=LoggingConfig(dir=str(tmp_path / "logs")))
    calls: list[tuple[str, ...]] = []
    env = _make_ops_env(
        tmp_path / "transitive",
        calls,
        {
            "-s upgrade": (
                "The following packages have been kept back:\n"
                "  linux-generic\n"
                "Inst openssl [3.0] (3.1 Ubuntu:24.04/noble-security [amd64])\n"
                "Inst curl [8.0] (8.1 Ubuntu:24.04/noble-updates [amd64])\n"
            ),
            "-s install --only-upgrade": (
                "Inst libssl3 [3.0] (3.1 Ubuntu:24.04/noble-security [amd64])\n"
                "Inst openssl [3.0] (3.1 Ubuntu:24.04/noble-security [amd64])\n"
            ),
            "--print-uris": "",
        },
    )
    upg = op_upgrade(UpgradeRequest(security_only=True), cfg, env=env)
    assert upg["upgraded"] == 2
    uri_call = _find_call_with_token(calls, "--print-uris")
    exec_call = _find_call_with_token(calls, "--no-download")
    assert uri_call[-4:] == ("install", "--only-upgrade", "--", "openssl")
    assert exec_call[-4:] == ("install", "--only-upgrade", "--", "openssl")
    assert "libssl3" not in uri_call
    assert "libssl3" not in exec_call

    # Empty security upgrade preserves kept_back in dry-run and skips execution in live mode
    empty_calls: list[tuple[str, ...]] = []
    empty_env = _make_ops_env(
        tmp_path / "empty-sec",
        empty_calls,
        {
            "-s upgrade": (
                "The following packages have been kept back:\n"
                "  linux-generic linux-headers-generic\n"
                "Inst curl [8.0] (8.1 Ubuntu:24.04/noble-updates [amd64])\n"
                "Remv unrelated-pkg [1.0]\n"
            ),
        },
    )
    dry_empty = op_upgrade(
        UpgradeRequest(security_only=True, dry_run=True), cfg, env=empty_env
    )
    assert dry_empty["dry_run"] is True
    assert dry_empty["to_upgrade"] == []
    assert dry_empty["to_remove"] == []
    assert dry_empty["kept_back"] == ["linux-generic", "linux-headers-generic"]

    empty_calls.clear()
    live_empty = op_upgrade(UpgradeRequest(security_only=True), cfg, env=empty_env)
    assert live_empty["upgraded"] == 0
    assert len(empty_calls) == 1

    # Direct empty security_targets guard prevents empty `install --only-upgrade --`
    guard_calls: list[tuple[str, ...]] = []
    guard_env = _make_ops_env(tmp_path / "empty-target", guard_calls, {})
    noop = _apply_upgrade(
        UpgradeRequest(security_only=True),
        _UpgradePlan(PlanResult("upgrade", to_install=("side-pkg",)), ()),
        cfg,
        guard_env,
    )
    assert noop["installed"] == 1
    assert guard_calls == []


def test_req014_req017_req018_cli_flag_forwarding_lifecycle(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-014/017/018: CLI forwards all lifecycle flags and HostGrid --allow-managed-host."""
    agent_json = tmp_path / "agent.json"
    agent_json.write_text('{"enrolled":true}\n', encoding="utf-8")
    cfg_file = tmp_path / "hg.toml"
    cfg_file.write_text(
        f'[hostgrid]\nrespect_governance = true\nagent_config_path = "{agent_json}"\n',
        encoding="utf-8",
    )
    cfg_file.chmod(0o644)
    monkeypatch.setattr("myapt.config._check_root_owner_and_group", lambda *_a: None)
    monkeypatch.setattr("os.geteuid", lambda: 0)

    captured: dict[str, object] = {}

    def _cap(name: str, val: object) -> dict[str, object]:
        captured[name] = val
        return {"ok_stub": name}

    monkeypatch.setattr(
        "myapt.cli.op_install", lambda req, _c, env=None: _cap("install", req)
    )
    monkeypatch.setattr(
        "myapt.cli.op_upgrade", lambda req, _c, env=None: _cap("upgrade", req)
    )
    monkeypatch.setattr(
        "myapt.cli.op_remove", lambda req, _c, env=None: _cap("remove", req)
    )
    monkeypatch.setattr(
        "myapt.cli.op_autoremove", lambda req, _c, env=None: _cap("autoremove", req)
    )
    monkeypatch.setattr(
        "myapt.cli.op_clean",
        lambda _c, *, autoclean=False, dry_run=False, env=None: _cap(
            "clean", (autoclean, dry_run)
        ),
    )
    monkeypatch.setattr(
        "myapt.cli.op_fix",
        lambda _c, *, dry_run=False, request=None, env=None: _cap("fix", request),
    )

    cases = [
        [
            "--config",
            str(cfg_file),
            "install",
            "curl",
            "--update",
            "--clean",
            "--no-recommends",
            "--download-only",
            "--allow-removals",
            "--allow-protected",
            "--json",
        ],
        [
            "--config",
            str(cfg_file),
            "upgrade",
            "--full",
            "--security-only",
            "--allow-removals",
            "--allow-protected",
            "--allow-managed-host",
            "--json",
        ],
        [
            "--config",
            str(cfg_file),
            "remove",
            "curl",
            "--purge",
            "--autoremove",
            "--yes",
            "--allow-protected",
            "--allow-managed-host",
            "--json",
        ],
        [
            "--config",
            str(cfg_file),
            "autoremove",
            "--purge",
            "--yes",
            "--allow-protected",
            "--allow-managed-host",
            "--json",
        ],
        ["--config", str(cfg_file), "clean", "--autoclean", "--json"],
        [
            "--config",
            str(cfg_file),
            "fix",
            "--allow-removals",
            "--allow-protected",
            "--allow-managed-host",
            "--json",
        ],
    ]
    for argv in cases:
        assert main(argv, env={}) == 0
        assert json.loads(capsys.readouterr().out)["ok"] is True

    assert captured["install"] == InstallRequest(
        packages=("curl",),
        update=True,
        clean=True,
        no_recommends=True,
        download_only=True,
        allow_removals=True,
        allow_protected=True,
        dry_run=False,
    )
    assert captured["upgrade"] == UpgradeRequest(
        full=True,
        security_only=True,
        allow_removals=True,
        allow_protected=True,
        dry_run=False,
    )
    assert captured["remove"] == RemoveRequest(
        packages=("curl",),
        purge=True,
        autoremove=True,
        allow_protected=True,
        dry_run=False,
    )
    assert captured["autoremove"] == AutoremoveRequest(
        purge=True, allow_protected=True, dry_run=False
    )
    assert captured["clean"] == (True, False)
    assert captured["fix"] == FixRequest(
        allow_removals=True, allow_protected=True, dry_run=False
    )


def test_req014_ops_native_install_and_dry_update_skip(tmp_path: Path) -> None:
    """REQ-014: Live apt-native install omits --no-download; dry-run skips --update."""
    cfg = MyAptConfig(logging=LoggingConfig(dir=str(tmp_path / "logs")))
    native_calls: list[tuple[str, ...]] = []
    native_env = _make_ops_env(
        tmp_path / "native-live",
        native_calls,
        {
            "-s install": "Inst curl (8.5 Ubuntu:24.04/noble [amd64])\n",
            "--print-uris": "'http://127.0.0.1/curl.deb' curl.deb 16 MD5SUM:deadbeef\n",
        },
    )
    inst = op_install(InstallRequest(("curl",)), cfg, env=native_env)
    assert inst["download_engine"] == "apt-native"
    install_cmd = native_calls[-1]
    assert "-y" in install_cmd
    assert "--no-download" not in install_cmd

    dry_u_calls: list[tuple[str, ...]] = []
    dry_u_env = _make_ops_env(
        tmp_path / "dry-upd",
        dry_u_calls,
        {"-s install": "Inst curl (8.5 Ubuntu:24.04/noble [amd64])\n"},
    )
    op_install(InstallRequest(("curl",), update=True, dry_run=True), cfg, env=dry_u_env)
    assert all("update" not in c for c in dry_u_calls)


def test_req014_ops_plain_variants_and_failed_update_check(tmp_path: Path) -> None:
    """REQ-014: Cover non-purge remove/autoremove, plain clean, missing cache, and update-check fail."""
    cfg = MyAptConfig(logging=LoggingConfig(dir=str(tmp_path / "logs")))
    plain_calls: list[tuple[str, ...]] = []
    plain_env = _make_ops_env(
        tmp_path / "plain",
        plain_calls,
        {
            "-s remove": "Remv old-pkg [1.0]\n",
            "-s autoremove": "Remv orphan-pkg [1.0]\n",
        },
    )
    (plain_env.download_env.cache_dir / "keep.txt").write_bytes(b"ignore-me")
    (plain_env.download_env.cache_dir / "pkg.deb").write_bytes(b"12345")
    assert op_clean(cfg, dry_run=True, env=plain_env)["reclaimable_bytes"] == 5
    clean_res = op_clean(cfg, autoclean=False, env=plain_env)
    assert clean_res["autoclean"] is False
    assert clean_res["freed_bytes"] == 5
    assert plain_calls[-1][-1] == "clean"

    rm = op_remove(RemoveRequest(("old-pkg",)), cfg, env=plain_env)
    assert rm["purged"] is False
    assert plain_calls[-1][-3:] == ("remove", "--", "old-pkg")

    auto = op_autoremove(AutoremoveRequest(), cfg, env=plain_env)
    assert auto["purged"] is False
    assert plain_calls[-1][-1] == "autoremove"

    def _upd_check_fail(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        rc = 100 if "-s" in spec.args else 0
        return subprocess.CompletedProcess(list(spec.args), rc, "", "")

    no_cache_env = OpsEnv(
        runner_env=RunnerEnv(
            runner=_upd_check_fail,
            which=lambda _c: None,
            log_dir_override=tmp_path / "u-logs",
        ),
        download_env=DownloadEnv(cache_dir=tmp_path / "missing-cache"),
    )
    assert op_clean(cfg, dry_run=True, env=no_cache_env)["reclaimable_bytes"] == 0
    upd_res = op_update(cfg, env=no_cache_env)
    assert upd_res["upgradable"] == 0
    assert upd_res["security_upgradable"] == 0


def test_req014_download_only_native_includes_log_path_and_duration(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-014: apt-native --download-only includes native log_path and updated duration_ms."""
    from myapt.models import AptRunOutcome

    cfg = MyAptConfig(logging=LoggingConfig(dir=str(tmp_path / "logs")))
    native_calls: list[tuple[str, ...]] = []
    native_env = _make_ops_env(
        tmp_path / "native-dl-meta",
        native_calls,
        {
            "-s install": "Inst curl (8.5 Ubuntu:24.04/noble [amd64])\n",
            "--print-uris": "'http://127.0.0.1/curl.deb' curl.deb 16 MD5SUM:deadbeef\n",
        },
    )
    res = op_install(InstallRequest(("curl",), download_only=True), cfg, env=native_env)
    assert res["download_only"] is True
    assert res["download_engine"] == "apt-native"
    assert res["log_path"] != ""
    assert Path(res["log_path"]).is_file()
    assert isinstance(res["duration_ms"], int)
    assert res["duration_ms"] >= 0

    fake_native_log = str(tmp_path / "native-dl.log")
    monkeypatch.setattr(
        "myapt.ops._execute_native_download_only",
        lambda *_a: AptRunOutcome(0, "", "", fake_native_log, 77),
    )
    res2 = op_install(
        InstallRequest(("curl",), download_only=True), cfg, env=native_env
    )
    assert res2["log_path"] == fake_native_log
    assert res2["duration_ms"] >= 77


def test_req013_req014_dry_run_enriches_download_bytes(tmp_path: Path) -> None:
    """REQ-013 / REQ-014: install and upgrade --dry-run enrich download_bytes via --print-uris."""
    cfg = MyAptConfig(logging=LoggingConfig(dir=str(tmp_path / "logs")))
    dry_log_dir = tmp_path / "dry-logs"
    base_env = _make_ops_env(
        tmp_path / "dry-enrich",
        [],
        {
            "-s install": "Inst curl (8.5 Ubuntu:24.04/noble [amd64])\n",
            "-s upgrade": (
                "Inst openssl [3.0] (3.1 Ubuntu:24.04/noble-security [amd64])\n"
            ),
            "--print-uris": (
                "'https://deb.debian.org/pool/curl.deb' curl.deb 245000 SHA256:abcd\n"
            ),
        },
    )
    env = OpsEnv(
        runner_env=RunnerEnv(
            runner=base_env.runner_env.runner,
            which=lambda _c: None,
            reboot_required_path=tmp_path / "no-reboot",
            log_dir_override=dry_log_dir,
        ),
        download_env=base_env.download_env,
    )
    dry_inst = op_install(InstallRequest(("curl",), dry_run=True), cfg, env=env)
    assert dry_inst["dry_run"] is True
    assert dry_inst["download_bytes"] == 245000
    assert not dry_log_dir.exists()

    dry_upg = op_upgrade(UpgradeRequest(dry_run=True), cfg, env=env)
    assert dry_upg["dry_run"] is True
    assert dry_upg["download_bytes"] == 245000
    assert not dry_log_dir.exists()

    sec_env = _make_ops_env(
        tmp_path / "dry-sec-enrich",
        [],
        {
            "-s upgrade": (
                "Inst openssl [3.0] (3.1 Ubuntu:24.04/noble-security [amd64])\n"
            ),
            "-s install --only-upgrade": (
                "Inst openssl [3.0] (3.1 Ubuntu:24.04/noble-security [amd64])\n"
            ),
            "--print-uris": (
                "'https://security.ubuntu.com/openssl.deb' openssl.deb 120000 SHA256:ef01\n"
            ),
        },
    )
    dry_sec = op_upgrade(
        UpgradeRequest(security_only=True, dry_run=True), cfg, env=sec_env
    )
    assert dry_sec["dry_run"] is True
    assert dry_sec["download_bytes"] == 120000


def test_req014_op_fix_dpkg_dep_only_proceeds_but_lock_and_postinst_fail(
    tmp_path: Path,
) -> None:
    """REQ-014: op_fix proceeds past dependency-only dpkg failure, fails fast on lock/postinst."""
    cfg = MyAptConfig(logging=LoggingConfig(dir=str(tmp_path / "logs")))

    dep_calls: list[tuple[str, ...]] = []
    dep_stderr = (
        "dpkg: dependency problems prevent configuration of pkg-a:\n"
        " pkg-a depends on pkg-b; however:\n"
        "  Package pkg-b is not installed.\n\n"
        "dpkg: error processing package pkg-a (--configure):\n"
        " dependency problems - leaving unconfigured\n"
    )

    def _dep_only_runner(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        dep_calls.append(spec.args)
        if spec.args[0] == "dpkg":
            return subprocess.CompletedProcess(list(spec.args), 1, "", dep_stderr)
        return subprocess.CompletedProcess(list(spec.args), 0, "", "")

    dep_env = OpsEnv(
        runner_env=RunnerEnv(
            runner=_dep_only_runner,
            which=lambda _c: None,
            reboot_required_path=tmp_path / "no-reboot",
            log_dir_override=tmp_path / "dep-logs",
        )
    )
    fixed = op_fix(cfg, env=dep_env)
    assert fixed["fixed"] is True
    assert len(dep_calls) == 3
    assert dep_calls[0][0] == "dpkg"
    assert dep_calls[1][-3:] == ("-s", "-f", "install")
    assert dep_calls[2][-3:] == ("-y", "-f", "install")

    fatal_cases = (
        (
            "postinst",
            dep_stderr
            + "dpkg: error processing package pkg-c (--configure):\n"
            + " installed pkg-c package post-installation script subprocess returned error exit status 1\n",
        ),
        (
            "lock",
            dep_stderr
            + "dpkg: error: dpkg frontend lock was locked by another process with pid 777\n",
        ),
        (
            "proc-err",
            dep_stderr
            + "dpkg: error processing package pkg-d (--configure):\n"
            + " corrupt archive metadata\n",
        ),
    )
    for label, err_text in fatal_cases:
        seen: list[tuple[str, ...]] = []

        def _fail_runner(
            spec: AptCommandSpec,
            *,
            _seen: list[tuple[str, ...]] = seen,
            _err: str = err_text,
        ) -> subprocess.CompletedProcess[str]:
            _seen.append(spec.args)
            return subprocess.CompletedProcess(list(spec.args), 1, "", _err)

        fail_env = OpsEnv(
            runner_env=RunnerEnv(
                runner=_fail_runner,
                which=lambda _c: None,
                proc_root=tmp_path / "no-proc",
                lock_paths=(),
                log_dir_override=tmp_path / f"fail-{label}",
            )
        )
        with pytest.raises(MyAptError) as exc_fatal:
            op_fix(cfg, env=fail_env)
        assert exc_fatal.value.exit_code == ExitCode.GENERIC_ERROR
        assert len(seen) == 1


def test_req014_op_fix_dry_run_interrupted_and_zero_op_log_path(
    tmp_path: Path,
) -> None:
    """REQ-014: op_fix --dry-run reports interrupted dpkg cleanly; 0-op upgrade & stdlib download-only emit log_path."""
    cfg = MyAptConfig(logging=LoggingConfig(dir=str(tmp_path / "logs")))

    def _interrupted_runner(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            list(spec.args),
            100,
            "",
            "E: dpkg was interrupted, you must manually run 'dpkg --configure -a'.\n",
        )

    int_env = OpsEnv(
        runner_env=RunnerEnv(
            runner=_interrupted_runner,
            which=lambda _c: None,
            log_dir_override=tmp_path / "logs-int",
        )
    )
    dry_fix = op_fix(cfg, dry_run=True, env=int_env)
    assert dry_fix["dry_run"] is True
    assert dry_fix["needs_dpkg_configure"] is True

    # 0-op op_upgrade includes log_path == ""
    noop_env = _make_ops_env(tmp_path / "noop-upg", [], {})
    upg_noop = op_upgrade(UpgradeRequest(), cfg, env=noop_env)
    assert upg_noop["upgraded"] == 0
    assert upg_noop["log_path"] == ""

    # stdlib --download-only includes log_path == ""
    dl_only_env = _make_ops_env(
        tmp_path / "dl-only",
        [],
        {"-s install": "Inst curl (8.5 Debian:13/trixie [amd64])\n"},
    )
    dl_res = op_install(
        InstallRequest(("curl",), download_only=True), cfg, env=dl_only_env
    )
    assert dl_res["download_only"] is True
    assert dl_res["log_path"] == ""


def test_req014_op_fix_fetches_missing_deps_via_stdlib_and_enforces_https(
    tmp_path: Path,
) -> None:
    """REQ-014 / REQ-009: op_fix with missing deps fetches via stdlib, uses fix-apt label, and enforces require_https."""
    blob = b"missing-dep-deb-bytes" * 8
    digest = hashlib.sha256(blob).hexdigest()
    cache_dir = tmp_path / "fix-cache"
    cache_dir.mkdir()
    (cache_dir / "missing-dep_1.0_all.deb").write_bytes(blob)
    recorded: list[tuple[str, ...]] = []

    def _fix_runner(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        recorded.append(spec.args)
        joined = " ".join(spec.args)
        if spec.args[0] == "dpkg":
            return subprocess.CompletedProcess(list(spec.args), 0, "", "")
        if "-s" in spec.args and "-f" in spec.args:
            return subprocess.CompletedProcess(
                list(spec.args),
                0,
                "Inst missing-dep (1.0 Debian:13/trixie [amd64])\n",
                "",
            )
        if "--print-uris" in spec.args:
            uri = f"'http://mirror.example.com/missing-dep_1.0_all.deb' missing-dep_1.0_all.deb {len(blob)} SHA256:{digest}\n"
            return subprocess.CompletedProcess(list(spec.args), 0, uri, "")
        assert "--no-download" in joined
        return subprocess.CompletedProcess(list(spec.args), 0, "fixed\n", "")

    log_dir = tmp_path / "fix-logs"
    env = OpsEnv(
        runner_env=RunnerEnv(
            runner=_fix_runner,
            which=lambda _c: None,
            reboot_required_path=tmp_path / "no-reboot",
            log_dir_override=log_dir,
        ),
        download_env=DownloadEnv(
            cache_dir=cache_dir,
            auth_conf_file=tmp_path / "no-auth",
            auth_conf_dir=tmp_path / "no-auth.d",
            apt_conf_file=tmp_path / "no-apt",
            apt_conf_dir=tmp_path / "no-apt.d",
            resolver=lambda _h, _p: ["93.184.216.34"],
        ),
    )
    cfg = MyAptConfig(logging=LoggingConfig(dir=str(log_dir)))
    res = op_fix(cfg, env=env)
    assert res["fixed"] is True
    assert res["installed"] == 1
    assert res["download_engine"] == "stdlib"
    assert res["cached_bytes"] == len(blob)
    assert "fix-apt" in Path(res["log_path"]).name
    assert any("--print-uris" in cmd for cmd in recorded)
    assert any("--no-download" in cmd and "-f" in cmd for cmd in recorded)

    # Uncached plaintext HTTP dep under require_https=True MUST fail closed with exit 4
    (cache_dir / "missing-dep_1.0_all.deb").unlink()
    https_cfg = MyAptConfig(
        download=DownloadConfig(require_https=True),
        logging=LoggingConfig(dir=str(log_dir)),
    )
    with pytest.raises(MyAptError) as exc_https:
        op_fix(https_cfg, env=env)
    assert exc_https.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
