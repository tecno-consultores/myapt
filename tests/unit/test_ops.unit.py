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
    InstallRequest,
    LoggingConfig,
    MyAptConfig,
    RemoveRequest,
    UpgradeRequest,
)
from myapt.ops import (
    OpsEnv,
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
