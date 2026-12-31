# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit proofs for myapt v0.2.2 polish & edge hardening (REQ-029, REQ-030, REQ-031, REQ-032)."""

from __future__ import annotations

import subprocess
import urllib.request
from pathlib import Path

import pytest

from myapt import __version__
from myapt._net_policy import GLOBAL_HTTPS_POLICY, validate_url
from myapt._queries import _PRIORITY_LINE_RE
from myapt._sources import collect_apt_sources
from myapt._sysinfo import probe_dpkg_zstd, read_os_release_fields
from myapt.agent_init import MARKER_END, MARKER_START, check_agent_file, run_agent_init
from myapt.apt_runner import RunnerEnv
from myapt.config import (
    _path_present,
    default_config,
    write_default_config,
)
from myapt.errors import ExitCode, MyAptError
from myapt.models import (
    AptCommandSpec,
    AutoremoveRequest,
    DownloadConfig,
    MyAptConfig,
    RemoveRequest,
    RepoEntry,
)
from myapt.net_guard import SafeRedirectHandler
from myapt.ops import OpsEnv, op_autoremove, op_remove
from myapt.repos import _is_conflicting_ppa_entry
from myapt.views import SystemProbe, _check_dpkg_healthy, _proxy_check


def test_v022_agent_init_marker_order_and_empty_write(tmp_path: Path) -> None:
    """REQ-020: check_agent_file enforces start-before-end order and run_agent_init rejects empty --write."""
    reversed_file = tmp_path / "AGENTS.md"
    reversed_file.write_text(
        f"{MARKER_END}\ncontent\n{MARKER_START}\n", encoding="utf-8"
    )
    assert check_agent_file(reversed_file) is False

    ordered_file = tmp_path / "AGENTS_OK.md"
    ordered_file.write_text(
        f"{MARKER_START}\ncontent\n{MARKER_END}\n", encoding="utf-8"
    )
    assert check_agent_file(ordered_file) is True

    with pytest.raises(MyAptError) as exc_info:
        run_agent_init("agents-md", write_path="   ")
    assert exc_info.value.exit_code == ExitCode.USAGE_ERROR


def test_v022_config_lstat_and_directory_rejection(tmp_path: Path) -> None:
    """REQ-002: _path_present detects dangling symlinks via lstat and write_default_config rejects dirs."""
    dangling = tmp_path / "dangling.toml"
    dangling.symlink_to(tmp_path / "does-not-exist.toml")
    assert _path_present(dangling) is True
    assert _path_present(tmp_path / "absent.toml") is False

    target_dir = tmp_path / "cfgdir"
    target_dir.mkdir()
    with pytest.raises(MyAptError) as exc_info:
        write_default_config(target_dir, force=True)
    assert exc_info.value.exit_code == ExitCode.USAGE_ERROR


def test_v022_net_policy_port_zero_and_per_request_redirect_hops() -> None:
    """REQ-009: reject explicit port :0 and track redirect hops per request instead of globally."""
    with pytest.raises(MyAptError) as exc_info:
        validate_url(
            "https://archive.ubuntu.com:0/ubuntu",
            GLOBAL_HTTPS_POLICY,
            skip_dns_for_proxy=True,
        )
    assert exc_info.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    handler = SafeRedirectHandler(
        GLOBAL_HTTPS_POLICY,
        resolver=lambda _h, _p: ["93.184.216.34"],
    )
    req_a = urllib.request.Request("https://example.com/a")
    req_b = urllib.request.Request("https://example.com/b")
    for idx in range(5):
        nxt = handler.redirect_request(
            req_a, None, 302, "Found", {}, f"https://example.com/a/{idx}"
        )
        assert nxt is not None
        req_a = nxt
    with pytest.raises(MyAptError):
        handler.redirect_request(
            req_a, None, 302, "Found", {}, "https://example.com/a/overflow"
        )
    # Independent second request starts with a fresh hop budget
    nxt_b = handler.redirect_request(
        req_b, None, 302, "Found", {}, "https://example.com/b/1"
    )
    assert nxt_b is not None


def test_v022_queries_sysinfo_sources_repos_and_views(tmp_path: Path) -> None:
    """REQ-004/REQ-009/REQ-010/REQ-012: 7-space policy regex, indented comments, zstd rc==0, dotfiles, case-insensitive PPA, proxy SSRF check."""
    assert _PRIORITY_LINE_RE.match("       500 https://archive.ubuntu.com noble/main")
    assert __version__ == "0.2.2"

    os_rel = tmp_path / "os-release"
    os_rel.write_text(
        '  # COMMENTED=1\nID="ubuntu"\nVERSION_CODENAME=resolute\n', encoding="utf-8"
    )
    fields = read_os_release_fields(os_rel)
    assert "COMMENTED" not in fields
    assert fields["ID"] == "ubuntu"

    def fail_zstd(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            list(spec.args), 1, stdout="zstd", stderr="err"
        )

    assert probe_dpkg_zstd(fail_zstd, {}) is False

    sources_dir = tmp_path / "sources.list.d"
    sources_dir.mkdir()
    (sources_dir / ".hidden.sources").write_text(
        "Types: deb\nURIs: https://example.com\nSuites: noble\nComponents: main\n",
        encoding="utf-8",
    )
    assert collect_apt_sources(tmp_path / "missing.list", sources_dir) == []

    entry = RepoEntry(
        file="/etc/apt/sources.list.d/foreign.sources",
        format="deb822",
        uris=("https://ppa.launchpadcontent.net/SinFallas/Stuff/ubuntu",),
        suites=("noble",),
        components=("main",),
        signed_by="/etc/apt/keyrings/other.asc",
        trusted_yes=False,
        enabled=True,
        managed_by_myapt=False,
    )
    assert (
        _is_conflicting_ppa_entry(
            entry, "sinfallas/stuff", Path("/etc/apt/keyrings/myapt.asc")
        )
        is True
    )

    bad_cfg = MyAptConfig(download=DownloadConfig(proxy="http://169.254.169.254:80/"))
    probe = SystemProbe(
        apt_conf_file=tmp_path / "no.conf",
        apt_conf_dir=tmp_path / "no.conf.d",
        extra_dpkg_args=("--admindir=/tmp/custom-adm",),
    )
    chk = _proxy_check(bad_cfg, probe)
    assert chk.status == "FAIL"
    assert "Unsafe proxy URL" in chk.detail

    seen_args: list[tuple[str, ...]] = []

    def spy_runner(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        seen_args.append(spec.args)
        return subprocess.CompletedProcess(list(spec.args), 0, stdout="", stderr="")

    spy_probe = SystemProbe(
        runner=spy_runner,
        extra_dpkg_args=("--admindir=/tmp/custom-adm",),
    )
    assert _check_dpkg_healthy(spy_probe) is True
    assert seen_args == [("dpkg", "--admindir=/tmp/custom-adm", "--audit")]
    assert default_config().defaults.max_bytes == 4096


def test_v022_remove_and_autoremove_dry_run_enrich() -> None:
    """REQ-003/REQ-005: op_remove and op_autoremove enrich dry-run plans with disk_delta_bytes."""

    def fake_runner(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        if spec.args[0] == "dpkg-query":
            return subprocess.CompletedProcess(
                list(spec.args),
                0,
                stdout="Package: hello\nInstalled-Size: 100\n",
                stderr="",
            )
        return subprocess.CompletedProcess(
            list(spec.args),
            0,
            stdout="Remv hello [1.0]\n0 upgraded, 0 newly installed, 1 to remove and 0 not upgraded.\n",
            stderr="",
        )

    env = OpsEnv(runner_env=RunnerEnv(runner=fake_runner))
    cfg = default_config()
    rm_res = op_remove(RemoveRequest(packages=("hello",), dry_run=True), cfg, env=env)
    assert rm_res["dry_run"] is True
    assert rm_res["disk_delta_bytes"] == -102400
    ar_res = op_autoremove(AutoremoveRequest(dry_run=True), cfg, env=env)
    assert ar_res["dry_run"] is True
    assert ar_res["disk_delta_bytes"] == -102400
