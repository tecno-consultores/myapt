# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for read-only views (REQ-015, REQ-018)."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from myapt.errors import ExitCode, MyAptError
from myapt.models import (
    AptCommandSpec,
    DefaultsConfig,
    DownloadConfig,
    HostGridConfig,
    MyAptConfig,
)
from myapt.views import (
    SystemProbe,
    detect_dpkg_zstd_support,
    view_capabilities,
    view_context,
    view_doctor,
    view_list,
    view_policy,
    view_ppa_list,
    view_repo_list,
    view_search,
)


def _lookup_stub_response(
    spec: AptCommandSpec,
    responses: dict[tuple[str, ...], subprocess.CompletedProcess[str]],
) -> subprocess.CompletedProcess[str]:
    if spec.args in responses:
        return responses[spec.args]
    if "-s" in spec.args and "upgrade" in spec.args:
        if ("apt-get", "-s", "upgrade") in responses:
            return responses[("apt-get", "-s", "upgrade")]
    return responses.get(
        spec.args[:2], subprocess.CompletedProcess(list(spec.args), 0, "", "")
    )


def _make_fake_probe(
    tmp_path: Path,
    responses: dict[tuple[str, ...], subprocess.CompletedProcess[str]],
    *,
    free_bytes: int = 512 * 1024 * 1024,
    has_apt: bool = True,
) -> SystemProbe:
    os_rel = tmp_path / "os-release"
    os_rel.write_text('ID=debian\nVERSION_CODENAME="bookworm"\n', encoding="utf-8")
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
        apt_conf_file=tmp_path / "no-apt.conf",
        apt_conf_dir=tmp_path / "no-apt.conf.d",
        root_dir=tmp_path,
        proc_root=tmp_path / "no-proc",
        lock_paths=(),
        runner=lambda spec: _lookup_stub_response(spec, responses),
        which=(lambda cmd: f"/usr/bin/{cmd}" if has_apt else None),
        disk_free_bytes=(lambda _p: free_bytes),
    )


def test_req015_capabilities_and_prefix_filter() -> None:
    """REQ-015: capabilities returns version, flags, exit codes, and prefix filtering."""
    cfg = MyAptConfig()
    full = view_capabilities(cfg)
    assert full["schema_version"] == "1.0"
    assert len(full["subcommands"]) >= 20
    assert full["policies"]["ppa"]["non_ubuntu_suite_order"] == [
        "focal",
        "jammy",
        "noble",
    ]
    ppa_only = view_capabilities(cfg, command_prefix="ppa")
    names = [item["name"] for item in ppa_only["subcommands"]]
    assert names == ["ppa list", "ppa add", "ppa remove"]


def test_req015_context_under_4kb_and_zstd_detection(tmp_path: Path) -> None:
    """REQ-015 / REQ-018: context stays <= 4096 B and reports distro, zstd, upgrades, HostGrid."""
    agent_json = tmp_path / "agent.json"
    agent_json.write_text("{}", encoding="utf-8")
    cfg = MyAptConfig(hostgrid=HostGridConfig(agent_config_path=str(agent_json)))

    responses = {
        ("dpkg", "--print-architecture"): subprocess.CompletedProcess(
            [], 0, "amd64\n", ""
        ),
        ("dpkg", "--version"): subprocess.CompletedProcess(
            [],
            0,
            "Debian 'dpkg' package management program version 1.22.6 (amd64).\n",
            "",
        ),
        ("dpkg", "--audit"): subprocess.CompletedProcess([], 0, "", ""),
        ("apt-get", "-s", "upgrade"): subprocess.CompletedProcess(
            [],
            0,
            "Inst openssl [1.0] (1.1 Debian:12/bookworm-security [amd64])\n"
            "Inst curl [8.0] (8.1 Debian:12/bookworm [amd64])\n",
            "",
        ),
    }
    probe = _make_fake_probe(tmp_path, responses)
    (tmp_path / "reboot-required").write_text("*** System restart required ***\n")
    (probe.sources_dir / "myapt-ppa-ondrej-php.sources").write_text(
        "Types: deb\nURIs: https://ppa.launchpadcontent.net/ondrej/php/ubuntu\n"
        "Suites: focal\nComponents: main\n"
        "Signed-By: /etc/apt/keyrings/myapt-ppa-ondrej-php.asc\n",
        encoding="utf-8",
    )

    ctx = view_context(cfg, probe)
    assert len(json.dumps(ctx, separators=(",", ":")).encode("utf-8")) <= 4096
    assert ctx["distro"] == "debian"
    assert ctx["codename"] == "bookworm"
    assert ctx["arch"] == "amd64"
    assert ctx["dpkg_healthy"] is True
    assert ctx["dpkg_zstd_supported"] is True
    assert ctx["repos_count"] == 1
    assert ctx["upgradable_count"] == 2
    assert ctx["security_upgradable_count"] == 1
    assert ctx["reboot_required"] is True
    assert ctx["hostgrid_enrolled"] is True
    assert ctx["disk_free_mb"]["root"] == 512

    # Fallback zstd detection via dpkg-deb --help and negative case
    old_probe = _make_fake_probe(
        tmp_path,
        {
            ("dpkg", "--version"): subprocess.CompletedProcess(
                [], 0, "version 1.20.9", ""
            ),
            ("dpkg-deb", "--help"): subprocess.CompletedProcess(
                [], 0, "gzip, xz, zstd", ""
            ),
        },
    )
    assert detect_dpkg_zstd_support(old_probe) is True

    no_zstd_probe = _make_fake_probe(
        tmp_path,
        {
            ("dpkg", "--version"): subprocess.CompletedProcess([], 0, "no ver", ""),
            ("dpkg-deb", "--help"): subprocess.CompletedProcess([], 0, "gzip, xz", ""),
        },
    )
    assert detect_dpkg_zstd_support(no_zstd_probe) is False


def test_req015_doctor_statuses_pass_warn_fail_skipped(tmp_path: Path) -> None:
    """REQ-015: doctor emits PASS/WARN/FAIL/SKIPPED and redacts proxy credentials."""
    cfg_ok = MyAptConfig(
        download=DownloadConfig(proxy="http://u:dummy-secret-99999@10.0.0.5:3142")
    )
    probe_ok = _make_fake_probe(
        tmp_path,
        {
            ("dpkg", "--version"): subprocess.CompletedProcess(
                [], 0, "version 1.22.6", ""
            ),
            ("dpkg", "--audit"): subprocess.CompletedProcess([], 0, "", ""),
        },
    )
    data_ok, code_ok = view_doctor(cfg_ok, probe_ok)
    assert code_ok == ExitCode.OK
    assert data_ok["healthy"] is True
    by_name = {c["name"]: c for c in data_ok["checks"]}
    assert by_name["proxy"]["status"] == "PASS"
    assert "dummy-secret-99999" not in by_name["proxy"]["detail"]

    # Degraded probe: missing apt-get, broken dpkg, low disk, Trusted: yes, no proxy
    (probe_ok.sources_dir / "bad.sources").write_text(
        "Types: deb\nURIs: https://repo.example.com\nSuites: noble\nTrusted: yes\n",
        encoding="utf-8",
    )
    probe_bad = _make_fake_probe(
        tmp_path,
        {
            ("dpkg", "--version"): subprocess.CompletedProcess(
                [], 0, "version 1.19.0", ""
            ),
            ("dpkg-deb", "--help"): subprocess.CompletedProcess([], 0, "gzip", ""),
            ("dpkg", "--audit"): subprocess.CompletedProcess([], 0, "broken pkg", ""),
        },
        free_bytes=32 * 1024 * 1024,
        has_apt=False,
    )
    data_bad, code_bad = view_doctor(MyAptConfig(), probe_bad)
    assert code_bad == ExitCode.PARTIAL_OR_MISSING
    bad_map = {c["name"]: c["status"] for c in data_bad["checks"]}
    assert bad_map["apt_get"] == "FAIL"
    assert bad_map["dpkg_audit"] == "FAIL"
    assert bad_map["dpkg_zstd"] == "WARN"
    assert bad_map["unsigned_repos"] == "WARN"
    assert bad_map["disk_free"] == "FAIL"
    assert bad_map["proxy"] == "SKIPPED"

    # Disk WARN branch (128 MiB) + SKIPPED dpkg when runner raises OSError
    def raise_missing(_spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError("dpkg")

    probe_warn = SystemProbe(
        os_release_path=tmp_path / "missing-os-release",
        sources_list_path=tmp_path / "missing.list",
        sources_dir=tmp_path / "missing-dir",
        keyrings_dir=tmp_path / "missing-keyrings",
        reboot_required_path=tmp_path / "missing-reboot",
        apt_cache_dir=tmp_path,
        apt_conf_file=tmp_path / "missing-apt.conf",
        apt_conf_dir=tmp_path / "missing-apt.conf.d",
        root_dir=tmp_path,
        proc_root=tmp_path / "missing-proc",
        lock_paths=(),
        runner=raise_missing,
        which=lambda _c: "/usr/bin/apt-get",
        disk_free_bytes=lambda _p: 128 * 1024 * 1024,
    )
    data_warn, code_warn = view_doctor(MyAptConfig(), probe_warn)
    assert code_warn == ExitCode.OK
    warn_map = {c["name"]: c["status"] for c in data_warn["checks"]}
    assert warn_map["dpkg_audit"] == "SKIPPED"
    assert warn_map["disk_free"] == "WARN"
    assert warn_map["keyrings"] == "WARN"
    ctx_warn = view_context(MyAptConfig(), probe_warn)
    assert ctx_warn["distro"] == "unknown"
    assert ctx_warn["dpkg_healthy"] is None
    assert ctx_warn["degraded"] is True

    # Doctor detects proxy configured in apt.conf.d and unsigned DEB822 without Signed-By
    apt_conf_d = tmp_path / "apt-conf-d"
    apt_conf_d.mkdir()
    (apt_conf_d / "01proxy").write_text(
        'Acquire::http::Proxy "http://u:dummy-secret-9@10.0.0.5:3142";\n',
        encoding="utf-8",
    )
    (probe_ok.sources_dir / "nosig.sources").write_text(
        "Types: deb\nURIs: https://repo.example.com\nSuites: noble\nComponents: main\n",
        encoding="utf-8",
    )
    probe_proxy = SystemProbe(
        os_release_path=probe_ok.os_release_path,
        sources_list_path=probe_ok.sources_list_path,
        sources_dir=probe_ok.sources_dir,
        keyrings_dir=probe_ok.keyrings_dir,
        reboot_required_path=probe_ok.reboot_required_path,
        apt_cache_dir=probe_ok.apt_cache_dir,
        apt_conf_file=tmp_path / "none",
        apt_conf_dir=apt_conf_d,
        root_dir=probe_ok.root_dir,
        proc_root=probe_ok.proc_root,
        lock_paths=(),
        runner=probe_ok.runner,
        which=probe_ok.which,
        disk_free_bytes=probe_ok.disk_free_bytes,
    )
    doc_p, _ = view_doctor(MyAptConfig(), probe_proxy)
    p_map = {c["name"]: c for c in doc_p["checks"]}
    assert p_map["proxy"]["status"] == "PASS"
    assert "dummy-secret-9" not in p_map["proxy"]["detail"]
    assert p_map["unsigned_repos"]["status"] == "WARN"


def test_req015_search_policy_list_and_repos(tmp_path: Path) -> None:
    """REQ-015: search, policy, list, repo list, and ppa list parse and bound results."""
    responses = {
        ("dpkg-query", "-W"): subprocess.CompletedProcess(
            [],
            0,
            "curl\t8.5.0\tinstall ok installed\n"
            "broken\t1.0\tinstall reinstreq half-installed\n"
            "removed\t1.0\tunknown ok not-installed\n"
            "nginx\t1.24.0\tdeinstall ok config-files\n",
            "",
        ),
        ("apt-cache", "search"): subprocess.CompletedProcess(
            [],
            0,
            "curl - command line tool for transferring data\n"
            "libcurl4 - easy-to-use client-side URL transfer library\n"
            "ignored-malformed-line\n",
            "",
        ),
        ("apt-cache", "policy"): subprocess.CompletedProcess(
            [],
            0,
            "curl:\n"
            "  Installed: 8.5.0\n"
            "  Candidate: 8.5.0\n"
            "  Version table:\n"
            "     8.5.0 500\n"
            "        500 https://deb.debian.org/debian bookworm/main amd64 Packages\n"
            "nginx:\n"
            "  Installed: (none)\n"
            "  Candidate: 1.24.0\n",
            "",
        ),
        ("apt-mark", "showmanual"): subprocess.CompletedProcess(
            [], 0, "curl\nopenssh-server\n", ""
        ),
        ("apt-get", "-s", "upgrade"): subprocess.CompletedProcess(
            [],
            0,
            "Inst curl [8.4] (8.5 Debian:12/bookworm-security [amd64])\n"
            "Inst vim [9.0] (9.1 Debian:12/bookworm [amd64])\n",
            "",
        ),
    }
    probe = _make_fake_probe(tmp_path, responses)

    s_all = view_search("curl", limit=1, probe=probe)
    assert s_all["count"] == 1
    assert s_all["total"] == 2
    assert s_all["truncated"] is True
    assert s_all["items"][0]["installed"] is True

    s_inst = view_search("curl", installed_only=True, probe=probe)
    assert [i["name"] for i in s_inst["items"]] == ["curl"]

    with pytest.raises(MyAptError) as exc_q:
        view_search("-bad", probe=probe)
    assert exc_q.value.exit_code == ExitCode.USAGE_ERROR

    pol = view_policy(["curl", "nginx", "nonexistent-pkg"], limit=1, probe=probe)
    assert pol["count"] == 1
    assert pol["total"] == 2
    assert pol["truncated"] is True
    assert pol["missing"] == ["nonexistent-pkg"]
    assert pol["items"][0]["installed"] == "8.5.0"

    pol_all = view_policy(["curl", "nginx"], probe=probe)
    assert pol_all["items"][1]["installed"] is None
    assert "missing" not in pol_all

    with pytest.raises(MyAptError) as exc_lim:
        view_search("curl", limit=0, probe=probe)
    assert exc_lim.value.exit_code == ExitCode.USAGE_ERROR

    with pytest.raises(MyAptError) as exc_p:
        view_policy([], probe=probe)
    assert exc_p.value.exit_code == ExitCode.USAGE_ERROR

    assert view_list("installed", probe=probe)["count"] == 1
    assert view_list("manual", limit=1, probe=probe)["truncated"] is True
    assert view_list("upgradable", probe=probe)["count"] == 2
    assert view_list("security", probe=probe)["count"] == 1

    # Repo and PPA list across legacy sources.list + DEB822 .sources
    probe.sources_list_path.write_text(
        "# comment\n"
        "deb [signed-by=/etc/apt/keyrings/deb.gpg trusted=yes] https://deb.debian.org/debian bookworm main\n"
        "deb onlyonearg\n",
        encoding="utf-8",
    )
    (probe.sources_dir / "myapt-ppa-sinfallas-stuff.sources").write_text(
        "Types: deb\n"
        "URIs:\n"
        " https://ppa.launchpadcontent.net/sinfallas/stuff/ubuntu\n"
        "Suites: noble\n"
        "Components: main\n"
        "Signed-By: /etc/apt/keyrings/myapt-ppa-sinfallas-stuff.asc\n"
        "Enabled: yes\n\n"
        "# blank stanza without URIs\n"
        "Types: deb\n",
        encoding="utf-8",
    )
    (probe.sources_dir / "extra.list").write_text(
        "deb [trusted=Yes] https://ppa.launchpad.net/oldowner/oldppa/ubuntu jammy main\n",
        encoding="utf-8",
    )
    (probe.sources_dir / "notes.txt").write_text("ignored\n", encoding="utf-8")

    repos = view_repo_list(probe)
    assert repos["count"] == 3
    ppas = view_ppa_list(probe)
    assert ppas["count"] == 2
    assert ppas["ppas"][0]["ppa"] == "oldowner/oldppa"
    assert ppas["ppas"][1]["ppa"] == "sinfallas/stuff"
    assert ppas["ppas"][1]["managed_by_myapt"] is True

    # Failure branches for search/policy/manual/upgradable/installed_versions
    fail_probe = _make_fake_probe(
        tmp_path,
        {
            ("dpkg-query", "-W"): subprocess.CompletedProcess([], 1, "", "err"),
            ("apt-cache", "search"): subprocess.CompletedProcess([], 1, "", "err"),
            ("apt-cache", "policy"): subprocess.CompletedProcess([], 1, "", "err"),
            ("apt-mark", "showmanual"): subprocess.CompletedProcess([], 1, "", "err"),
            ("apt-get", "-s", "upgrade"): subprocess.CompletedProcess([], 1, "", "err"),
        },
    )
    with pytest.raises(MyAptError) as exc_sf:
        view_search("curl", probe=fail_probe)
    assert exc_sf.value.exit_code == ExitCode.GENERIC_ERROR
    with pytest.raises(MyAptError) as exc_pf:
        view_policy(["curl"], probe=fail_probe)
    assert exc_pf.value.exit_code == ExitCode.GENERIC_ERROR
    for mode in ("manual", "upgradable", "installed"):
        with pytest.raises(MyAptError) as exc_lf:
            view_list(mode, probe=fail_probe)
        assert exc_lf.value.exit_code == ExitCode.GENERIC_ERROR

    with pytest.raises(MyAptError) as exc_bad_mode:
        view_list("unknown-mode", probe=probe)
    assert exc_bad_mode.value.exit_code == ExitCode.USAGE_ERROR


def test_req015_multiarch_installed_lookup_in_search_and_manual(
    tmp_path: Path,
) -> None:
    """REQ-015: Multi-Arch pkg:arch entries match bare names in search and manual list."""
    responses = {
        ("dpkg-query", "-W"): subprocess.CompletedProcess(
            [],
            0,
            "zlib1g:amd64\t1:1.3.dfsg-3.1ubuntu2\tinstall ok installed\n"
            "curl\t8.5.0\tinstall ok installed\n",
            "",
        ),
        ("apt-cache", "search"): subprocess.CompletedProcess(
            [],
            0,
            "zlib1g - compression library - runtime\n"
            "zlib1g-dev - compression library - development\n"
            "zlib1g:i386 - 32-bit compression library\n",
            "",
        ),
        ("apt-mark", "showmanual"): subprocess.CompletedProcess(
            [], 0, "zlib1g\ncurl\nuninstalled-manual\n", ""
        ),
    }
    probe = _make_fake_probe(tmp_path, responses)

    s_inst = view_search("zlib1g", installed_only=True, probe=probe)
    assert s_inst["items"] == [
        {
            "name": "zlib1g",
            "version": "1:1.3.dfsg-3.1ubuntu2",
            "installed": True,
            "summary": "compression library - runtime",
        }
    ]

    s_all = view_search("zlib1g", installed_only=False, probe=probe)
    by_name = {item["name"]: item for item in s_all["items"]}
    assert by_name["zlib1g"]["installed"] is True
    assert by_name["zlib1g-dev"]["installed"] is False
    assert by_name["zlib1g:i386"]["installed"] is False
    assert by_name["zlib1g:i386"]["version"] == ""

    manual = view_list("manual", probe=probe)
    manual_map = {item["name"]: item["version"] for item in manual["items"]}
    assert manual_map == {
        "zlib1g": "1:1.3.dfsg-3.1ubuntu2",
        "curl": "8.5.0",
        "uninstalled-manual": "",
    }

    installed = view_list("installed", probe=probe)
    assert installed["items"] == [
        {"name": "curl", "version": "8.5.0"},
        {"name": "zlib1g:amd64", "version": "1:1.3.dfsg-3.1ubuntu2"},
    ]


def test_req004_req015_list_upgradable_passes_mandatory_apt_options(
    tmp_path: Path,
) -> None:
    """REQ-004 / REQ-015: _list_upgradable invokes apt-get with mandatory -o options."""
    captured: list[tuple[str, ...]] = []

    def recording_runner(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        captured.append(spec.args)
        return subprocess.CompletedProcess(
            list(spec.args),
            0,
            "Inst openssl [1.0] (1.1 Debian:12/bookworm-security [amd64])\n",
            "",
        )

    probe = SystemProbe(
        os_release_path=tmp_path / "os-release",
        sources_list_path=tmp_path / "sources.list",
        sources_dir=tmp_path / "sources.list.d",
        keyrings_dir=tmp_path / "keyrings",
        reboot_required_path=tmp_path / "reboot-required",
        apt_cache_dir=tmp_path,
        root_dir=tmp_path,
        proc_root=tmp_path / "no-proc",
        lock_paths=(),
        runner=recording_runner,
    )
    res = view_list("upgradable", probe=probe)
    assert res["items"] == [{"name": "openssl"}]
    assert len(captured) == 1
    args = captured[0]
    assert args[0] == "apt-get"
    assert "Dpkg::Options::=--force-confdef" in args
    assert "Dpkg::Options::=--force-confold" in args
    assert "DPkg::Lock::Timeout=60" in args
    assert "Dpkg::Progress-Fancy=0" in args
    assert "Acquire::Retries=3" in args
    assert args[-2:] == ("-s", "upgrade")

    custom_cfg = MyAptConfig(defaults=DefaultsConfig(lock_timeout_sec=15))
    sec_res = view_list("security", probe=probe, config=custom_cfg)
    assert sec_res["items"] == [{"name": "openssl"}]
    assert "DPkg::Lock::Timeout=15" in captured[1]


def test_req015_policy_integer_version_not_misclassified_as_origin(
    tmp_path: Path,
) -> None:
    """REQ-015: Integer version rows (5 spaces) are never misclassified as origin."""
    policy_stdout = (
        "ca-certificates:\n"
        "  Installed: 20240203\n"
        "  Candidate: 20240203\n"
        "  Version table:\n"
        "     20240203 500\n"
        "        500 http://archive.ubuntu.com/ubuntu noble/main amd64 Packages\n"
    )
    probe = _make_fake_probe(
        tmp_path,
        {
            ("apt-cache", "policy"): subprocess.CompletedProcess(
                [], 0, policy_stdout, ""
            )
        },
    )
    res = view_policy(["ca-certificates"], probe=probe)
    assert res["count"] == 1
    item = res["items"][0]
    assert item["package"] == "ca-certificates"
    assert item["installed"] == "20240203"
    assert item["candidate"] == "20240203"
    assert (
        item["origin"]
        == "500 http://archive.ubuntu.com/ubuntu noble/main amd64 Packages"
    )


def test_req015_sources_parser_hardening_and_disabled_stanza(
    tmp_path: Path,
) -> None:
    """REQ-015: Inline PGP, indented comments, legacy tabs/comments, anchored PPA, Enabled: no."""
    probe = _make_fake_probe(
        tmp_path,
        {
            ("dpkg", "--print-architecture"): subprocess.CompletedProcess(
                [], 0, "amd64\n", ""
            ),
            ("dpkg", "--version"): subprocess.CompletedProcess(
                [], 0, "version 1.22.6", ""
            ),
            ("dpkg", "--audit"): subprocess.CompletedProcess([], 0, "", ""),
            ("apt-get", "-s", "upgrade"): subprocess.CompletedProcess([], 0, "", ""),
        },
    )
    inline_file = probe.sources_dir / "inline-pgp.sources"
    inline_file.write_text(
        "Types: deb\n"
        "URIs: https://repo.example.com/apt\n"
        "  # indented comment inside stanza\n"
        "Suites: noble\n"
        "Components: main\n"
        "\t# tab-indented comment\n"
        "Signed-By:\n"
        " -----BEGIN PGP PUBLIC KEY BLOCK-----\n"
        " .\n"
        " mQINBFExampleKeyData==\n"
        " -----END PGP PUBLIC KEY BLOCK-----\n",
        encoding="utf-8",
    )
    disabled_file = probe.sources_dir / "disabled.sources"
    disabled_file.write_text(
        "Types: deb\n"
        "URIs: https://disabled.example.com/apt\n"
        "Suites: noble\n"
        "Components: main\n"
        "Enabled: no\n",
        encoding="utf-8",
    )
    ppa_file = probe.sources_dir / "ppa-check.sources"
    ppa_file.write_text(
        "Types: deb\n"
        "URIs: https://ppa.launchpadcontent.net/good/ppa/ubuntu/\n"
        "Suites: noble\n"
        "Components: main\n"
        "Signed-By: /etc/apt/keyrings/good.asc\n\n"
        "Types: deb\n"
        "URIs: https://evil.example.com/https://ppa.launchpadcontent.net/bad/a/ubuntu\n"
        "Suites: noble\n"
        "Components: main\n"
        "Signed-By: /etc/apt/keyrings/evil.asc\n\n"
        "Types: deb\n"
        "URIs: https://ppa.launchpadcontent.net/bad/extra/ubuntu/pool\n"
        "Suites: noble\n"
        "Components: main\n"
        "Signed-By: /etc/apt/keyrings/extra.asc\n",
        encoding="utf-8",
    )
    probe.sources_list_path.write_text(
        "deb\thttps://deb.debian.org/debian\tbookworm\tmain\n"
        "deb-src https://deb.debian.org/debian bookworm main contrib # inline comment\n"
        "deb # comment only should be ignored\n",
        encoding="utf-8",
    )

    repos = view_repo_list(probe)
    assert repos["count"] == 7
    by_file = {item["file"]: item for item in repos["sources"]}
    inline_entry = by_file[str(inline_file)]
    assert inline_entry["uris"] == ["https://repo.example.com/apt"]
    assert inline_entry["components"] == ["main"]
    assert inline_entry["signed_by"] == "(inline-pgp-key)"
    assert by_file[str(disabled_file)]["enabled"] is False

    src_list = str(probe.sources_list_path)
    legacy_entries = [item for item in repos["sources"] if item["file"] == src_list]
    assert len(legacy_entries) == 2
    assert legacy_entries[0]["uris"] == ["https://deb.debian.org/debian"]
    assert legacy_entries[0]["suites"] == ["bookworm"]
    assert legacy_entries[0]["components"] == ["main"]
    assert legacy_entries[1]["components"] == ["main", "contrib"]

    ppas = view_ppa_list(probe)
    assert ppas["count"] == 1
    assert ppas["ppas"][0]["ppa"] == "good/ppa"

    ctx = view_context(MyAptConfig(), probe)
    assert ctx["repos_count"] == 6

    doc_data, doc_code = view_doctor(MyAptConfig(), probe)
    assert doc_code == ExitCode.OK
    checks = {c["name"]: c for c in doc_data["checks"]}
    assert checks["unsigned_repos"]["status"] == "PASS"


def test_req015_sources_iterdir_oserror_and_doctor_active_lock_warn(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-015: Unreadable sources.list.d degrades safely and active locks emit WARN."""
    base_probe = _make_fake_probe(
        tmp_path,
        {
            ("dpkg", "--version"): subprocess.CompletedProcess(
                [], 0, "version 1.22.6", ""
            ),
            ("dpkg", "--audit"): subprocess.CompletedProcess([], 0, "", ""),
        },
    )

    def deny_iterdir(_self: Path) -> object:
        raise PermissionError("permission denied")

    monkeypatch.setattr(Path, "iterdir", deny_iterdir)
    assert view_repo_list(base_probe) == {"count": 0, "sources": []}
    monkeypatch.undo()

    lock_file = tmp_path / "lock-frontend"
    lock_file.write_text("", encoding="utf-8")
    st = os.stat(lock_file)
    maj = f"{os.major(st.st_dev):02x}"
    minor = f"{os.minor(st.st_dev):02x}"
    proc_root = tmp_path / "proc"
    (proc_root / "7777").mkdir(parents=True)
    (proc_root / "7777" / "comm").write_text("apt-get\n", encoding="utf-8")
    (proc_root / "locks").write_text(
        f"1: POSIX  ADVISORY  WRITE 7777 {maj}:{minor}:{st.st_ino} 0 EOF\n",
        encoding="utf-8",
    )
    lock_probe = SystemProbe(
        os_release_path=base_probe.os_release_path,
        sources_list_path=base_probe.sources_list_path,
        sources_dir=base_probe.sources_dir,
        keyrings_dir=base_probe.keyrings_dir,
        reboot_required_path=base_probe.reboot_required_path,
        apt_cache_dir=base_probe.apt_cache_dir,
        apt_conf_file=base_probe.apt_conf_file,
        apt_conf_dir=base_probe.apt_conf_dir,
        root_dir=base_probe.root_dir,
        proc_root=proc_root,
        lock_paths=(lock_file,),
        runner=base_probe.runner,
        which=base_probe.which,
        disk_free_bytes=base_probe.disk_free_bytes,
    )
    doc_data, doc_code = view_doctor(MyAptConfig(), lock_probe)
    assert doc_code == ExitCode.OK
    checks = {c["name"]: c for c in doc_data["checks"]}
    assert checks["active_locks"]["status"] == "WARN"
    assert "1 active lock(s) detected" in checks["active_locks"]["detail"]


def test_req015_apt_string_to_bool_and_capabilities_read_only_env(
    tmp_path: Path,
) -> None:
    """REQ-015: Parse APT StringToBool (true/1/false/0) in sources and reflect MYAPT_READ_ONLY in capabilities."""
    from myapt._sources import parse_deb822_stanza, parse_legacy_line

    stanza = (
        "Types: deb\n"
        "URIs: https://repo.example.com/debian\n"
        "Suites: trixie\n"
        "Components: main\n"
        "Trusted: true\n"
        "Enabled: false\n"
    )
    entry = parse_deb822_stanza(stanza, tmp_path / "custom.sources")
    assert entry is not None
    assert entry.trusted_yes is True
    assert entry.enabled is False

    leg = parse_legacy_line(
        "deb [trusted=1] https://repo.example.com/debian trixie main",
        tmp_path / "custom.list",
    )
    assert leg is not None
    assert leg.trusted_yes is True

    caps_ro = view_capabilities(MyAptConfig(), env={"MYAPT_READ_ONLY": "1"})
    assert caps_ro["policies"]["safety"]["read_only"] is True
    caps_rw = view_capabilities(MyAptConfig(), env={})
    assert caps_rw["policies"]["safety"]["read_only"] is False
