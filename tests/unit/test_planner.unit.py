# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for non-interactive APT command builder, planner, and URI parser (REQ-004, REQ-013)."""

from __future__ import annotations

import subprocess

import pytest

from myapt.errors import ExitCode, MyAptError
from myapt.models import AptCommandSpec, DefaultsConfig, MyAptConfig
from myapt.planner import (
    PlanRequest,
    build_apt_base_args,
    build_noninteractive_env,
    build_simulation_cmd,
    parse_print_uris,
    parse_simulation_output,
    parse_size_to_bytes,
    simulate_plan,
)

SAMPLE_SIM_STDOUT = """\
Reading package lists...
Building dependency tree...
The following packages have been kept back:
  linux-generic linux-headers-generic
The following NEW packages will be installed:
  nginx-common nginx
The following packages will be upgraded:
  openssl curl
The following packages will be REMOVED:
  openssh-server old-tool
Inst nginx-common (1.24.0-2ubuntu7 Ubuntu:24.04/noble [all])
Inst nginx (1.24.0-2ubuntu7 Ubuntu:24.04/noble [amd64])
Inst openssl [3.0.13-0ubuntu3.1] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-security [amd64])
Inst curl [8.5.0-2ubuntu10] (8.5.0-2ubuntu10.1 Ubuntu:24.04/noble-updates [amd64])
Remv old-tool [1.0]
Purg openssh-server [1:9.6p1]
Need to get 1,500 kB/2.5 MB of archives.
After this operation, 12.5 MB of additional disk space will be used.
"""


def test_req004_noninteractive_env_and_base_args() -> None:
    """REQ-004: Injects LXC-safe non-interactive env and mandatory dpkg options."""
    env = build_noninteractive_env({"PATH": "/usr/bin"})
    assert env["DEBIAN_FRONTEND"] == "noninteractive"
    assert env["APT_LISTCHANGES_FRONTEND"] == "none"
    assert env["NEEDRESTART_MODE"] == "l"
    assert env["UCF_FORCE_CONFFOLD"] == "1"
    assert env["LC_ALL"] == "C"

    cfg = MyAptConfig(defaults=DefaultsConfig(lock_timeout_sec=45, no_recommends=True))
    base = build_apt_base_args(cfg)
    assert base[0] == "apt-get"
    assert "Dpkg::Options::=--force-confdef" in base
    assert "Dpkg::Options::=--force-confold" in base
    assert "DPkg::Lock::Timeout=45" in base
    assert "Dpkg::Progress-Fancy=0" in base
    assert "Acquire::Retries=3" in base

    spec = build_simulation_cmd(PlanRequest("install", ("nginx",)), cfg)
    assert "-s" in spec.args
    assert "--no-install-recommends" in spec.args
    assert spec.args[-2:] == ("--", "nginx")
    assert spec.timeout_sec <= 120


def test_req013_simulation_cmd_validation_errors() -> None:
    """REQ-013: Invalid operation, missing packages, or upgrade with packages exit 2."""
    cfg = MyAptConfig()
    with pytest.raises(MyAptError) as exc_op:
        build_simulation_cmd(PlanRequest("dist-upgrade"), cfg)
    assert exc_op.value.exit_code == ExitCode.USAGE_ERROR

    with pytest.raises(MyAptError) as exc_empty:
        build_simulation_cmd(PlanRequest("install", ()), cfg)
    assert exc_empty.value.exit_code == ExitCode.USAGE_ERROR

    with pytest.raises(MyAptError) as exc_upg:
        build_simulation_cmd(PlanRequest("upgrade", ("curl",)), cfg)
    assert exc_upg.value.exit_code == ExitCode.USAGE_ERROR


def test_req013_parse_simulation_output_and_security_filter() -> None:
    """REQ-013: Parses install/upgrade/remove/kept-back/sizes/guarded removals accurately."""
    protected = frozenset({"openssh-server"})
    full = parse_simulation_output(
        PlanRequest("install", ("nginx",)),
        SAMPLE_SIM_STDOUT,
        "",
        protected,
    )
    assert full.to_install == ("nginx-common", "nginx")
    assert full.to_upgrade == ("openssl", "curl")
    assert full.to_remove == ("old-tool", "openssh-server")
    assert full.kept_back == ("linux-generic", "linux-headers-generic")
    assert full.download_bytes == 1_500_000
    assert full.disk_delta_bytes == 12_500_000
    assert full.guarded_removals == ("openssh-server",)

    sec = parse_simulation_output(
        PlanRequest("upgrade", security_only=True),
        SAMPLE_SIM_STDOUT,
        "",
        protected,
    )
    assert sec.to_upgrade == ("openssl",)
    assert sec.to_install == ()

    freed = parse_simulation_output(
        PlanRequest("remove", ("nginx",)),
        "Remv nginx [1.24]\nAfter this operation, 4,000 kB disk space will be freed.\n",
        "E: Unable to locate package missing-pkg\n",
        protected,
    )
    assert freed.disk_delta_bytes == -4_000_000
    assert freed.conflicts == ("E: Unable to locate package missing-pkg",)
    assert parse_size_to_bytes("bad", "kB") == 0
    assert parse_size_to_bytes("10", "B") == 10
    assert parse_size_to_bytes("2", "kB") == 2000
    assert parse_size_to_bytes("1", "MB") == 1_000_000
    assert parse_size_to_bytes("1", "GB") == 1_000_000_000
    assert parse_size_to_bytes("1", "KiB") == 1024
    assert parse_size_to_bytes("1", "MiB") == 1024**2
    assert parse_size_to_bytes("1", "GiB") == 1024**3

    # Verify timeout clamp <= 120 and exact lower timeout
    fast_cfg = MyAptConfig(defaults=DefaultsConfig(update_timeout_sec=45))
    slow_cfg = MyAptConfig(defaults=DefaultsConfig(update_timeout_sec=300))
    assert build_simulation_cmd(PlanRequest("upgrade"), fast_cfg).timeout_sec == 45
    assert build_simulation_cmd(PlanRequest("upgrade"), slow_cfg).timeout_sec == 120
    rm_spec = build_simulation_cmd(PlanRequest("remove", ("curl",)), fast_cfg)
    assert rm_spec.args[-3:] == ("remove", "--", "curl")
    # Conflict list captures inline ': Depends:' lines and is capped at 12
    inline_dep = parse_simulation_output(
        PlanRequest("install", ("bad",)),
        "",
        " bad : Depends: missing (>= 2.0) but it is not installable\n",
        protected,
    )
    assert inline_dep.conflicts == (
        "bad : Depends: missing (>= 2.0) but it is not installable",
    )
    # Ubuntu phased upgrades parsed into kept_back
    phased = parse_simulation_output(
        PlanRequest("upgrade"),
        "The following upgrades have been deferred due to phasing:\n  foo bar\n",
        "",
        protected,
    )
    assert phased.kept_back == ("foo", "bar")
    # PlanRequest --full and --no-recommends flags
    full_spec = build_simulation_cmd(PlanRequest("upgrade", full=True), fast_cfg)
    assert "full-upgrade" in full_spec.args
    norec_spec = build_simulation_cmd(
        PlanRequest("install", ("curl",), no_recommends=True), fast_cfg
    )
    assert "--no-install-recommends" in norec_spec.args
    # Conflict list capped at 12
    many_err = "\n".join(f"E: err {i}" for i in range(20))
    capped = parse_simulation_output(PlanRequest("upgrade"), "", many_err, protected)
    assert len(capped.conflicts) == 12


def test_req013_parse_print_uris() -> None:
    """REQ-006 / REQ-013: Parses apt-get --print-uris lines with SHA256/SHA512/no digest."""
    raw = (
        "'https://deb.debian.org/debian/pool/main/c/curl_8.5_amd64.deb' "
        "curl_8.5_amd64.deb 245000 SHA256:abcdef0123456789\n"
        "'http://10.0.0.5:3142/pool/pkg.deb' pkg.deb 1024\n"
        "not a uri line\n"
    )
    items = parse_print_uris(raw)
    assert len(items) == 2
    assert items[0].filename == "curl_8.5_amd64.deb"
    assert items[0].size == 245000
    assert items[0].checksum_type == "SHA256"
    assert items[0].checksum == "abcdef0123456789"
    assert items[1].checksum_type == ""
    assert items[1].checksum == ""


def test_req013_simulate_plan_runner_paths() -> None:
    """REQ-013: simulate_plan handles success, non-zero rc, FileNotFoundError, and timeout."""
    cfg = MyAptConfig()

    def ok_runner(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(list(spec.args), 0, SAMPLE_SIM_STDOUT, "")

    res = simulate_plan(PlanRequest("upgrade"), cfg, runner=ok_runner)
    assert res.to_upgrade == ("openssl", "curl")
    assert res.to_dict()["operation"] == "upgrade"

    def fail_runner(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            list(spec.args), 100, "", "E: Broken packages\n"
        )

    with pytest.raises(MyAptError) as exc_fail:
        simulate_plan(PlanRequest("install", ("badpkg",)), cfg, runner=fail_runner)
    assert exc_fail.value.exit_code == ExitCode.GENERIC_ERROR
    assert exc_fail.value.data["conflicts"] == ["E: Broken packages"]

    def missing_runner(_spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError("apt-get")

    with pytest.raises(MyAptError) as exc_missing:
        simulate_plan(PlanRequest("upgrade"), cfg, runner=missing_runner)
    assert exc_missing.value.exit_code == ExitCode.GENERIC_ERROR

    def timeout_runner(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(list(spec.args), spec.timeout_sec)

    with pytest.raises(MyAptError) as exc_to:
        simulate_plan(PlanRequest("upgrade"), cfg, runner=timeout_runner)
    assert exc_to.value.exit_code == ExitCode.GENERIC_ERROR


def test_req013_simulate_plan_enriches_download_bytes_and_handles_oserror() -> None:
    """REQ-013 / H-04: Real apt-get -s without 'Need to get' enriches download_bytes via --print-uris."""
    cfg = MyAptConfig()

    def real_format_runner(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        if "--print-uris" in spec.args:
            return subprocess.CompletedProcess(
                list(spec.args),
                0,
                "'http://mirror/hello.deb' hello.deb 26068 SHA256:abcd\n",
                "",
            )
        return subprocess.CompletedProcess(
            list(spec.args),
            0,
            "Inst hello (2.10 Ubuntu:24.04/noble [amd64])\n",
            "",
        )

    enriched = simulate_plan(
        PlanRequest("install", ("hello",)), cfg, runner=real_format_runner
    )
    assert enriched.to_install == ("hello",)
    assert enriched.download_bytes == 26068

    def oserr_runner(_spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        raise PermissionError("blocked")

    with pytest.raises(MyAptError) as exc_os:
        simulate_plan(PlanRequest("upgrade"), cfg, runner=oserr_runner)
    assert exc_os.value.exit_code == ExitCode.GENERIC_ERROR


def test_req013_remv_and_purg_preserve_trailing_symbols() -> None:
    """REQ-013 / REQ-017: Remv/Purg parser preserves trailing +, -, and . in Debian package names."""
    stdout = (
        "Remv g++ [4:13.2.0-7ubuntu1]\n"
        "Purg memtest86+ [7.00-1]\n"
        "Remv pkg-dot. [1.0]\n"
        "Remv pkg-dash- [2.0]\n"
        "Remv g++-13\n"
    )
    res = parse_simulation_output(
        PlanRequest("remove", ("g++",)),
        stdout,
        "",
        frozenset({"g++", "memtest86+"}),
    )
    assert res.to_remove == ("g++", "memtest86+", "pkg-dot.", "pkg-dash-", "g++-13")
    assert res.guarded_removals == ("g++", "memtest86+")


def test_req013_req017_plan_security_only_isolates_removals_and_bytes() -> None:
    """REQ-013 / REQ-017: plan upgrade --security-only isolates removals and download_bytes."""
    cfg = MyAptConfig()
    seen: list[tuple[str, ...]] = []

    def sec_runner(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        seen.append(spec.args)
        if "--print-uris" in spec.args:
            return subprocess.CompletedProcess(
                list(spec.args),
                0,
                (
                    "'https://security.ubuntu.com/libssl3.deb' libssl3.deb 120000 SHA256:aaa\n"
                    "'https://security.ubuntu.com/openssl.deb' openssl.deb 45000 SHA256:bbb\n"
                ),
                "",
            )
        if "--only-upgrade" in spec.args:
            return subprocess.CompletedProcess(
                list(spec.args),
                0,
                (
                    "Inst libssl3 [3.0.13-1] (3.0.13-4 Ubuntu:24.04/noble-security [amd64])\n"
                    "Inst openssl [3.0.13-1] (3.0.13-4 Ubuntu:24.04/noble-security [amd64])\n"
                    "After this operation, 256 kB of additional disk space will be used.\n"
                ),
                "",
            )
        return subprocess.CompletedProcess(list(spec.args), 0, SAMPLE_SIM_STDOUT, "")

    res = simulate_plan(
        PlanRequest("upgrade", security_only=True),
        cfg,
        runner=sec_runner,
    )
    assert res.operation == "upgrade"
    assert res.to_install == ()
    assert res.to_upgrade == ("libssl3", "openssl")
    assert res.to_remove == ()
    assert res.guarded_removals == ()
    assert res.download_bytes == 165_000
    assert res.disk_delta_bytes == 256_000
    assert res.kept_back == ("linux-generic", "linux-headers-generic")
    assert len(seen) == 3
    assert seen[0][-2:] == ("-s", "upgrade")
    assert seen[1][-5:] == ("-s", "install", "--only-upgrade", "--", "openssl")
    assert "--print-uris" in seen[2]
    assert seen[2][-4:] == ("install", "--only-upgrade", "--", "openssl")


def test_req013_simulate_plan_security_only_empty_keeps_kept_back() -> None:
    """REQ-013: Empty security upgrade preserves kept_back with 0 bytes and 0 removals."""
    cfg = MyAptConfig()
    empty_calls: list[tuple[str, ...]] = []
    non_sec_stdout = (
        "The following packages have been kept back:\n"
        "  linux-generic\n"
        "Inst curl [8.5.0-1] (8.5.0-2 Ubuntu:24.04/noble-updates [amd64])\n"
        "Remv old-tool [1.0]\n"
        "Purg openssh-server [1:9.6p1]\n"
        "Need to get 2,500 kB of archives.\n"
    )

    def no_sec_runner(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        empty_calls.append(spec.args)
        return subprocess.CompletedProcess(list(spec.args), 0, non_sec_stdout, "")

    empty_res = simulate_plan(
        PlanRequest("upgrade", security_only=True),
        cfg,
        runner=no_sec_runner,
    )
    assert len(empty_calls) == 1
    assert empty_res.operation == "upgrade"
    assert empty_res.to_install == ()
    assert empty_res.to_upgrade == ()
    assert empty_res.to_remove == ()
    assert empty_res.guarded_removals == ()
    assert empty_res.download_bytes == 0
    assert empty_res.disk_delta_bytes == 0
    assert empty_res.kept_back == ("linux-generic",)


def test_req013_simulate_plan_security_only_and_probe_error_paths() -> None:
    """REQ-013: Second-simulation errors propagate and print-uris probe failures degrade cleanly."""
    cfg = MyAptConfig()

    def fail_second_runner(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        if "--only-upgrade" in spec.args:
            return subprocess.CompletedProcess(
                list(spec.args), 100, "", "E: Broken security dependency\n"
            )
        return subprocess.CompletedProcess(list(spec.args), 0, SAMPLE_SIM_STDOUT, "")

    with pytest.raises(MyAptError) as exc_second:
        simulate_plan(
            PlanRequest("upgrade", security_only=True),
            cfg,
            runner=fail_second_runner,
        )
    assert exc_second.value.exit_code == ExitCode.GENERIC_ERROR
    assert exc_second.value.data["conflicts"] == ["E: Broken security dependency"]

    def probe_fail_runner(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        if "--print-uris" in spec.args:
            return subprocess.CompletedProcess(list(spec.args), 100, "", "err")
        return subprocess.CompletedProcess(
            list(spec.args), 0, "Inst hello (2.10 Ubuntu:24.04/noble [amd64])\n", ""
        )

    unchanged = simulate_plan(
        PlanRequest("install", ("hello",)), cfg, runner=probe_fail_runner
    )
    assert unchanged.download_bytes == 0


def test_req017_parse_simulation_guards_multiarch_protected_packages() -> None:
    """REQ-017: guarded_removals detects Multi-Arch qualified protected package names."""
    stdout = (
        "Remv libc6:amd64 [2.39-0ubuntu8]\n"
        "Purg libstdc++6:i386 [14.2.0-4ubuntu2]\n"
        "Remv libc6-dev [2.39-0ubuntu8]\n"
    )
    res = parse_simulation_output(
        PlanRequest("remove", ("libc6:amd64",)),
        stdout,
        "",
        frozenset({"libc6", "libstdc++6"}),
    )
    assert res.to_remove == ("libc6:amd64", "libstdc++6:i386", "libc6-dev")
    assert res.guarded_removals == ("libc6:amd64", "libstdc++6:i386")
