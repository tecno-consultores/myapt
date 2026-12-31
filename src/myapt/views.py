# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Read-only inspection views: capabilities, context, doctor, search, policy, list, repos."""

from __future__ import annotations

import platform
import shutil
import subprocess  # nosec B404
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from myapt import __version__
from myapt._catalog import EXIT_CODE_DESCRIPTIONS, GLOBAL_FLAGS, SUBCOMMANDS
from myapt._queries import (
    held_packages,
    run_held_list,
    run_list,
    run_policy,
    run_probe_cmd,
    run_search,
)
from myapt._sources import collect_apt_sources, repo_to_ppa
from myapt._sysinfo import probe_dpkg_zstd, read_os_release
from myapt.apt_runner import (
    build_apt_base_args,
    build_noninteractive_env,
    default_subprocess_runner,
)
from myapt.downloader import DownloadEnv, detect_active_proxy
from myapt.errors import ExitCode, MyAptError, redact_secrets
from myapt.locks import DEFAULT_LOCK_PATHS, DEFAULT_PROC_ROOT, inspect_active_locks
from myapt.models import AptCommandSpec, DoctorCheck, MyAptConfig, RepoEntry
from myapt.net_guard import NetPolicy, validate_url
from myapt.planner import PlanRequest, parse_simulation_output
from myapt.safety import is_hostgrid_enrolled, is_read_only_active

_MIN_DISK_RECOMMENDED_MB = 256
_MIN_DISK_CRITICAL_MB = 64


def _default_disk_free(path: Path) -> int:
    target = path if path.exists() else Path("/")
    return shutil.disk_usage(target).free


@dataclass(frozen=True)
class SystemProbe:
    """Injectable read-only system probes for hermetic testing."""

    os_release_path: Path = Path("/etc/os-release")
    sources_list_path: Path = Path("/etc/apt/sources.list")
    sources_dir: Path = Path("/etc/apt/sources.list.d")
    keyrings_dir: Path = Path("/etc/apt/keyrings")
    reboot_required_path: Path = Path("/var/run/reboot-required")
    apt_cache_dir: Path = Path("/var/cache/apt/archives")
    apt_conf_file: Path = Path("/etc/apt/apt.conf")
    apt_conf_dir: Path = Path("/etc/apt/apt.conf.d")
    root_dir: Path = Path("/")
    proc_root: Path = DEFAULT_PROC_ROOT
    lock_paths: tuple[Path, ...] = DEFAULT_LOCK_PATHS
    runner: Callable[[AptCommandSpec], subprocess.CompletedProcess[str]] = (
        default_subprocess_runner
    )
    which: Callable[[str], str | None] = shutil.which
    disk_free_bytes: Callable[[Path], int] = _default_disk_free
    extra_dpkg_args: tuple[str, ...] = ()


def view_capabilities(
    config: MyAptConfig,
    command_prefix: str | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Return machine-readable CLI capabilities, flags, exit codes, and active policies."""
    prefix = (command_prefix or "").strip().lower()
    matched = [
        item for item in SUBCOMMANDS if not prefix or item["name"].startswith(prefix)
    ]
    return {
        "version": __version__,
        "schema_version": "1.0",
        "config_source": config.source_path,
        "subcommands": matched,
        "global_flags": list(GLOBAL_FLAGS),
        "exit_codes": dict(EXIT_CODE_DESCRIPTIONS),
        "policies": {
            "safety": {
                "read_only": is_read_only_active(config, env),
                "allow_removals": config.safety.allow_removals,
                "protected_packages_count": len(config.safety.protected_packages),
            },
            "ppa": {"non_ubuntu_suite_order": list(config.ppa.non_ubuntu_suite_order)},
            "hostgrid": {
                "respect_governance": config.hostgrid.respect_governance,
                "agent_config_path": config.hostgrid.agent_config_path,
            },
        },
    }


def _detect_arch(probe: SystemProbe) -> str:
    proc = run_probe_cmd(probe.runner, ["dpkg", "--print-architecture"], 10)
    if proc and proc.returncode == 0 and proc.stdout.strip():
        return proc.stdout.strip()
    return platform.machine()


def detect_dpkg_zstd_support(probe: SystemProbe) -> bool:
    """Return True if local dpkg supports zstd compression (>= 1.21.18 or help flag)."""
    return probe_dpkg_zstd(probe.runner, build_noninteractive_env())


def _check_dpkg_healthy(probe: SystemProbe) -> bool | None:
    proc = run_probe_cmd(probe.runner, ["dpkg", *probe.extra_dpkg_args, "--audit"], 15)
    if proc is None:
        return None
    return proc.returncode == 0 and not proc.stdout.strip()


def _count_upgradable(
    config: MyAptConfig,
    probe: SystemProbe,
) -> tuple[int, int, bool]:
    args = [*build_apt_base_args(config), "-s", "upgrade"]
    proc = run_probe_cmd(probe.runner, args, 30)
    if not proc or proc.returncode != 0:
        return 0, 0, True
    full = parse_simulation_output(
        PlanRequest("upgrade"), proc.stdout, proc.stderr, frozenset()
    )
    sec = parse_simulation_output(
        PlanRequest("upgrade", security_only=True),
        proc.stdout,
        proc.stderr,
        frozenset(),
    )
    return len(full.to_upgrade), len(sec.to_upgrade), False


def _enabled_repos_count(repos: Sequence[RepoEntry]) -> int:
    return sum(1 for r in repos if r.enabled)


def _attach_degraded(data: dict[str, Any], degraded: bool) -> dict[str, Any]:
    if degraded:
        data["degraded"] = True
    return data


def view_context(
    config: MyAptConfig,
    probe: SystemProbe | None = None,
) -> dict[str, Any]:
    """Build single-call bounded node context snapshot (`<= 4096 B`)."""
    p = SystemProbe() if probe is None else probe
    distro, codename = read_os_release(p.os_release_path)
    repos = collect_apt_sources(p.sources_list_path, p.sources_dir)
    upgradable, sec_upgradable, degraded = _count_upgradable(config, p)
    locks = inspect_active_locks(p.lock_paths, proc_root=p.proc_root)
    enrolled = is_hostgrid_enrolled(config)
    enforced = enrolled and config.hostgrid.respect_governance
    result: dict[str, Any] = {
        "distro": distro,
        "codename": codename,
        "arch": _detect_arch(p),
        "dpkg_healthy": _check_dpkg_healthy(p),
        "dpkg_zstd_supported": detect_dpkg_zstd_support(p),
        "active_locks": [item.to_dict() for item in locks],
        "repos_count": _enabled_repos_count(repos),
        "upgradable_count": upgradable,
        "security_upgradable_count": sec_upgradable,
        "held_count": len(held_packages(p.runner, extra_dpkg_args=p.extra_dpkg_args)),
        "reboot_required": p.reboot_required_path.exists(),
        "hostgrid_enrolled": enrolled,
        "hostgrid_governance_enforced": enforced,
        "disk_free_mb": {
            "root": p.disk_free_bytes(p.root_dir) // (1024 * 1024),
            "apt_cache": p.disk_free_bytes(p.apt_cache_dir) // (1024 * 1024),
        },
    }
    return _attach_degraded(result, degraded)


def _disk_check(free_mb: int) -> DoctorCheck:
    if free_mb >= _MIN_DISK_RECOMMENDED_MB:
        return DoctorCheck("disk_free", "PASS", f"{free_mb} MiB available")
    if free_mb >= _MIN_DISK_CRITICAL_MB:
        return DoctorCheck(
            "disk_free", "WARN", f"{free_mb} MiB available (< 256 MiB recommended)"
        )
    return DoctorCheck("disk_free", "FAIL", f"{free_mb} MiB available (< 64 MiB)")


def _dpkg_audit_check(probe: SystemProbe) -> DoctorCheck:
    healthy = _check_dpkg_healthy(probe)
    if healthy is None:
        return DoctorCheck("dpkg_audit", "SKIPPED", "dpkg binary unavailable")
    if healthy:
        return DoctorCheck("dpkg_audit", "PASS", "dpkg database is consistent")
    return DoctorCheck(
        "dpkg_audit", "FAIL", "dpkg --audit reported broken/unconfigured packages"
    )


def _is_unsigned_repo(entry: RepoEntry) -> bool:
    if not entry.enabled:
        return False
    return entry.trusted_yes or (entry.format == "deb822" and not entry.signed_by)


def _unsigned_repos_check(repos: Sequence[RepoEntry]) -> DoctorCheck:
    unsigned = sorted({r.file for r in repos if _is_unsigned_repo(r)})
    if not unsigned:
        return DoctorCheck(
            "unsigned_repos", "PASS", "0 Trusted: yes or unsigned DEB822 entries found"
        )
    return DoctorCheck(
        "unsigned_repos",
        "WARN",
        f"Unsigned or Trusted: yes directive(s) in: {', '.join(unsigned)}",
    )


def _proxy_check(config: MyAptConfig, probe: SystemProbe) -> DoctorCheck:
    dl_env = DownloadEnv(
        apt_conf_file=probe.apt_conf_file,
        apt_conf_dir=probe.apt_conf_dir,
    )
    active_proxy = detect_active_proxy(config, dl_env)
    if not active_proxy:
        return DoctorCheck("proxy", "SKIPPED", "No custom download proxy configured")
    safe_proxy = redact_secrets(active_proxy)
    proxy_policy = NetPolicy(
        require_https=False,
        allow_private_lan=True,
        allow_loopback=True,
    )
    try:
        validate_url(active_proxy, proxy_policy, skip_dns_for_proxy=True)
    except MyAptError as exc:
        return DoctorCheck(
            "proxy", "FAIL", f"Unsafe proxy URL ({safe_proxy}): {exc.message}"
        )
    return DoctorCheck("proxy", "PASS", f"Configured LAN/HTTP proxy: {safe_proxy}")


def _apt_binary_check(probe: SystemProbe) -> DoctorCheck:
    apt_path = probe.which("apt-get")
    if apt_path:
        return DoctorCheck("apt_get", "PASS", apt_path)
    return DoctorCheck("apt_get", "FAIL", "apt-get not found in PATH")


def _zstd_check(probe: SystemProbe) -> DoctorCheck:
    if detect_dpkg_zstd_support(probe):
        return DoctorCheck("dpkg_zstd", "PASS", "zstd supported")
    return DoctorCheck("dpkg_zstd", "WARN", "zstd not supported (only focal PPA safe)")


def _locks_check(probe: SystemProbe) -> DoctorCheck:
    locks = inspect_active_locks(probe.lock_paths, proc_root=probe.proc_root)
    if not locks:
        return DoctorCheck("active_locks", "PASS", "0 active locks")
    return DoctorCheck("active_locks", "WARN", f"{len(locks)} active lock(s) detected")


def _keyrings_check(probe: SystemProbe) -> DoctorCheck:
    status = "PASS" if probe.keyrings_dir.is_dir() else "WARN"
    return DoctorCheck("keyrings", status, str(probe.keyrings_dir))


def _hostgrid_check(enrolled: bool, enforced: bool) -> DoctorCheck:
    return DoctorCheck(
        "hostgrid",
        "PASS",
        f"enrolled={'true' if enrolled else 'false'}, enforced={'true' if enforced else 'false'}",
    )


def _has_doctor_failure(checks: Sequence[DoctorCheck]) -> bool:
    return any(c.status == "FAIL" for c in checks)


def view_doctor(
    config: MyAptConfig,
    probe: SystemProbe | None = None,
) -> tuple[dict[str, Any], ExitCode]:
    """Run read-only diagnostic checks returning PASS/WARN/FAIL/SKIPPED per component."""
    p = SystemProbe() if probe is None else probe
    repos = collect_apt_sources(p.sources_list_path, p.sources_dir)
    free_mb = p.disk_free_bytes(p.apt_cache_dir) // (1024 * 1024)
    enrolled = is_hostgrid_enrolled(config)
    enforced = enrolled and config.hostgrid.respect_governance
    checks = [
        _apt_binary_check(p),
        _dpkg_audit_check(p),
        _zstd_check(p),
        _locks_check(p),
        _keyrings_check(p),
        _unsigned_repos_check(repos),
        _disk_check(free_mb),
        _hostgrid_check(enrolled, enforced),
        _proxy_check(config, p),
    ]
    failed = _has_doctor_failure(checks)
    data = {
        "healthy": not failed,
        "hostgrid_enrolled": enrolled,
        "hostgrid_governance_enforced": enforced,
        "checks": [c.to_dict() for c in checks],
    }
    return data, (ExitCode.PARTIAL_OR_MISSING if failed else ExitCode.OK)


def view_search(
    query: str,
    *,
    limit: int = 20,
    installed_only: bool = False,
    probe: SystemProbe | None = None,
) -> dict[str, Any]:
    """Search APT package cache and return bounded compact items."""
    p = SystemProbe() if probe is None else probe
    return run_search(query, p.runner, limit=limit, installed_only=installed_only)


def view_policy(
    packages: Sequence[str],
    *,
    limit: int = 50,
    probe: SystemProbe | None = None,
) -> dict[str, Any]:
    """Inspect installed vs candidate versions and origins via `apt-cache policy`."""
    p = SystemProbe() if probe is None else probe
    return run_policy(packages, p.runner, limit=limit)


def view_list(
    mode: str,
    *,
    limit: int = 50,
    probe: SystemProbe | None = None,
    config: MyAptConfig | None = None,
) -> dict[str, Any]:
    """List packages filtered by installed, manual, upgradable, security, or held."""
    p = SystemProbe() if probe is None else probe
    if mode == "held":
        return run_held_list(p.runner, limit=limit, extra_dpkg_args=p.extra_dpkg_args)
    return run_list(mode, p.runner, limit=limit, config=config)


def view_repo_list(probe: SystemProbe | None = None) -> dict[str, Any]:
    """List all configured APT repositories across `.sources` and `.list`."""
    p = SystemProbe() if probe is None else probe
    entries = collect_apt_sources(p.sources_list_path, p.sources_dir)
    return {"count": len(entries), "sources": [item.to_dict() for item in entries]}


def view_ppa_list(probe: SystemProbe | None = None) -> dict[str, Any]:
    """List Launchpad PPAs configured on this host."""
    p = SystemProbe() if probe is None else probe
    entries = collect_apt_sources(p.sources_list_path, p.sources_dir)
    ppas = [ppa for entry in entries if (ppa := repo_to_ppa(entry))]
    return {"count": len(ppas), "ppas": [item.to_dict() for item in ppas]}
