# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Typed frozen dataclasses shared across myapt layers."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from myapt.errors import ExitCode

DEFAULT_PROTECTED_PACKAGES: tuple[str, ...] = (
    "openssh-server",
    "systemd",
    "systemd-sysv",
    "init",
    "libc6",
    "apt",
    "dpkg",
    "ca-certificates",
    "sudo",
    "ufw",
    "nftables",
    "hostgrid-agent",
)
DEFAULT_PPA_SUITE_ORDER: tuple[str, ...] = ("focal", "jammy", "noble")


@dataclass(frozen=True)
class DefaultsConfig:
    """General execution defaults and byte budgets."""

    update_timeout_sec: int = 120
    apt_timeout_sec: int = 600
    lock_timeout_sec: int = 60
    max_bytes: int = 4096
    no_recommends: bool = False


@dataclass(frozen=True)
class DownloadConfig:
    """Parallel pure-stdlib downloader settings."""

    workers: int = 6
    max_connections_per_host: int = 4
    ppa_connections_per_host: int = 2
    range_min_bytes: int = 2097152
    range_chunks: int = 4
    http_timeout_sec: int = 30
    retries: int = 3
    require_https: bool = False
    proxy: str = ""


@dataclass(frozen=True)
class PpaConfig:
    """Launchpad PPA suite probing settings."""

    non_ubuntu_suite_order: tuple[str, ...] = DEFAULT_PPA_SUITE_ORDER


@dataclass(frozen=True)
class SafetyConfig:
    """Agent safety guardrails and protected packages."""

    read_only: bool = False
    allow_removals: bool = False
    protected_packages: tuple[str, ...] = DEFAULT_PROTECTED_PACKAGES


@dataclass(frozen=True)
class HostGridConfig:
    """HostGrid Day-2 governance integration settings."""

    respect_governance: bool = True
    agent_config_path: str = "/etc/hostgrid/agent.json"


@dataclass(frozen=True)
class LoggingConfig:
    """Rotating log file settings."""

    dir: str = "/var/log/myapt"
    max_log_files: int = 50
    max_file_bytes: int = 5242880


@dataclass(frozen=True)
class MyAptConfig:
    """Root validated configuration model."""

    defaults: DefaultsConfig = field(default_factory=DefaultsConfig)
    download: DownloadConfig = field(default_factory=DownloadConfig)
    ppa: PpaConfig = field(default_factory=PpaConfig)
    safety: SafetyConfig = field(default_factory=SafetyConfig)
    hostgrid: HostGridConfig = field(default_factory=HostGridConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    source_path: str | None = None


@dataclass(frozen=True)
class GlobalOptions:
    """CLI global and automation flags."""

    config_path: str | None = None
    json_output: bool = False
    pretty: bool = False
    quiet_ok: bool = False
    max_bytes: int = 4096
    dry_run: bool = False
    no_color: bool = False


@dataclass(frozen=True)
class CommandEnvelope:
    """Canonical command result envelope for Dual-UX rendering."""

    command: str
    ok: bool
    exit_code: ExitCode
    data: dict[str, Any] = field(default_factory=dict)
    errors: tuple[str, ...] = ()
    hints: tuple[str, ...] = ()


@dataclass(frozen=True)
class LockInfo:
    """Read-only description of an active APT/dpkg lock holder."""

    path: str
    pid: int | None
    process: str | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize lock info to a JSON-compatible dictionary."""
        return {"path": self.path, "pid": self.pid, "process": self.process}


@dataclass(frozen=True)
class DownloadItem:
    """Single package artifact parsed from `apt-get --print-uris`."""

    url: str
    filename: str
    size: int
    checksum_type: str
    checksum: str


@dataclass(frozen=True)
class PlanResult:
    """Structured simulation result parsed from `apt-get -s`."""

    operation: str
    to_install: tuple[str, ...] = ()
    to_upgrade: tuple[str, ...] = ()
    to_remove: tuple[str, ...] = ()
    kept_back: tuple[str, ...] = ()
    download_bytes: int = 0
    disk_delta_bytes: int = 0
    guarded_removals: tuple[str, ...] = ()
    conflicts: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize plan result to a JSON-compatible dictionary."""
        return {
            "operation": self.operation,
            "to_install": list(self.to_install),
            "to_upgrade": list(self.to_upgrade),
            "to_remove": list(self.to_remove),
            "kept_back": list(self.kept_back),
            "download_bytes": self.download_bytes,
            "disk_delta_bytes": self.disk_delta_bytes,
            "guarded_removals": list(self.guarded_removals),
            "conflicts": list(self.conflicts),
        }


@dataclass(frozen=True)
class SafetyContext:
    """Execution context evaluated by pre-mutation and plan guardrails."""

    command: str
    dry_run: bool = False
    allow_removals: bool = False
    allow_protected: bool = False
    allow_managed_host: bool = False
    assume_yes: bool = False
    is_tty: bool = False
    euid: int | None = None
    target_path: str | None = None


@dataclass(frozen=True)
class DoctorCheck:
    """Single diagnostic result emitted by `myapt doctor`."""

    name: str
    status: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        """Serialize check to a JSON-compatible dictionary."""
        return {"name": self.name, "status": self.status, "detail": self.detail}


@dataclass(frozen=True)
class RepoEntry:
    """Parsed APT source entry (DEB822 or legacy list)."""

    file: str
    format: str
    uris: tuple[str, ...]
    suites: tuple[str, ...]
    components: tuple[str, ...]
    signed_by: str | None
    trusted_yes: bool
    enabled: bool
    managed_by_myapt: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize repository entry to a JSON-compatible dictionary."""
        return {
            "file": self.file,
            "format": self.format,
            "uris": list(self.uris),
            "suites": list(self.suites),
            "components": list(self.components),
            "signed_by": self.signed_by,
            "trusted_yes": self.trusted_yes,
            "enabled": self.enabled,
            "managed_by_myapt": self.managed_by_myapt,
        }


@dataclass(frozen=True)
class PpaEntry:
    """Parsed Launchpad PPA entry derived from APT sources."""

    ppa: str
    suite: str
    key_file: str | None
    sources_file: str
    managed_by_myapt: bool
    enabled: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize PPA entry to a JSON-compatible dictionary."""
        return {
            "ppa": self.ppa,
            "suite": self.suite,
            "key_file": self.key_file,
            "sources_file": self.sources_file,
            "managed_by_myapt": self.managed_by_myapt,
            "enabled": self.enabled,
        }


@dataclass(frozen=True)
class AptCommandSpec:
    """Concrete non-interactive APT command specification."""

    args: tuple[str, ...]
    timeout_sec: int
    env: dict[str, str]


@dataclass(frozen=True)
class DownloadReport:
    """Structured metrics returned by the pure-stdlib parallel downloader."""

    download_engine: str
    downloaded_count: int = 0
    cached_count: int = 0
    download_bytes: int = 0
    cached_bytes: int = 0
    range_used_count: int = 0
    proxy_used: bool = False
    duration_ms: int = 0
    fallback_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize download report to a JSON-compatible dictionary."""
        result: dict[str, Any] = {
            "download_engine": self.download_engine,
            "downloaded_count": self.downloaded_count,
            "cached_count": self.cached_count,
            "download_bytes": self.download_bytes,
            "cached_bytes": self.cached_bytes,
            "range_used_count": self.range_used_count,
            "proxy_used": self.proxy_used,
            "duration_ms": self.duration_ms,
        }
        if self.fallback_reason:
            result["fallback_reason"] = self.fallback_reason
        return result


@dataclass(frozen=True)
class RepoAddRequest:
    """Parameters for adding a custom signed DEB822 repository."""

    name: str
    uri: str
    suite: str
    components: tuple[str, ...]
    key_url: str | None = None
    key_fingerprint: str | None = None
    key_file: str | None = None
    arch: str | None = None
    dry_run: bool = False


@dataclass(frozen=True)
class PpaAddRequest:
    """Parameters for adding a Launchpad PPA natively."""

    slug: str
    suite: str | None = None
    dry_run: bool = False


@dataclass(frozen=True)
class AptRunOutcome:
    """Captured result of a non-interactive APT/dpkg subprocess run."""

    returncode: int
    stdout: str
    stderr: str
    log_path: str
    duration_ms: int
    timed_out: bool = False


@dataclass(frozen=True)
class InstallRequest:
    """Parameters for `myapt install`."""

    packages: tuple[str, ...]
    update: bool = False
    clean: bool = False
    no_recommends: bool = False
    download_only: bool = False
    allow_removals: bool = False
    allow_protected: bool = False
    dry_run: bool = False


@dataclass(frozen=True)
class UpgradeRequest:
    """Parameters for `myapt upgrade`."""

    full: bool = False
    security_only: bool = False
    allow_removals: bool = False
    allow_protected: bool = False
    dry_run: bool = False


@dataclass(frozen=True)
class RemoveRequest:
    """Parameters for `myapt remove`."""

    packages: tuple[str, ...]
    purge: bool = False
    autoremove: bool = False
    allow_protected: bool = False
    dry_run: bool = False


@dataclass(frozen=True)
class AutoremoveRequest:
    """Parameters for `myapt autoremove`."""

    purge: bool = False
    allow_protected: bool = False
    dry_run: bool = False


@dataclass(frozen=True)
class FixRequest:
    """Parameters for `myapt fix`."""

    allow_removals: bool = False
    allow_protected: bool = False
    dry_run: bool = False


@dataclass(frozen=True)
class HoldRequest:
    """Parameters for `myapt hold` and `myapt unhold`."""

    packages: tuple[str, ...]
    dry_run: bool = False
