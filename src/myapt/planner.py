# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Non-interactive APT command builders, read-only `apt-get -s` simulator, and URI parser."""

from __future__ import annotations

import os
import re
import subprocess  # nosec B404
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

from myapt.errors import ExitCode, MyAptError
from myapt.models import AptCommandSpec, DownloadItem, MyAptConfig, PlanResult
from myapt.safety import validate_package_specs

VALID_PLAN_OPERATIONS: frozenset[str] = frozenset(
    {"install", "upgrade", "remove", "purge"}
)
_INST_RE = re.compile(r"^Inst\s+(\S+)\s+(?:\[([^\]]+)\]\s+)?\(([^)]*)\)")
_REMV_RE = re.compile(r"^(?:Remv|Purg)\s+(\S+)\b")
_NEED_RE = re.compile(
    r"Need to get\s+(?:[0-9.,]+\s+[A-Za-z]+/)?([0-9.,]+)\s*([A-Za-z]+)\s+of archives",
    re.IGNORECASE,
)
_DISK_USED_RE = re.compile(
    r"After this operation,\s+([0-9.,]+)\s*([A-Za-z]+)\s+of additional disk space will be used",
    re.IGNORECASE,
)
_DISK_FREED_RE = re.compile(
    r"After this operation,\s+([0-9.,]+)\s*([A-Za-z]+)\s+disk space will be freed",
    re.IGNORECASE,
)
_PRINT_URI_RE = re.compile(r"^'([^']+)'\s+(\S+)\s+(\d+)(?:\s+(\S+))?$")
_CONFLICT_PREFIXES: tuple[str, ...] = (
    "E:",
    "The following packages have unmet dependencies:",
    "Depends:",
    "Conflicts:",
    "Breaks:",
)
_UNIT_MULTIPLIERS: dict[str, int] = {
    "b": 1,
    "kb": 1000,
    "mb": 1000**2,
    "gb": 1000**3,
    "kib": 1024,
    "mib": 1024**2,
    "gib": 1024**3,
}

CommandRunner = Callable[[AptCommandSpec], subprocess.CompletedProcess[str]]


@dataclass(frozen=True)
class PlanRequest:
    """Parameters for a read-only APT simulation."""

    operation: str
    packages: tuple[str, ...] = ()
    security_only: bool = False


def build_noninteractive_env(
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build deterministic LXC-safe non-interactive environment for APT/dpkg."""
    env = dict(os.environ if base_env is None else base_env)
    env["DEBIAN_FRONTEND"] = "noninteractive"
    env["APT_LISTCHANGES_FRONTEND"] = "none"
    env["NEEDRESTART_MODE"] = "l"
    env["UCF_FORCE_CONFFOLD"] = "1"
    env["LC_ALL"] = "C"
    return env


def build_apt_base_args(config: MyAptConfig) -> list[str]:
    """Build mandatory non-interactive `apt-get` CLI flags (shell=False)."""
    return [
        "apt-get",
        "-o",
        "Dpkg::Options::=--force-confdef",
        "-o",
        "Dpkg::Options::=--force-confold",
        "-o",
        f"DPkg::Lock::Timeout={config.defaults.lock_timeout_sec}",
        "-o",
        "Dpkg::Progress-Fancy=0",
        "-o",
        "Acquire::Retries=3",
    ]


def build_simulation_cmd(
    request: PlanRequest,
    config: MyAptConfig,
) -> AptCommandSpec:
    """Build strictly read-only `apt-get -s` command specification."""
    if request.operation not in VALID_PLAN_OPERATIONS:
        raise MyAptError(
            ExitCode.USAGE_ERROR,
            f"Unsupported plan operation: {request.operation!r}",
            hints=("Use one of: install, upgrade, remove, purge.",),
        )
    validated = _validate_plan_packages(request)
    args = [*build_apt_base_args(config), "-s", request.operation]
    if request.operation == "install" and config.defaults.no_recommends:
        args.append("--no-install-recommends")
    if validated:
        args.extend(["--", *validated])
    timeout = min(config.defaults.update_timeout_sec, 120)
    return AptCommandSpec(
        args=tuple(args),
        timeout_sec=timeout,
        env=build_noninteractive_env(),
    )


def _validate_plan_packages(request: PlanRequest) -> tuple[str, ...]:
    if request.operation == "upgrade":
        if request.packages:
            raise MyAptError(
                ExitCode.USAGE_ERROR,
                "Operation 'upgrade' does not accept package positional arguments.",
                hints=("Run 'myapt plan upgrade --json' without package names.",),
            )
        return ()
    if not request.packages:
        raise MyAptError(
            ExitCode.USAGE_ERROR,
            f"Operation '{request.operation}' requires at least one package name.",
            hints=(f"Example: myapt plan {request.operation} curl --json",),
        )
    return validate_package_specs(request.packages)


def parse_size_to_bytes(number_text: str, unit: str) -> int:
    """Convert APT human size (e.g. '1,234', 'kB') into integer bytes."""
    cleaned = number_text.replace(",", "").strip()
    multiplier = _UNIT_MULTIPLIERS.get(unit.strip().lower(), 1)
    try:
        return round(float(cleaned) * multiplier)
    except ValueError:
        return 0


def _is_security_origin(origin_text: str) -> bool:
    lowered = origin_text.lower()
    return "-security" in lowered or "debian-security" in lowered


def _parse_kept_back(lines: Sequence[str]) -> tuple[str, ...]:
    kept: list[str] = []
    in_block = False
    for line in lines:
        if line.startswith("The following packages have been kept back:"):
            in_block = True
            continue
        if in_block and line.startswith((" ", "\t")):
            kept.extend(line.split())
            continue
        in_block = False
    return tuple(kept)


def _parse_sizes(text: str) -> tuple[int, int]:
    download_bytes = 0
    need_match = _NEED_RE.search(text)
    if need_match:
        download_bytes = parse_size_to_bytes(need_match.group(1), need_match.group(2))
    used_match = _DISK_USED_RE.search(text)
    if used_match:
        return download_bytes, parse_size_to_bytes(
            used_match.group(1), used_match.group(2)
        )
    freed_match = _DISK_FREED_RE.search(text)
    if freed_match:
        return download_bytes, -parse_size_to_bytes(
            freed_match.group(1), freed_match.group(2)
        )
    return download_bytes, 0


def _extract_conflicts(stdout: str, stderr: str) -> tuple[str, ...]:
    combined = f"{stdout}\n{stderr}".splitlines()
    hits: list[str] = []
    for raw in combined:
        line = raw.strip()
        if line and line.startswith(_CONFLICT_PREFIXES):
            hits.append(line)
    return tuple(hits[:12])


def _classify_inst_line(
    line: str,
    *,
    security_only: bool,
) -> tuple[str, str] | None:
    inst = _INST_RE.match(line)
    if not inst:
        return None
    pkg, old_ver, meta = inst.group(1), inst.group(2), inst.group(3)
    if security_only and not _is_security_origin(meta):
        return None
    return ("upgrade" if old_ver else "install"), pkg


def _collect_inst_remv(
    lines: Sequence[str],
    *,
    security_only: bool,
) -> tuple[list[str], list[str], list[str]]:
    to_install: list[str] = []
    to_upgrade: list[str] = []
    to_remove: list[str] = []
    for line in lines:
        classified = _classify_inst_line(line, security_only=security_only)
        if classified is not None:
            (to_upgrade if classified[0] == "upgrade" else to_install).append(
                classified[1]
            )
        elif remv := _REMV_RE.match(line):
            to_remove.append(remv.group(1))
    return to_install, to_upgrade, to_remove


def parse_simulation_output(
    request: PlanRequest,
    stdout: str,
    stderr: str,
    protected: frozenset[str],
) -> PlanResult:
    """Deterministically parse `apt-get -s` output into a typed `PlanResult`."""
    lines = stdout.splitlines()
    to_install, to_upgrade, to_remove = _collect_inst_remv(
        lines,
        security_only=request.security_only,
    )
    kept_back = _parse_kept_back(lines)
    download_bytes, disk_delta_bytes = _parse_sizes(stdout)
    conflicts = _extract_conflicts(stdout, stderr)
    guarded = tuple(sorted(pkg for pkg in to_remove if pkg in protected))
    return PlanResult(
        operation=request.operation,
        to_install=tuple(to_install),
        to_upgrade=tuple(to_upgrade),
        to_remove=tuple(to_remove),
        kept_back=kept_back,
        download_bytes=download_bytes,
        disk_delta_bytes=disk_delta_bytes,
        guarded_removals=guarded,
        conflicts=conflicts,
    )


def parse_print_uris(stdout: str) -> list[DownloadItem]:
    """Parse `apt-get --print-uris -qq` output lines into `DownloadItem` objects."""
    items: list[DownloadItem] = []
    for raw in stdout.splitlines():
        match = _PRINT_URI_RE.match(raw.strip())
        if not match:
            continue
        url, filename, size_s, digest_raw = match.groups()
        checksum_type, checksum = _split_digest(digest_raw or "")
        items.append(
            DownloadItem(
                url=url,
                filename=filename,
                size=int(size_s),
                checksum_type=checksum_type,
                checksum=checksum,
            )
        )
    return items


def _split_digest(raw: str) -> tuple[str, str]:
    if ":" not in raw:
        return "", ""
    algo, digest = raw.split(":", 1)
    return algo.strip().upper(), digest.strip().lower()


def _default_runner(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603  # nosec B603
        list(spec.args),
        capture_output=True,
        text=True,
        timeout=spec.timeout_sec,
        env=spec.env,
        check=False,
    )


def simulate_plan(
    request: PlanRequest,
    config: MyAptConfig,
    *,
    runner: CommandRunner | None = None,
) -> PlanResult:
    """Execute read-only `apt-get -s` simulation and return parsed `PlanResult`."""
    spec = build_simulation_cmd(request, config)
    exec_fn = _default_runner if runner is None else runner
    try:
        proc = exec_fn(spec)
    except FileNotFoundError as exc:
        raise MyAptError(
            ExitCode.GENERIC_ERROR,
            "Required binary 'apt-get' was not found in PATH.",
            hints=("Verify APT is installed on this Debian/Ubuntu system.",),
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise MyAptError(
            ExitCode.GENERIC_ERROR,
            f"APT simulation timed out after {spec.timeout_sec}s.",
            hints=("Check active locks with 'myapt doctor --json'.",),
        ) from exc
    result = parse_simulation_output(
        request,
        proc.stdout,
        proc.stderr,
        frozenset(config.safety.protected_packages),
    )
    if proc.returncode != 0:
        raise MyAptError(
            ExitCode.GENERIC_ERROR,
            f"APT simulation failed with exit code {proc.returncode}.",
            data=result.to_dict(),
            hints=("Inspect 'conflicts' or run 'myapt doctor --json'.",),
        )
    return result
