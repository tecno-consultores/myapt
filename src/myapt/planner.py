# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Non-interactive APT command builders, read-only `apt-get -s` simulator, and URI parser."""

from __future__ import annotations

import re
import subprocess  # nosec B404
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace

from myapt.apt_runner import (
    build_apt_base_args,
    build_noninteractive_env,
    default_subprocess_runner,
)
from myapt.errors import ExitCode, MyAptError
from myapt.models import AptCommandSpec, DownloadItem, MyAptConfig, PlanResult
from myapt.safety import validate_package_specs

VALID_PLAN_OPERATIONS: frozenset[str] = frozenset(
    {"install", "upgrade", "remove", "purge"}
)
_INST_RE = re.compile(r"^Inst\s+(\S+)\s+(?:\[([^\]]+)\]\s+)?\(([^)]*)\)")
_REMV_RE = re.compile(r"^(?:Remv|Purg)\s+(\S+)(?=\s|$)")
_NEED_RE = re.compile(
    r"Need to get\s+([0-9.,]+)\s*([A-Za-z]+)(?:/[0-9.,]+\s*[A-Za-z]+)?\s+of archives",
    re.IGNORECASE,
)
_DISK_USED_RE = re.compile(
    r"After this operation,\s+([0-9.,]+)\s*([A-Za-z]+)\s+of additional disk space will be used",
    re.IGNORECASE,
)
_DISK_FREED_RE = re.compile(
    r"After this operation,\s+([0-9.,]+)\s*([A-Za-z]+)\s+(?:of\s+)?disk space will be freed",
    re.IGNORECASE,
)
_SECURITY_ORIGIN_RE = re.compile(
    r"(?:^|\s)debian-security:|[:/][a-z0-9._-]+-security(?:\s|\[|\Z)",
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
_CONFLICT_TOKENS: tuple[str, ...] = (
    ": Depends:",
    ": PreDepends:",
    ": Conflicts:",
    ": Breaks:",
)
_KEPT_BACK_HEADERS: tuple[str, ...] = (
    "The following packages have been kept back:",
    "The following upgrades have been deferred due to phasing:",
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
    full: bool = False
    no_recommends: bool = False


__all__ = [
    "VALID_PLAN_OPERATIONS",
    "PlanRequest",
    "build_apt_base_args",
    "build_noninteractive_env",
    "build_simulation_cmd",
    "enrich_plan_download_bytes",
    "parse_print_uris",
    "parse_simulation_output",
    "parse_size_to_bytes",
    "simulate_plan",
]


def _operation_verb(request: PlanRequest) -> str:
    if request.operation == "upgrade" and request.full:
        return "full-upgrade"
    return request.operation


def _wants_no_recommends(request: PlanRequest, config: MyAptConfig) -> bool:
    return request.operation == "install" and (
        request.no_recommends or config.defaults.no_recommends
    )


def _validate_upgrade_flags(request: PlanRequest) -> None:
    if request.security_only or request.full:
        raise MyAptError(
            ExitCode.USAGE_ERROR,
            f"Flags --security-only/--full are only valid with 'plan upgrade', not {request.operation!r}.",
        )


def _validate_plan_flags(request: PlanRequest) -> None:
    if request.operation != "upgrade":
        _validate_upgrade_flags(request)
    if request.operation != "install" and request.no_recommends:
        raise MyAptError(
            ExitCode.USAGE_ERROR,
            f"Flag --no-recommends is only valid with 'plan install', not {request.operation!r}.",
        )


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
    _validate_plan_flags(request)
    validated = _validate_plan_packages(request)
    args = [*build_apt_base_args(config), "-s", _operation_verb(request)]
    if _wants_no_recommends(request, config):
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
    parts = origin_text.strip().split(None, 1)
    if len(parts) < 2:
        return False
    return _SECURITY_ORIGIN_RE.search(parts[1]) is not None


def _parse_kept_back(lines: Sequence[str]) -> tuple[str, ...]:
    kept: list[str] = []
    in_block = False
    for line in lines:
        if line.startswith(_KEPT_BACK_HEADERS):
            in_block = True
            continue
        if in_block and line.startswith((" ", "\t")):
            kept.extend(line.split())
            continue
        in_block = False
    return tuple(dict.fromkeys(kept))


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


def _is_conflict_line(line: str) -> bool:
    if line.startswith(_CONFLICT_PREFIXES):
        return True
    return any(tok in line for tok in _CONFLICT_TOKENS)


def _extract_conflicts(stdout: str, stderr: str) -> tuple[str, ...]:
    combined = f"{stdout}\n{stderr}".splitlines()
    hits = [
        line for raw in combined if (line := raw.strip()) and _is_conflict_line(line)
    ]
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


def _is_protected_pkg(pkg: str, protected: frozenset[str]) -> bool:
    return pkg in protected or pkg.split(":", 1)[0] in protected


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
    guarded = tuple(
        sorted(pkg for pkg in to_remove if _is_protected_pkg(pkg, protected))
    )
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


def _build_uri_probe_spec(spec: AptCommandSpec) -> AptCommandSpec:
    tail = [arg for arg in spec.args[1:] if arg != "-s"]
    args = (
        spec.args[0],
        "-o",
        "Debug::NoLocking=true",
        "--print-uris",
        "-qq",
        *tail,
    )
    return AptCommandSpec(args=args, timeout_sec=spec.timeout_sec, env=spec.env)


def _probe_download_bytes(
    spec: AptCommandSpec,
    exec_fn: CommandRunner,
) -> int:
    try:
        proc = exec_fn(_build_uri_probe_spec(spec))
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return 0
    if proc.returncode != 0:
        return 0
    return sum(item.size for item in parse_print_uris(proc.stdout))


def _record_kib_line(
    raw: str,
    cur_pkg: str,
    seen: set[str],
    *,
    first_per_pkg: bool,
) -> int:
    if not raw.isdigit() or (first_per_pkg and cur_pkg in seen):
        return 0
    seen.add(cur_pkg)
    return int(raw)


def _parse_installed_size_kib(text: str, *, first_per_pkg: bool) -> int:
    total = 0
    seen: set[str] = set()
    cur_pkg = ""
    for line in text.splitlines():
        if line.startswith("Package:"):
            cur_pkg = line.split(":", 1)[1].strip()
        elif line.startswith("Installed-Size:"):
            raw = line.split(":", 1)[1].strip()
            total += _record_kib_line(raw, cur_pkg, seen, first_per_pkg=first_per_pkg)
    return total


def _probe_cmd_stdout(
    args: tuple[str, ...],
    spec: AptCommandSpec,
    exec_fn: CommandRunner,
) -> str:
    try:
        proc = exec_fn(AptCommandSpec(args, spec.timeout_sec, spec.env))
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return ""
    return proc.stdout if proc.returncode == 0 else ""


def _probe_disk_delta_bytes(
    result: PlanResult,
    spec: AptCommandSpec,
    exec_fn: CommandRunner,
) -> int:
    added = (*result.to_install, *result.to_upgrade)
    removed = (*result.to_upgrade, *result.to_remove)
    add_kib = (
        _parse_installed_size_kib(
            _probe_cmd_stdout(("apt-cache", "show", "--", *added), spec, exec_fn),
            first_per_pkg=True,
        )
        if added
        else 0
    )
    rem_out = (
        _probe_cmd_stdout(
            (
                "dpkg-query",
                "-W",
                "-f=Package: ${Package}\nInstalled-Size: ${Installed-Size}\n",
                "--",
                *removed,
            ),
            spec,
            exec_fn,
        )
        if removed
        else 0
    )
    rem_kib = (
        _parse_installed_size_kib(rem_out, first_per_pkg=False)
        if isinstance(rem_out, str)
        else 0
    )
    return (add_kib - rem_kib) * 1024


def _maybe_enrich_download_bytes(
    result: PlanResult,
    spec: AptCommandSpec,
    exec_fn: CommandRunner,
) -> PlanResult:
    if result.download_bytes != 0 or not (result.to_install or result.to_upgrade):
        return result
    probed = _probe_download_bytes(spec, exec_fn)
    return replace(result, download_bytes=probed) if probed > 0 else result


def _has_plan_changes(result: PlanResult) -> bool:
    return bool(result.to_install or result.to_upgrade or result.to_remove)


def _maybe_enrich_disk_delta(
    result: PlanResult,
    spec: AptCommandSpec,
    exec_fn: CommandRunner,
) -> PlanResult:
    if result.disk_delta_bytes != 0 or not _has_plan_changes(result):
        return result
    delta = _probe_disk_delta_bytes(result, spec, exec_fn)
    return replace(result, disk_delta_bytes=delta) if delta != 0 else result


def enrich_plan_download_bytes(
    result: PlanResult,
    spec: AptCommandSpec,
    exec_fn: CommandRunner,
) -> PlanResult:
    """Populate `download_bytes` and `disk_delta_bytes` read-only when `apt-get -s` omits them."""
    updated = _maybe_enrich_download_bytes(result, spec, exec_fn)
    return _maybe_enrich_disk_delta(updated, spec, exec_fn)


def _run_simulation_process(
    spec: AptCommandSpec,
    exec_fn: CommandRunner,
) -> subprocess.CompletedProcess[str]:
    try:
        return exec_fn(spec)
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
    except OSError as exc:
        raise MyAptError(
            ExitCode.GENERIC_ERROR,
            f"APT simulation failed to launch: {exc}",
        ) from exc


def _build_security_upgrade_spec(
    targets: Sequence[str],
    config: MyAptConfig,
) -> AptCommandSpec:
    validated = validate_package_specs(targets)
    args = (
        *build_apt_base_args(config),
        "-s",
        "install",
        "--only-upgrade",
        "--",
        *validated,
    )
    timeout = min(config.defaults.update_timeout_sec, 120)
    return AptCommandSpec(
        args=args,
        timeout_sec=timeout,
        env=build_noninteractive_env(),
    )


def _execute_and_parse_sim(
    request: PlanRequest,
    spec: AptCommandSpec,
    protected: frozenset[str],
    exec_fn: CommandRunner,
) -> PlanResult:
    proc = _run_simulation_process(spec, exec_fn)
    result = parse_simulation_output(request, proc.stdout, proc.stderr, protected)
    if proc.returncode != 0:
        raise MyAptError(
            ExitCode.GENERIC_ERROR,
            f"APT simulation failed with exit code {proc.returncode}.",
            data=result.to_dict(),
            hints=("Inspect 'conflicts' or run 'myapt doctor --json'.",),
        )
    return result


def _simulate_security_upgrade(
    initial: PlanResult,
    config: MyAptConfig,
    protected: frozenset[str],
    exec_fn: CommandRunner,
) -> PlanResult:
    if not initial.to_upgrade:
        return PlanResult(operation="upgrade", kept_back=initial.kept_back)
    exact_spec = _build_security_upgrade_spec(initial.to_upgrade, config)
    exact_req = PlanRequest(operation="upgrade", packages=initial.to_upgrade)
    exact = _execute_and_parse_sim(exact_req, exact_spec, protected, exec_fn)
    merged_kept = tuple(dict.fromkeys((*initial.kept_back, *exact.kept_back)))
    enriched = enrich_plan_download_bytes(exact, exact_spec, exec_fn)
    return replace(enriched, kept_back=merged_kept)


def simulate_plan(
    request: PlanRequest,
    config: MyAptConfig,
    *,
    runner: CommandRunner | None = None,
) -> PlanResult:
    """Execute read-only `apt-get -s` simulation and return parsed `PlanResult`."""
    spec = build_simulation_cmd(request, config)
    exec_fn = default_subprocess_runner if runner is None else runner
    protected = frozenset(config.safety.protected_packages)
    result = _execute_and_parse_sim(request, spec, protected, exec_fn)
    if request.operation == "upgrade" and request.security_only:
        return _simulate_security_upgrade(result, config, protected, exec_fn)
    return enrich_plan_download_bytes(result, spec, exec_fn)
