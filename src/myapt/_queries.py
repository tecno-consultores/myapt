# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Read-only package query helpers (`search`, `policy`, `list`) for `myapt.views`."""

from __future__ import annotations

import re
import subprocess  # nosec B404
from collections.abc import Callable, Sequence
from typing import Any

from myapt.apt_runner import build_apt_base_args, build_noninteractive_env
from myapt.config import default_config
from myapt.errors import ExitCode, MyAptError
from myapt.models import AptCommandSpec, MyAptConfig
from myapt.planner import PlanRequest, parse_simulation_output
from myapt.safety import validate_package_specs

ProbeRunner = Callable[[AptCommandSpec], subprocess.CompletedProcess[str]]
_PRIORITY_LINE_RE = re.compile(r"^ {7,}-?\d+\s+\S+")
_MAX_QUERY_LIMIT = 10000


def run_probe_cmd(
    runner: ProbeRunner,
    args: Sequence[str],
    timeout_sec: int = 30,
) -> subprocess.CompletedProcess[str] | None:
    """Execute a read-only probe command with non-interactive environment."""
    spec = AptCommandSpec(
        args=tuple(args),
        timeout_sec=timeout_sec,
        env=build_noninteractive_env(),
    )
    try:
        return runner(spec)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None


def validate_query_limit(limit: int) -> int:
    """Validate `--limit` argument is within `[1, 10000]`."""
    if limit < 1 or limit > _MAX_QUERY_LIMIT:
        raise MyAptError(
            ExitCode.USAGE_ERROR,
            f"Invalid --limit value: {limit} (must be between 1 and {_MAX_QUERY_LIMIT}).",
        )
    return limit


def _parse_dpkg_query_line(line: str) -> tuple[str, str] | None:
    parts = line.split("\t")
    if len(parts) == 3 and parts[2].strip().endswith(" installed"):
        return parts[0], parts[1]
    return None


def _collect_installed_pairs(stdout: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in stdout.splitlines():
        pair = _parse_dpkg_query_line(line)
        if pair is not None:
            result[pair[0]] = pair[1]
    return result


def installed_versions(runner: ProbeRunner, *, strict: bool = False) -> dict[str, str]:
    """Return mapping of installed package names to installed versions."""
    proc = run_probe_cmd(
        runner,
        ["dpkg-query", "-W", "-f=${binary:Package}\t${Version}\t${Status}\n"],
        timeout_sec=20,
    )
    if not proc or proc.returncode != 0:
        if strict:
            raise MyAptError(ExitCode.GENERIC_ERROR, "dpkg-query failed.")
        return {}
    return _collect_installed_pairs(proc.stdout)


def _validate_search_query(query: str) -> str:
    clean_query = query.strip()
    if not clean_query or clean_query.startswith("-"):
        raise MyAptError(
            ExitCode.USAGE_ERROR,
            f"Invalid search query: {query!r}",
            hints=("Provide a non-empty search query not starting with '-'.",),
        )
    return clean_query


def _build_bare_index(installed: dict[str, str]) -> dict[str, str]:
    bare: dict[str, str] = {}
    for name, ver in sorted(installed.items()):
        bare.setdefault(name.split(":", 1)[0], ver)
    return bare


def _lookup_installed(
    installed: dict[str, str],
    bare_index: dict[str, str],
    pkg: str,
) -> str | None:
    exact = installed.get(pkg)
    if exact is not None:
        return exact
    return bare_index.get(pkg)


def _parse_search_entry(
    line: str,
    installed: dict[str, str],
    bare_index: dict[str, str],
) -> dict[str, Any] | None:
    if " - " not in line:
        return None
    name, summary = line.split(" - ", 1)
    pkg = name.strip()
    ver = _lookup_installed(installed, bare_index, pkg)
    return {
        "name": pkg,
        "version": "" if ver is None else ver,
        "installed": ver is not None,
        "summary": summary.strip(),
    }


def _matches_installed_filter(
    entry: dict[str, Any],
    *,
    installed_only: bool,
) -> bool:
    return bool(entry["installed"]) if installed_only else True


def _parse_search_lines(
    stdout: str,
    installed: dict[str, str],
    *,
    installed_only: bool,
) -> list[dict[str, Any]]:
    bare_index = _build_bare_index(installed)
    hits: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        entry = _parse_search_entry(line, installed, bare_index)
        if entry is not None and _matches_installed_filter(
            entry, installed_only=installed_only
        ):
            hits.append(entry)
    return hits


def paginate_items(
    items: list[dict[str, Any]],
    limit: int,
    *,
    extra: dict[str, Any],
) -> dict[str, Any]:
    """Slice list items to validated `limit` and attach count/total/truncated metadata."""
    safe_limit = validate_query_limit(limit)
    sliced = items[:safe_limit]
    return {
        **extra,
        "count": len(sliced),
        "total": len(items),
        "truncated": len(items) > safe_limit,
        "items": sliced,
    }


def run_search(
    query: str,
    runner: ProbeRunner,
    *,
    limit: int = 20,
    installed_only: bool = False,
) -> dict[str, Any]:
    """Execute read-only `apt-cache search` and format bounded results."""
    clean_query = _validate_search_query(query)
    safe_limit = validate_query_limit(limit)
    installed = installed_versions(runner)
    proc = run_probe_cmd(runner, ["apt-cache", "search", "--", clean_query], 30)
    if proc is None or proc.returncode != 0:
        raise MyAptError(ExitCode.GENERIC_ERROR, "apt-cache search failed.")
    hits = _parse_search_lines(proc.stdout, installed, installed_only=installed_only)
    return paginate_items(hits, safe_limit, extra={"query": clean_query})


def _normalize_policy_val(line: str) -> str | None:
    raw = line.split(":", 1)[1].strip()
    return None if raw == "(none)" else raw


def _apply_policy_line(state: dict[str, Any], raw_line: str) -> None:
    stripped = raw_line.strip()
    if stripped.startswith("Installed:"):
        state["installed"] = _normalize_policy_val(stripped)
    elif stripped.startswith("Candidate:"):
        state["candidate"] = _normalize_policy_val(stripped)
    elif state["origin"] is None and _PRIORITY_LINE_RE.match(raw_line):
        state["origin"] = stripped


def _parse_policy_block(lines: Sequence[str]) -> dict[str, Any] | None:
    if not lines:
        return None
    state: dict[str, Any] = {
        "package": lines[0].rstrip(":").strip(),
        "installed": None,
        "candidate": None,
        "origin": None,
    }
    for line in lines[1:]:
        _apply_policy_line(state, line)
    return state


def _is_policy_header(line: str) -> bool:
    return bool(line) and not line[0].isspace() and line.endswith(":")


def _append_policy_line(blocks: list[list[str]], line: str) -> None:
    if _is_policy_header(line):
        blocks.append([line])
    elif blocks:
        blocks[-1].append(line)


def _split_policy_blocks(stdout: str) -> list[list[str]]:
    blocks: list[list[str]] = []
    for line in stdout.splitlines():
        _append_policy_line(blocks, line)
    return blocks


def _parse_policy_stdout(stdout: str) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for block in _split_policy_blocks(stdout):
        entry = _parse_policy_block(block)
        if entry is not None:
            items.append(entry)
    return items


def _find_missing_policy_pkgs(
    requested: Sequence[str],
    items: Sequence[dict[str, Any]],
) -> list[str]:
    found = {str(item["package"]) for item in items}
    missing: list[str] = []
    for spec in requested:
        base = spec.split("=", 1)[0].split("/", 1)[0]
        if base not in found and base.split(":", 1)[0] not in found:
            missing.append(spec)
    return missing


def run_policy(
    packages: Sequence[str],
    runner: ProbeRunner,
    *,
    limit: int = 50,
) -> dict[str, Any]:
    """Execute read-only `apt-cache policy` for validated package names."""
    if not packages:
        raise MyAptError(
            ExitCode.USAGE_ERROR,
            "Command 'policy' requires at least one package name.",
        )
    safe_limit = validate_query_limit(limit)
    validated = validate_package_specs(packages)
    proc = run_probe_cmd(runner, ["apt-cache", "policy", "--", *validated], 20)
    if proc is None or proc.returncode != 0:
        raise MyAptError(ExitCode.GENERIC_ERROR, "apt-cache policy failed.")
    items = _parse_policy_stdout(proc.stdout)
    missing = _find_missing_policy_pkgs(validated, items)
    extra: dict[str, Any] = {"missing": missing} if missing else {}
    return paginate_items(items, safe_limit, extra=extra)


def _manual_entry(
    pkg: str,
    installed: dict[str, str],
    bare_index: dict[str, str],
) -> dict[str, Any]:
    ver = _lookup_installed(installed, bare_index, pkg)
    return {"name": pkg, "version": "" if ver is None else ver}


def _collect_manual_items(
    stdout: str,
    installed: dict[str, str],
) -> list[dict[str, Any]]:
    bare_index = _build_bare_index(installed)
    return [
        _manual_entry(pkg, installed, bare_index)
        for raw in stdout.splitlines()
        if (pkg := raw.strip())
    ]


def _list_manual(runner: ProbeRunner) -> list[dict[str, Any]]:
    proc = run_probe_cmd(runner, ["apt-mark", "showmanual"], 20)
    if proc is None or proc.returncode != 0:
        raise MyAptError(ExitCode.GENERIC_ERROR, "apt-mark showmanual failed.")
    return _collect_manual_items(proc.stdout, installed_versions(runner))


def _upgradable_args(config: MyAptConfig | None) -> list[str]:
    active = default_config() if config is None else config
    return [*build_apt_base_args(active), "-s", "upgrade"]


def _list_upgradable(
    runner: ProbeRunner,
    *,
    security_only: bool,
    config: MyAptConfig | None = None,
) -> list[dict[str, Any]]:
    proc = run_probe_cmd(runner, _upgradable_args(config), 30)
    if proc is None or proc.returncode != 0:
        raise MyAptError(ExitCode.GENERIC_ERROR, "apt-get -s upgrade failed.")
    plan = parse_simulation_output(
        PlanRequest("upgrade", security_only=security_only),
        proc.stdout,
        proc.stderr,
        frozenset(),
    )
    return [{"name": pkg} for pkg in plan.to_upgrade]


_DPKG_STATE_FMT = (
    "${Package}\t${Architecture}\t${db:Status-Want}\t${db:Status-Status}\t${Version}\n"
)


def _dpkg_admindir_args(extra_dpkg_args: Sequence[str]) -> list[str]:
    result: list[str] = []
    idx = 0
    while idx < len(extra_dpkg_args):
        arg = extra_dpkg_args[idx]
        if arg.startswith("--admindir="):
            result.append(arg)
        elif arg == "--admindir" and idx + 1 < len(extra_dpkg_args):
            result.extend((arg, extra_dpkg_args[idx + 1]))
            idx += 1
        idx += 1
    return result


def _parse_dpkg_state_rows(stdout: str) -> list[tuple[str, str, str, str]]:
    rows: list[tuple[str, str, str, str]] = []
    for line in stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 5 or parts[3].strip() != "installed":
            continue
        pkg = parts[0].strip()
        if pkg:
            rows.append((pkg, parts[1].strip(), parts[2].strip(), parts[4].strip()))
    return rows


def _query_dpkg_state_rows(
    runner: ProbeRunner,
    *,
    strict: bool,
    extra_dpkg_args: Sequence[str] = (),
) -> list[tuple[str, str, str, str]]:
    cmd = [
        "dpkg-query",
        *_dpkg_admindir_args(extra_dpkg_args),
        "-W",
        f"-f={_DPKG_STATE_FMT}",
    ]
    proc = run_probe_cmd(runner, cmd, 15)
    if proc is None or proc.returncode != 0:
        if strict:
            raise MyAptError(
                ExitCode.GENERIC_ERROR,
                "dpkg-query failed while reading package selection states.",
            )
        return []
    return _parse_dpkg_state_rows(proc.stdout)


def _native_dpkg_arch(
    runner: ProbeRunner,
    extra_dpkg_args: Sequence[str] = (),
) -> str:
    cmd = ["dpkg", *_dpkg_admindir_args(extra_dpkg_args), "--print-architecture"]
    proc = run_probe_cmd(runner, cmd, 10)
    if proc is None or proc.returncode != 0:
        return ""
    return proc.stdout.strip()


def _resolve_bare_pkg_state(
    entries: list[tuple[str, str]],
    native_arch: str,
) -> str:
    by_arch = dict(entries)
    if native_arch and native_arch in by_arch:
        return by_arch[native_arch]
    if "all" in by_arch:
        return by_arch["all"]
    return sorted(entries)[0][1]


def installed_package_states(
    runner: ProbeRunner,
    *,
    extra_dpkg_args: Sequence[str] = (),
) -> dict[str, str]:
    """Return installed package selection want states (`install`/`hold`) by name and `name:arch`."""
    rows = _query_dpkg_state_rows(runner, strict=True, extra_dpkg_args=extra_dpkg_args)
    native_arch = _native_dpkg_arch(runner, extra_dpkg_args=extra_dpkg_args)
    by_pkg: dict[str, list[tuple[str, str]]] = {}
    states: dict[str, str] = {}
    for pkg, arch, want, _ver in rows:
        if arch:
            states[f"{pkg}:{arch}"] = want
        by_pkg.setdefault(pkg, []).append((arch, want))
    for pkg, entries in by_pkg.items():
        states[pkg] = _resolve_bare_pkg_state(entries, native_arch)
    return states


def held_packages(
    runner: ProbeRunner,
    *,
    strict: bool = False,
    extra_dpkg_args: Sequence[str] = (),
) -> list[dict[str, str]]:
    """Return sorted installed packages currently marked `hold` in dpkg."""
    rows = _query_dpkg_state_rows(
        runner, strict=strict, extra_dpkg_args=extra_dpkg_args
    )
    items = [
        {"name": pkg, "version": ver, "arch": arch}
        for pkg, arch, want, ver in rows
        if want == "hold"
    ]
    items.sort(key=lambda item: (item["name"], item["arch"]))
    return items


def run_held_list(
    runner: ProbeRunner,
    *,
    limit: int = 50,
    extra_dpkg_args: Sequence[str] = (),
) -> dict[str, Any]:
    """List held packages read-only with deterministic pagination (`REQ-023`)."""
    safe_limit = validate_query_limit(limit)
    items = held_packages(runner, strict=True, extra_dpkg_args=extra_dpkg_args)
    return paginate_items(items, safe_limit, extra={"filter": "held"})


def _list_installed(runner: ProbeRunner) -> list[dict[str, Any]]:
    return [
        {"name": name, "version": ver}
        for name, ver in sorted(installed_versions(runner, strict=True).items())
    ]


def run_list(
    mode: str,
    runner: ProbeRunner,
    *,
    limit: int = 50,
    config: MyAptConfig | None = None,
) -> dict[str, Any]:
    """List packages filtered by installed, manual, upgradable, security, or held."""
    safe_limit = validate_query_limit(limit)
    dispatch: dict[str, Callable[[], list[dict[str, Any]]]] = {
        "manual": lambda: _list_manual(runner),
        "upgradable": lambda: _list_upgradable(
            runner, security_only=False, config=config
        ),
        "security": lambda: _list_upgradable(runner, security_only=True, config=config),
        "installed": lambda: _list_installed(runner),
        "held": lambda: held_packages(runner, strict=True),
    }
    handler = dispatch.get(mode)
    if handler is None:
        raise MyAptError(ExitCode.USAGE_ERROR, f"Unsupported list filter: {mode!r}")
    return paginate_items(handler(), safe_limit, extra={"filter": mode})
