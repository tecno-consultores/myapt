# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""APT/dpkg lifecycle orchestration: update, install --update --clean, upgrade, remove, autoremove, clean, fix."""

from __future__ import annotations

import re
import time
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from myapt._hold import HoldEnv, execute_hold_action
from myapt.apt_runner import (
    AptExecCall,
    RunnerEnv,
    build_apt_base_args,
    build_noninteractive_env,
    detect_reboot_required,
    detect_services_to_restart,
    execute_apt,
    is_lock_error_output,
    raise_on_apt_failure,
)
from myapt.downloader import DownloadEnv, fetch_all
from myapt.errors import MyAptError
from myapt.models import (
    AptCommandSpec,
    AptRunOutcome,
    AutoremoveRequest,
    DownloadReport,
    FixRequest,
    HoldRequest,
    InstallRequest,
    MyAptConfig,
    PlanResult,
    RemoveRequest,
    SafetyContext,
    UpgradeRequest,
)
from myapt.planner import (
    PlanRequest,
    enrich_plan_download_bytes,
    parse_print_uris,
    parse_simulation_output,
)
from myapt.safety import enforce_plan_guards, validate_package_specs


@dataclass(frozen=True)
class OpsEnv:
    """Injectable boundaries for unit tests and isolated offline APT integration."""

    runner_env: RunnerEnv = field(default_factory=RunnerEnv)
    download_env: DownloadEnv = field(default_factory=DownloadEnv)
    extra_apt_args: tuple[str, ...] = ()
    extra_dpkg_args: tuple[str, ...] = ()


def _apt_args(config: MyAptConfig, env: OpsEnv, tail: Sequence[str]) -> tuple[str, ...]:
    base = build_apt_base_args(config)
    return (base[0], *env.extra_apt_args, *base[1:], *tail)


def _dpkg_args(env: OpsEnv, tail: Sequence[str]) -> tuple[str, ...]:
    return ("dpkg", *env.extra_dpkg_args, *tail)


def _safe_deb_size(path: Path) -> int:
    try:
        return path.stat().st_size if path.is_file() and path.suffix == ".deb" else 0
    except OSError:
        return 0


def _measure_cache_bytes(cache_dir: Path) -> int:
    if not cache_dir.is_dir():
        return 0
    try:
        return sum(_safe_deb_size(p) for p in cache_dir.iterdir())
    except OSError:
        return 0


@dataclass(frozen=True)
class _SimCall:
    request: PlanRequest
    tail: tuple[str, ...]
    write_log: bool = True


def _simulate_ops_plan(
    sim: _SimCall,
    config: MyAptConfig,
    env: OpsEnv,
) -> PlanResult:
    timeout = min(config.defaults.update_timeout_sec, 120)
    call = AptExecCall(
        _apt_args(config, env, ["-s", *sim.tail]),
        f"plan-{sim.request.operation}",
        timeout,
        write_log=sim.write_log,
    )
    outcome = execute_apt(call, config, env=env.runner_env)
    raise_on_apt_failure(outcome, config, stage="plan", env=env.runner_env)
    return parse_simulation_output(
        sim.request,
        outcome.stdout,
        outcome.stderr,
        frozenset(config.safety.protected_packages),
    )


def _resolve_and_fetch(
    tail: Sequence[str],
    config: MyAptConfig,
    env: OpsEnv,
) -> DownloadReport:
    timeout = min(config.defaults.update_timeout_sec, 120)
    call = AptExecCall(
        _apt_args(
            config,
            env,
            ["-o", "Acquire::ForceHash=sha256", "-y", "--print-uris", "-qq", *tail],
        ),
        "print-uris",
        timeout,
    )
    uri_out = execute_apt(call, config, env=env.runner_env)
    raise_on_apt_failure(uri_out, config, stage="print-uris", env=env.runner_env)
    items = parse_print_uris(uri_out.stdout)
    if not items:
        return DownloadReport(download_engine="stdlib")
    return fetch_all(items, config, env=env.download_env)


def _count_upgradable_after_update(
    config: MyAptConfig,
    env: OpsEnv,
) -> tuple[int, int]:
    timeout = min(config.defaults.update_timeout_sec, 120)
    call = AptExecCall(
        _apt_args(config, env, ["-s", "upgrade"]), "update-check", timeout
    )
    out = execute_apt(call, config, env=env.runner_env)
    if out.returncode != 0:
        return 0, 0
    full = parse_simulation_output(
        PlanRequest("upgrade"), out.stdout, out.stderr, frozenset()
    )
    sec = parse_simulation_output(
        PlanRequest("upgrade", security_only=True), out.stdout, out.stderr, frozenset()
    )
    return len(full.to_upgrade), len(sec.to_upgrade)


def op_update(
    config: MyAptConfig,
    *,
    dry_run: bool = False,
    env: OpsEnv | None = None,
) -> dict[str, Any]:
    """Refresh APT indices non-interactively and report upgradable counts."""
    active = OpsEnv() if env is None else env
    if dry_run:
        return {"updated": False, "dry_run": True}
    timeout = min(config.defaults.update_timeout_sec, 120)
    call = AptExecCall(_apt_args(config, active, ["-qq", "update"]), "update", timeout)
    outcome = execute_apt(call, config, env=active.runner_env)
    raise_on_apt_failure(outcome, config, stage="update", env=active.runner_env)
    upgradable, sec_upgradable = _count_upgradable_after_update(config, active)
    return {
        "updated": True,
        "upgradable": upgradable,
        "security_upgradable": sec_upgradable,
        "duration_ms": outcome.duration_ms,
        "log_path": outcome.log_path,
    }


def _clean_cache_bytes(
    config: MyAptConfig,
    env: OpsEnv,
    *,
    autoclean: bool = False,
) -> tuple[int, str, int]:
    before = _measure_cache_bytes(env.download_env.cache_dir)
    sub = "autoclean" if autoclean else "clean"
    timeout = min(config.defaults.update_timeout_sec, 120)
    call = AptExecCall(_apt_args(config, env, [sub]), sub, timeout)
    outcome = execute_apt(call, config, env=env.runner_env)
    raise_on_apt_failure(outcome, config, stage=sub, env=env.runner_env)
    after = _measure_cache_bytes(env.download_env.cache_dir)
    return max(0, before - after), outcome.log_path, outcome.duration_ms


def _install_tail(req: InstallRequest, config: MyAptConfig) -> list[str]:
    pkgs = validate_package_specs(req.packages)
    tail = ["install"]
    if req.no_recommends or config.defaults.no_recommends:
        tail.append("--no-install-recommends")
    tail.extend(["--", *pkgs])
    return tail


def _build_install_metrics(
    plan: PlanResult,
    dl_report: DownloadReport,
    started: float,
    env: OpsEnv,
) -> dict[str, Any]:
    return {
        "installed": len(plan.to_install),
        "upgraded": len(plan.to_upgrade),
        "removed": len(plan.to_remove),
        "download_bytes": dl_report.download_bytes,
        "cached_bytes": dl_report.cached_bytes,
        "download_engine": dl_report.download_engine,
        "proxy_used": dl_report.proxy_used,
        "duration_ms": int((time.monotonic() - started) * 1000),
        "reboot_required": detect_reboot_required(env.runner_env.reboot_required_path),
        "services_to_restart": detect_services_to_restart(env.runner_env),
    }


def _downloaded_apt_label(tail: Sequence[str]) -> str:
    if not tail:
        return "apt"
    return "fix-apt" if tail[0] == "-f" else tail[0]


def _execute_downloaded_apt(
    tail: Sequence[str],
    dl_report: DownloadReport,
    config: MyAptConfig,
    env: OpsEnv,
) -> AptRunOutcome:
    flags = ["-y", "--no-download"] if dl_report.download_engine == "stdlib" else ["-y"]
    call = AptExecCall(
        _apt_args(config, env, [*flags, *tail]),
        _downloaded_apt_label(tail),
        config.defaults.apt_timeout_sec,
    )
    outcome = execute_apt(call, config, env=env.runner_env)
    raise_on_apt_failure(outcome, config, stage="dpkg", env=env.runner_env)
    return outcome


def _execute_native_download_only(
    tail: Sequence[str],
    config: MyAptConfig,
    env: OpsEnv,
) -> AptRunOutcome:
    call = AptExecCall(
        _apt_args(config, env, ["-y", "--download-only", *tail]),
        "download-only",
        config.defaults.apt_timeout_sec,
    )
    outcome = execute_apt(call, config, env=env.runner_env)
    raise_on_apt_failure(outcome, config, stage="download", env=env.runner_env)
    return outcome


def _maybe_pre_update(req: InstallRequest, config: MyAptConfig, env: OpsEnv) -> None:
    if req.update and not req.dry_run:
        op_update(config, env=env)


def _enrich_dry_run_plan(
    plan: PlanResult,
    tail: Sequence[str],
    config: MyAptConfig,
    env: OpsEnv,
) -> PlanResult:
    timeout = min(config.defaults.update_timeout_sec, 120)
    spec = AptCommandSpec(
        args=_apt_args(config, env, ["-s", *tail]),
        timeout_sec=timeout,
        env=build_noninteractive_env(),
    )
    return enrich_plan_download_bytes(plan, spec, env.runner_env.runner)


def _finish_download_only(
    tail: Sequence[str],
    dl_report: DownloadReport,
    config: MyAptConfig,
    env: OpsEnv,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "download_only": True,
        **dl_report.to_dict(),
        "log_path": "",
    }
    if dl_report.download_engine == "apt-native":
        native_out = _execute_native_download_only(tail, config, env)
        result["log_path"] = native_out.log_path
        result["duration_ms"] = dl_report.duration_ms + native_out.duration_ms
    return result


def _finalize_install(
    req: InstallRequest,
    plan: PlanResult,
    config: MyAptConfig,
    env: OpsEnv,
) -> dict[str, Any]:
    started = time.monotonic()
    tail = _install_tail(req, config)
    dl_report = _resolve_and_fetch(tail, config, env)
    if req.download_only:
        return _finish_download_only(tail, dl_report, config, env)
    outcome = _execute_downloaded_apt(tail, dl_report, config, env)
    metrics = _build_install_metrics(plan, dl_report, started, env)
    metrics["log_path"] = outcome.log_path
    if req.clean:
        freed, _, _ = _clean_cache_bytes(config, env)
        metrics["freed_bytes"] = freed
    return metrics


def op_install(
    req: InstallRequest,
    config: MyAptConfig,
    *,
    env: OpsEnv | None = None,
) -> dict[str, Any]:
    """Simulate, guard, parallel-download, install, and optionally update/clean."""
    active = OpsEnv() if env is None else env
    tail = _install_tail(req, config)
    _maybe_pre_update(req, config, active)
    plan = _simulate_ops_plan(
        _SimCall(PlanRequest("install", req.packages), tuple(tail), not req.dry_run),
        config,
        active,
    )
    enforce_plan_guards(
        plan,
        config,
        SafetyContext(
            command="install",
            allow_removals=req.allow_removals,
            allow_protected=req.allow_protected,
        ),
    )
    if req.dry_run:
        plan = _enrich_dry_run_plan(plan, tail, config, active)
        return {"dry_run": True, **plan.to_dict()}
    return _finalize_install(req, plan, config, active)


_DPKG_FIX_ARGS: tuple[str, ...] = (
    "--force-confdef",
    "--force-confold",
    "--configure",
    "-a",
)


@dataclass(frozen=True)
class _UpgradePlan:
    plan: PlanResult
    security_targets: tuple[str, ...] = ()


def _upgrade_tail(
    req: UpgradeRequest,
    security_targets: tuple[str, ...],
) -> list[str]:
    if req.security_only:
        return ["install", "--only-upgrade", "--", *security_targets]
    return ["full-upgrade"] if req.full else ["upgrade"]


def _plan_has_changes(plan: PlanResult) -> bool:
    return bool(plan.to_upgrade or plan.to_install or plan.to_remove)


def _simulate_upgrade_plan(
    req: UpgradeRequest,
    config: MyAptConfig,
    env: OpsEnv,
) -> _UpgradePlan:
    sim_tail = ("full-upgrade",) if req.full else ("upgrade",)
    initial = _simulate_ops_plan(
        _SimCall(
            PlanRequest("upgrade", security_only=req.security_only),
            sim_tail,
            not req.dry_run,
        ),
        config,
        env,
    )
    if not req.security_only:
        return _UpgradePlan(initial)
    if not initial.to_upgrade:
        return _UpgradePlan(
            PlanResult(operation="upgrade", kept_back=initial.kept_back)
        )
    targets = validate_package_specs(initial.to_upgrade)
    exact_tail = ("install", "--only-upgrade", "--", *targets)
    exact = _simulate_ops_plan(
        _SimCall(
            PlanRequest("upgrade", packages=targets),
            exact_tail,
            not req.dry_run,
        ),
        config,
        env,
    )
    merged_kept = tuple(dict.fromkeys((*initial.kept_back, *exact.kept_back)))
    return _UpgradePlan(replace(exact, kept_back=merged_kept), targets)


def _has_executable_upgrade(req: UpgradeRequest, upgrade_plan: _UpgradePlan) -> bool:
    if req.security_only and not upgrade_plan.security_targets:
        return False
    return _plan_has_changes(upgrade_plan.plan)


def _apply_upgrade(
    req: UpgradeRequest,
    upgrade_plan: _UpgradePlan,
    config: MyAptConfig,
    env: OpsEnv,
) -> dict[str, Any]:
    started = time.monotonic()
    plan = upgrade_plan.plan
    if not _has_executable_upgrade(req, upgrade_plan):
        metrics = _build_install_metrics(
            plan, DownloadReport(download_engine="stdlib"), started, env
        )
        metrics["log_path"] = ""
        return metrics
    tail = _upgrade_tail(req, upgrade_plan.security_targets)
    dl_report = _resolve_and_fetch(tail, config, env)
    outcome = _execute_downloaded_apt(tail, dl_report, config, env)
    metrics = _build_install_metrics(plan, dl_report, started, env)
    metrics["log_path"] = outcome.log_path
    return metrics


def op_upgrade(
    req: UpgradeRequest,
    config: MyAptConfig,
    *,
    env: OpsEnv | None = None,
) -> dict[str, Any]:
    """Simulate, guard, parallel-download, and execute package upgrades."""
    active = OpsEnv() if env is None else env
    upgrade_plan = _simulate_upgrade_plan(req, config, active)
    enforce_plan_guards(
        upgrade_plan.plan,
        config,
        SafetyContext(
            command="upgrade",
            allow_removals=req.allow_removals,
            allow_protected=req.allow_protected,
        ),
    )
    if req.dry_run:
        tail = _upgrade_tail(req, upgrade_plan.security_targets)
        enriched = _enrich_dry_run_plan(upgrade_plan.plan, tail, config, active)
        return {"dry_run": True, **enriched.to_dict()}
    return _apply_upgrade(req, upgrade_plan, config, active)


def op_remove(
    req: RemoveRequest,
    config: MyAptConfig,
    *,
    env: OpsEnv | None = None,
) -> dict[str, Any]:
    """Simulate, guard against protected packages, and remove/purge packages."""
    started = time.monotonic()
    active = OpsEnv() if env is None else env
    pkgs = validate_package_specs(req.packages)
    verb = "purge" if req.purge else "remove"
    tail = (
        [verb, "--auto-remove", "--", *pkgs] if req.autoremove else [verb, "--", *pkgs]
    )
    plan = _simulate_ops_plan(
        _SimCall(PlanRequest(verb, pkgs), tuple(tail), not req.dry_run),
        config,
        active,
    )
    enforce_plan_guards(
        plan,
        config,
        SafetyContext(command="remove", allow_protected=req.allow_protected),
    )
    if req.dry_run:
        enriched = _enrich_dry_run_plan(plan, tail, config, active)
        return {"dry_run": True, **enriched.to_dict()}
    call = AptExecCall(
        _apt_args(config, active, ["-y", *tail]), verb, config.defaults.apt_timeout_sec
    )
    outcome = execute_apt(call, config, env=active.runner_env)
    raise_on_apt_failure(outcome, config, stage="dpkg", env=active.runner_env)
    return {
        "removed": len(plan.to_remove),
        "purged": req.purge,
        "duration_ms": int((time.monotonic() - started) * 1000),
        "reboot_required": detect_reboot_required(
            active.runner_env.reboot_required_path
        ),
        "services_to_restart": detect_services_to_restart(active.runner_env),
        "log_path": outcome.log_path,
    }


def op_autoremove(
    req: AutoremoveRequest,
    config: MyAptConfig,
    *,
    env: OpsEnv | None = None,
) -> dict[str, Any]:
    """Simulate, guard protected packages, and autoremove orphaned dependencies."""
    started = time.monotonic()
    active = OpsEnv() if env is None else env
    tail = ["autoremove", "--purge"] if req.purge else ["autoremove"]
    plan = _simulate_ops_plan(
        _SimCall(PlanRequest("remove"), tuple(tail), not req.dry_run),
        config,
        active,
    )
    enforce_plan_guards(
        plan,
        config,
        SafetyContext(command="autoremove", allow_protected=req.allow_protected),
    )
    if req.dry_run:
        enriched = _enrich_dry_run_plan(plan, tail, config, active)
        return {"dry_run": True, **enriched.to_dict()}
    call = AptExecCall(
        _apt_args(config, active, ["-y", *tail]),
        "autoremove",
        config.defaults.apt_timeout_sec,
    )
    outcome = execute_apt(call, config, env=active.runner_env)
    raise_on_apt_failure(outcome, config, stage="dpkg", env=active.runner_env)
    return {
        "removed": len(plan.to_remove),
        "purged": req.purge,
        "duration_ms": int((time.monotonic() - started) * 1000),
        "reboot_required": detect_reboot_required(
            active.runner_env.reboot_required_path
        ),
        "services_to_restart": detect_services_to_restart(active.runner_env),
        "log_path": outcome.log_path,
    }


def op_clean(
    config: MyAptConfig,
    *,
    autoclean: bool = False,
    dry_run: bool = False,
    env: OpsEnv | None = None,
) -> dict[str, Any]:
    """Clean `/var/cache/apt/archives/` and report exact freed bytes."""
    active = OpsEnv() if env is None else env
    if dry_run:
        reclaimable = _measure_cache_bytes(active.download_env.cache_dir)
        return {"dry_run": True, "reclaimable_bytes": reclaimable, "freed_bytes": 0}
    freed, log_path, duration_ms = _clean_cache_bytes(
        config, active, autoclean=autoclean
    )
    return {
        "cleaned": True,
        "autoclean": autoclean,
        "freed_bytes": freed,
        "duration_ms": duration_ms,
        "log_path": log_path,
    }


def _resolve_fix_request(dry_run: bool, request: FixRequest | None) -> FixRequest:
    if request is None:
        return FixRequest(dry_run=dry_run)
    return FixRequest(
        allow_removals=request.allow_removals,
        allow_protected=request.allow_protected,
        dry_run=request.dry_run or dry_run,
    )


def _simulate_and_guard_fix(
    eff: FixRequest,
    config: MyAptConfig,
    env: OpsEnv,
) -> PlanResult:
    plan = _simulate_ops_plan(
        _SimCall(PlanRequest("install"), ("-f", "install"), not eff.dry_run),
        config,
        env,
    )
    enforce_plan_guards(
        plan,
        config,
        SafetyContext(
            command="fix",
            allow_removals=eff.allow_removals,
            allow_protected=eff.allow_protected,
        ),
    )
    return plan


_DPKG_NON_DEP_ERR_RE = re.compile(
    r"(?mi)(?:post-installation|postinst|pre-installation|preinst|"
    r"subprocess returned error|returned error exit status|no space left|"
    r"^dpkg:\s*error processing[^\r\n]*(?:\r?\n(?!.*dependency problems)|\Z))"
)


def _is_dpkg_dep_only_failure(outcome: AptRunOutcome) -> bool:
    if outcome.returncode == 0:
        return False
    combined = f"{outcome.stdout}\n{outcome.stderr}"
    if "dependency problems prevent configuration" not in combined.lower():
        return False
    if is_lock_error_output(combined):
        return False
    return _DPKG_NON_DEP_ERR_RE.search(combined) is None


def _fix_dry_run(
    eff: FixRequest,
    config: MyAptConfig,
    active: OpsEnv,
) -> dict[str, Any]:
    try:
        plan = _simulate_and_guard_fix(eff, config, active)
    except MyAptError as exc:
        if "dpkg was interrupted" in str(exc.data).lower() or (
            "dpkg was interrupted" in exc.message.lower()
        ):
            return {
                "dry_run": True,
                "needs_dpkg_configure": True,
                **PlanResult(operation="install").to_dict(),
            }
        raise
    enriched = _enrich_dry_run_plan(plan, ("-f", "install"), config, active)
    return {"dry_run": True, **enriched.to_dict()}


def _apply_fix_plan(
    plan: PlanResult,
    config: MyAptConfig,
    active: OpsEnv,
) -> tuple[DownloadReport, Any]:
    if plan.to_install or plan.to_upgrade:
        dl_report = _resolve_and_fetch(["-f", "install"], config, active)
        return dl_report, _execute_downloaded_apt(
            ["-f", "install"], dl_report, config, active
        )
    apt_call = AptExecCall(
        _apt_args(config, active, ["-y", "-f", "install"]),
        "fix-apt",
        config.defaults.apt_timeout_sec,
    )
    apt_out = execute_apt(apt_call, config, env=active.runner_env)
    raise_on_apt_failure(apt_out, config, stage="apt", env=active.runner_env)
    return DownloadReport(download_engine="stdlib"), apt_out


def op_fix(
    config: MyAptConfig,
    *,
    dry_run: bool = False,
    request: FixRequest | None = None,
    env: OpsEnv | None = None,
) -> dict[str, Any]:
    """Recover interrupted dpkg state, simulate/guard `-f install`, and apply fix."""
    started = time.monotonic()
    active = OpsEnv() if env is None else env
    eff = _resolve_fix_request(dry_run, request)
    if eff.dry_run:
        return _fix_dry_run(eff, config, active)
    dpkg_call = AptExecCall(
        _dpkg_args(active, _DPKG_FIX_ARGS),
        "fix-dpkg",
        config.defaults.apt_timeout_sec,
    )
    dpkg_out = execute_apt(dpkg_call, config, env=active.runner_env)
    if not _is_dpkg_dep_only_failure(dpkg_out):
        raise_on_apt_failure(dpkg_out, config, stage="dpkg", env=active.runner_env)
    plan = _simulate_and_guard_fix(eff, config, active)
    dl_report, apt_out = _apply_fix_plan(plan, config, active)
    metrics = _build_install_metrics(plan, dl_report, started, active)
    metrics["fixed"] = True
    metrics["log_path"] = apt_out.log_path
    return metrics


def _to_hold_env(env: OpsEnv | None) -> HoldEnv:
    active = OpsEnv() if env is None else env
    return HoldEnv(
        runner_env=active.runner_env,
        extra_apt_args=active.extra_apt_args,
        extra_dpkg_args=active.extra_dpkg_args,
    )


def op_hold(
    request: HoldRequest,
    config: MyAptConfig,
    *,
    env: OpsEnv | None = None,
) -> dict[str, Any]:
    """Mark installed Debian packages as held back (`REQ-024`, `REQ-026`)."""
    return execute_hold_action("hold", request, config, _to_hold_env(env))


def op_unhold(
    request: HoldRequest,
    config: MyAptConfig,
    *,
    env: OpsEnv | None = None,
) -> dict[str, Any]:
    """Remove hold mark from installed Debian packages (`REQ-024`, `REQ-026`)."""
    return execute_hold_action("unhold", request, config, _to_hold_env(env))
