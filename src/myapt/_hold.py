# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""APT package hold/unhold execution backed by `dpkg-query` and `apt-mark`."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from myapt._queries import held_packages, installed_package_states
from myapt.apt_runner import (
    AptExecCall,
    RunnerEnv,
    execute_apt,
    raise_on_apt_failure,
)
from myapt.errors import ExitCode, MyAptError
from myapt.models import HoldRequest, MyAptConfig
from myapt.safety import validate_package_specs

_VALID_ACTIONS: frozenset[str] = frozenset({"hold", "unhold"})


@dataclass(frozen=True)
class HoldEnv:
    """Injectable boundaries for `hold` and `unhold` execution."""

    runner_env: RunnerEnv = field(default_factory=RunnerEnv)
    extra_apt_args: tuple[str, ...] = ()
    extra_dpkg_args: tuple[str, ...] = ()


def _dedupe_specs(specs: Sequence[str]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for pkg in specs:
        if pkg not in seen:
            seen.add(pkg)
            ordered.append(pkg)
    return ordered


def _partition_hold_targets(
    targets: Sequence[str],
    installed_states: dict[str, str],
    desired_want: str,
) -> tuple[list[str], list[str], list[str]]:
    missing: list[str] = []
    to_change: list[str] = []
    already: list[str] = []
    for pkg in targets:
        current = installed_states.get(pkg)
        if current is None:
            missing.append(pkg)
        elif current == desired_want:
            already.append(pkg)
        else:
            to_change.append(pkg)
    return missing, to_change, already


def _projected_held_count(action: str, current_held: int, delta: int) -> int:
    if action == "hold":
        return current_held + delta
    return max(0, current_held - delta)


def _validate_hold_inputs(action: str, packages: Sequence[str]) -> list[str]:
    if action not in _VALID_ACTIONS:
        raise MyAptError(ExitCode.USAGE_ERROR, f"Unsupported hold action: {action!r}")
    if not packages:
        raise MyAptError(
            ExitCode.USAGE_ERROR, f"At least one package required for {action}."
        )
    return _dedupe_specs(validate_package_specs(packages))


def _raise_if_missing(missing: list[str]) -> None:
    if not missing:
        return
    raise MyAptError(
        ExitCode.USAGE_ERROR,
        f"Package(s) not installed: {', '.join(missing)}",
        data={"missing": missing},
        hints=("Run 'myapt list --installed --json' to inspect installed packages.",),
    )


def execute_hold_action(
    action: str,
    request: HoldRequest,
    config: MyAptConfig,
    env: HoldEnv,
) -> dict[str, Any]:
    """Apply or dry-run `apt-mark hold|unhold` with fail-closed installed checks."""
    targets = _validate_hold_inputs(action, request.packages)
    installed = installed_package_states(
        env.runner_env.runner, extra_dpkg_args=env.extra_dpkg_args
    )
    desired_want = "hold" if action == "hold" else "install"
    missing, to_change, already = _partition_hold_targets(
        targets, installed, desired_want
    )
    _raise_if_missing(missing)
    current_held = len(
        held_packages(
            env.runner_env.runner,
            strict=True,
            extra_dpkg_args=env.extra_dpkg_args,
        )
    )
    if request.dry_run or not to_change:
        return {
            "action": action,
            "changed": to_change,
            "already_in_state": already,
            "held_count": _projected_held_count(action, current_held, len(to_change)),
            "dry_run": request.dry_run,
            "log_path": "",
        }
    timeout_sec = max(
        min(config.defaults.apt_timeout_sec, 120),
        config.defaults.lock_timeout_sec,
    )
    call = AptExecCall(
        (
            "apt-mark",
            "-o",
            f"DPkg::Lock::Timeout={config.defaults.lock_timeout_sec}",
            *env.extra_apt_args,
            action,
            "--",
            *to_change,
        ),
        action,
        timeout_sec,
    )
    outcome = execute_apt(call, config, env=env.runner_env)
    raise_on_apt_failure(outcome, config, stage="apt", env=env.runner_env)
    updated_held = len(
        held_packages(
            env.runner_env.runner,
            strict=True,
            extra_dpkg_args=env.extra_dpkg_args,
        )
    )
    return {
        "action": action,
        "changed": to_change,
        "already_in_state": already,
        "held_count": updated_held,
        "dry_run": False,
        "log_path": outcome.log_path,
    }
