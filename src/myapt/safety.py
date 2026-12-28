# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Safety guardrails: package validation, read-only, root, removals, protected, HostGrid."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping, Sequence

from myapt.errors import ExitCode, MyAptError
from myapt.models import MyAptConfig, PlanResult, SafetyContext

PACKAGE_SPEC_RE = re.compile(
    r"^[a-z0-9][a-z0-9+.-]+(:[a-z0-9-]+)?(=[a-zA-Z0-9.+:~-]+|/[a-zA-Z0-9._-]+)?\Z"
)

MUTATING_COMMANDS: frozenset[str] = frozenset(
    {
        "update",
        "install",
        "upgrade",
        "remove",
        "autoremove",
        "clean",
        "fix",
        "hold",
        "unhold",
        "ppa add",
        "ppa remove",
        "repo add",
        "repo remove",
        "init",
        "agent-init --write",
    }
)
ROOT_REQUIRED_COMMANDS: frozenset[str] = frozenset(
    {
        "update",
        "install",
        "upgrade",
        "remove",
        "autoremove",
        "clean",
        "fix",
        "hold",
        "unhold",
        "ppa add",
        "ppa remove",
        "repo add",
        "repo remove",
        "init",
    }
)
HOSTGRID_DAY2_BLOCKED: frozenset[str] = frozenset(
    {"upgrade", "remove", "autoremove", "fix", "hold", "unhold"}
)
NON_TTY_CONFIRM_COMMANDS: frozenset[str] = frozenset({"remove", "autoremove"})


def _has_control_or_space(value: str) -> bool:
    return any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value)


def validate_package_spec(spec: str) -> str:
    """Strictly validate a Debian package specifier against injection attacks."""
    if not spec or spec.startswith("-") or _has_control_or_space(spec):
        raise MyAptError(
            ExitCode.USAGE_ERROR,
            f"Invalid Debian package specifier: {spec!r}",
            data={"invalid_package": spec},
            hints=(
                "Package names cannot start with '-' or contain whitespace/control characters.",
            ),
        )
    if not PACKAGE_SPEC_RE.fullmatch(spec):
        raise MyAptError(
            ExitCode.USAGE_ERROR,
            f"Package specifier does not match Debian naming rules: {spec!r}",
            data={"invalid_package": spec},
            hints=(
                "Use lowercase Debian syntax: pkg, pkg:arch, pkg=ver, or pkg/suite.",
            ),
        )
    return spec


def validate_package_specs(specs: Sequence[str]) -> tuple[str, ...]:
    """Validate a sequence of package specifiers and return an immutable tuple."""
    return tuple(validate_package_spec(item) for item in specs)


def is_read_only_active(
    config: MyAptConfig,
    env: Mapping[str, str] | None = None,
) -> bool:
    """Return True when MYAPT_READ_ONLY=1 or [safety].read_only is enabled."""
    if config.safety.read_only:
        return True
    active_env = os.environ if env is None else env
    raw = active_env.get("MYAPT_READ_ONLY", "").strip().lower()
    return raw in {"1", "true", "yes"}


def is_hostgrid_enrolled(config: MyAptConfig) -> bool:
    """Return True when the HostGrid agent configuration exists (fail-closed on EACCES)."""
    try:
        os.stat(config.hostgrid.agent_config_path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _check_read_only(
    config: MyAptConfig,
    ctx: SafetyContext,
    env: Mapping[str, str] | None,
) -> None:
    if ctx.command in MUTATING_COMMANDS and is_read_only_active(config, env):
        raise MyAptError(
            ExitCode.GUARDRAIL_BLOCKED,
            f"Command '{ctx.command}' is blocked by read-only mode.",
            data={"guardrail": "read_only", "command": ctx.command},
            hints=("Unset MYAPT_READ_ONLY or set [safety].read_only = false.",),
        )


def _check_hostgrid_governance(config: MyAptConfig, ctx: SafetyContext) -> None:
    if ctx.command not in HOSTGRID_DAY2_BLOCKED or ctx.allow_managed_host:
        return
    if not config.hostgrid.respect_governance or not is_hostgrid_enrolled(config):
        return
    raise MyAptError(
        ExitCode.GUARDRAIL_BLOCKED,
        "Host is enrolled in HostGrid Day-2 governance; direct live upgrades and removals are blocked by OPS-DEPLOY-GATE-01.",
        data={
            "guardrail": "hostgrid_managed_host",
            "agent_config": config.hostgrid.agent_config_path,
        },
        hints=(
            "Create a governed PatchPlan via hostgrid-mcp (propose_patch_plan), or re-run with --allow-managed-host after explicit human authorization.",
        ),
    )


def _check_non_tty_confirm(ctx: SafetyContext) -> None:
    if ctx.command not in NON_TTY_CONFIRM_COMMANDS or ctx.dry_run:
        return
    if ctx.is_tty or ctx.assume_yes:
        return
    raise MyAptError(
        ExitCode.GUARDRAIL_BLOCKED,
        f"Non-interactive '{ctx.command}' requires explicit --yes confirmation.",
        data={"guardrail": "non_tty_confirmation", "command": ctx.command},
        hints=(
            f"Re-run 'myapt {ctx.command} --yes' only after explicit user authorization.",
        ),
    )


def _is_etc_path(path: str) -> bool:
    return path == "/etc" or path.startswith("/etc/")


def _init_targets_user_path(ctx: SafetyContext) -> bool:
    if ctx.command != "init" or not ctx.target_path:
        return False
    norm = os.path.normpath(os.path.abspath(ctx.target_path))
    real = os.path.realpath(ctx.target_path)
    return not (_is_etc_path(norm) or _is_etc_path(real))


def _needs_root_check(ctx: SafetyContext) -> bool:
    if ctx.command not in ROOT_REQUIRED_COMMANDS or ctx.dry_run:
        return False
    return not _init_targets_user_path(ctx)


def _check_root_privileges(ctx: SafetyContext) -> None:
    if not _needs_root_check(ctx):
        return
    uid = os.geteuid() if ctx.euid is None else ctx.euid
    if uid != 0:
        raise MyAptError(
            ExitCode.GUARDRAIL_BLOCKED,
            f"Command '{ctx.command}' requires root privileges (euid={uid}).",
            data={"guardrail": "root_required", "euid": uid},
            hints=("Run as root or via sudo.",),
        )


def enforce_pre_mutation_guards(
    config: MyAptConfig,
    ctx: SafetyContext,
    env: Mapping[str, str] | None = None,
) -> None:
    """Enforce read-only, HostGrid Day-2, non-TTY --yes, and root fail-fast guards."""
    _check_read_only(config, ctx, env)
    _check_hostgrid_governance(config, ctx)
    _check_non_tty_confirm(ctx)
    _check_root_privileges(ctx)


def _find_protected_hits(
    to_remove: tuple[str, ...],
    protected_packages: tuple[str, ...],
) -> list[str]:
    protected_set = set(protected_packages)
    return sorted(
        pkg
        for pkg in to_remove
        if pkg in protected_set or pkg.split(":", 1)[0] in protected_set
    )


def _check_protected_removals(
    plan: PlanResult,
    config: MyAptConfig,
    ctx: SafetyContext,
) -> None:
    if ctx.allow_protected or not plan.to_remove:
        return
    hits = _find_protected_hits(plan.to_remove, config.safety.protected_packages)
    if hits:
        raise MyAptError(
            ExitCode.GUARDRAIL_BLOCKED,
            f"Operation would remove protected package(s): {', '.join(hits)}",
            data={
                "guardrail": "protected_packages",
                "protected_packages": hits,
                "to_remove": list(plan.to_remove),
            },
            hints=(
                "Inspect impact with 'myapt plan ... --json', or pass --allow-protected only after explicit human authorization.",
            ),
        )


def _format_bounded_names(items: tuple[str, ...], limit: int = 10) -> str:
    if len(items) <= limit:
        return ", ".join(items)
    return f"{', '.join(items[:limit])} ... (+{len(items) - limit} more)"


def _check_unexpected_removals(
    plan: PlanResult,
    config: MyAptConfig,
    ctx: SafetyContext,
) -> None:
    if ctx.command not in {"install", "upgrade", "fix"} or not plan.to_remove:
        return
    if ctx.allow_removals or config.safety.allow_removals:
        return
    count = len(plan.to_remove)
    names = _format_bounded_names(plan.to_remove)
    raise MyAptError(
        ExitCode.GUARDRAIL_BLOCKED,
        f"Operation would remove {count} unrequested package(s): {names}",
        data={
            "guardrail": "unexpected_removals",
            "to_remove": list(plan.to_remove),
        },
        hints=(
            "Inspect conflicts with 'myapt plan ... --json', or pass --allow-removals if intended.",
        ),
    )


def enforce_plan_guards(
    plan: PlanResult,
    config: MyAptConfig,
    ctx: SafetyContext,
) -> None:
    """Enforce protected-package and unexpected-removal guardrails against a plan."""
    _check_protected_removals(plan, config, ctx)
    _check_unexpected_removals(plan, config, ctx)
