# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""CLI Dual-UX dispatcher and hardened guardrail orchestration."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO

from myapt._cli_parser import (
    build_parser,
    canonical_command,
    early_json_options,
    extract_options,
    guess_command,
    resolve_list_mode,
)
from myapt.agent_init import run_agent_init
from myapt.config import (
    DEFAULT_SYSTEM_CONFIG,
    default_config,
    load_config,
    resolve_explicit_config_path,
    write_default_config,
)
from myapt.errors import ExitCode, MyAptError
from myapt.models import (
    AutoremoveRequest,
    CommandEnvelope,
    FixRequest,
    GlobalOptions,
    HoldRequest,
    InstallRequest,
    MyAptConfig,
    PpaAddRequest,
    RemoveRequest,
    RepoAddRequest,
    SafetyContext,
    UpgradeRequest,
)
from myapt.ops import (
    OpsEnv,
    op_autoremove,
    op_clean,
    op_fix,
    op_hold,
    op_install,
    op_remove,
    op_unhold,
    op_update,
    op_upgrade,
)
from myapt.planner import PlanRequest, simulate_plan
from myapt.reporting import format_output
from myapt.repos import RepoEnv, add_ppa, add_repo, remove_ppa, remove_repo
from myapt.safety import enforce_pre_mutation_guards, validate_package_specs
from myapt.views import (
    SystemProbe,
    view_capabilities,
    view_context,
    view_doctor,
    view_list,
    view_policy,
    view_ppa_list,
    view_repo_list,
    view_search,
)

__all__ = ["build_parser", "main"]


@dataclass
class _RunState:
    command: str
    options: GlobalOptions


def _format_failed_doctor_checks(data: dict[str, Any]) -> tuple[str, ...]:
    failed = tuple(
        f"{c['name']}: {c['detail']}"
        for c in data.get("checks", [])
        if c.get("status") == "FAIL"
    )
    return failed or ("One or more doctor checks failed.",)


def _build_doctor_envelope(
    data: dict[str, Any],
    code: ExitCode,
) -> CommandEnvelope:
    if code == ExitCode.OK:
        return CommandEnvelope("doctor", True, code, data)
    return CommandEnvelope(
        "doctor",
        False,
        code,
        data,
        errors=_format_failed_doctor_checks(data),
        hints=("Inspect failed checks above and remediate before mutating packages.",),
    )


def _dispatch_readonly(
    ns: argparse.Namespace,
    config: MyAptConfig,
    probe: SystemProbe,
    env: Mapping[str, str],
) -> CommandEnvelope | None:
    cmd = canonical_command(ns)
    if cmd == "capabilities":
        data = view_capabilities(config, getattr(ns, "command_prefix", None), env=env)
        return CommandEnvelope(cmd, True, ExitCode.OK, data)
    if cmd == "context":
        return CommandEnvelope(cmd, True, ExitCode.OK, view_context(config, probe))
    if cmd == "doctor":
        data, code = view_doctor(config, probe)
        return _build_doctor_envelope(data, code)
    return _dispatch_readonly_queries(ns, config, probe)


def _dispatch_readonly_queries(
    ns: argparse.Namespace,
    config: MyAptConfig,
    probe: SystemProbe,
) -> CommandEnvelope | None:
    cmd = canonical_command(ns)
    if cmd == "plan":
        req = PlanRequest(
            operation=str(ns.operation),
            packages=tuple(ns.packages),
            security_only=bool(ns.security_only),
            full=bool(ns.full),
            no_recommends=bool(ns.no_recommends),
        )
        plan = simulate_plan(req, config, runner=probe.runner)
        return CommandEnvelope(cmd, True, ExitCode.OK, plan.to_dict())
    if cmd == "search":
        data = view_search(
            str(ns.query),
            limit=int(ns.limit),
            installed_only=bool(ns.installed_only),
            probe=probe,
        )
        return CommandEnvelope(cmd, True, ExitCode.OK, data)
    if cmd == "policy":
        data = view_policy(ns.packages, limit=int(ns.limit), probe=probe)
        return CommandEnvelope(cmd, True, ExitCode.OK, data)
    return _dispatch_readonly_lists(ns, config, probe)


def _dispatch_readonly_lists(
    ns: argparse.Namespace,
    config: MyAptConfig,
    probe: SystemProbe,
) -> CommandEnvelope | None:
    cmd = canonical_command(ns)
    if cmd == "list":
        mode = resolve_list_mode(ns)
        return CommandEnvelope(
            cmd,
            True,
            ExitCode.OK,
            view_list(mode, limit=int(ns.limit), probe=probe, config=config),
        )
    if cmd == "ppa list":
        return CommandEnvelope(cmd, True, ExitCode.OK, view_ppa_list(probe))
    if cmd == "repo list":
        return CommandEnvelope(cmd, True, ExitCode.OK, view_repo_list(probe))
    return None


def _build_repo_add_request(
    ns: argparse.Namespace,
    options: GlobalOptions,
) -> RepoAddRequest:
    comps = tuple(c.strip() for c in str(ns.components).split(",") if c.strip())
    return RepoAddRequest(
        name=str(ns.name),
        uri=str(ns.uri),
        suite=str(ns.suite),
        components=comps,
        key_url=ns.key_url,
        key_fingerprint=ns.key_fingerprint,
        key_file=ns.key_file,
        arch=ns.arch,
        dry_run=options.dry_run,
    )


def _run_post_repo_update(
    data: dict[str, Any],
    config: MyAptConfig,
) -> dict[str, Any]:
    try:
        op_update(config, env=OpsEnv())
    except MyAptError as exc:
        raise MyAptError(
            ExitCode.PARTIAL_OR_MISSING,
            f"Repository added, but 'apt update' failed: {exc.message}",
            data={**data, "updated": False, "update_error": exc.message},
            hints=(
                "Repository files were written; resolve the update error and run 'myapt update --json'.",
            ),
        ) from exc
    data["updated"] = True
    return data


def _dispatch_repo_add_with_update(
    ns: argparse.Namespace,
    config: MyAptConfig,
    options: GlobalOptions,
    repo_env: RepoEnv,
) -> dict[str, Any]:
    cmd = canonical_command(ns)
    if cmd == "ppa add":
        data = add_ppa(
            PpaAddRequest(slug=str(ns.slug), suite=ns.suite, dry_run=options.dry_run),
            config,
            env=repo_env,
        )
    else:
        data = add_repo(_build_repo_add_request(ns, options), env=repo_env)
    if not getattr(ns, "no_update", False) and not options.dry_run:
        return _run_post_repo_update(data, config)
    return data


def _dispatch_repo_mutations(
    ns: argparse.Namespace,
    config: MyAptConfig,
    options: GlobalOptions,
    repo_env: RepoEnv,
) -> CommandEnvelope | None:
    cmd = canonical_command(ns)
    handlers = {
        "ppa add": lambda: _dispatch_repo_add_with_update(
            ns, config, options, repo_env
        ),
        "ppa remove": lambda: remove_ppa(
            str(ns.slug),
            keep_key=bool(ns.keep_key),
            dry_run=options.dry_run,
            env=repo_env,
        ),
        "repo add": lambda: _dispatch_repo_add_with_update(
            ns, config, options, repo_env
        ),
        "repo remove": lambda: remove_repo(
            str(ns.name),
            keep_key=bool(ns.keep_key),
            dry_run=options.dry_run,
            env=repo_env,
        ),
    }
    handler = handlers.get(cmd)
    return CommandEnvelope(cmd, True, ExitCode.OK, handler()) if handler else None


def _resolve_init_target(
    options: GlobalOptions,
    env: Mapping[str, str],
) -> Path:
    return (
        resolve_explicit_config_path(options.config_path, env) or DEFAULT_SYSTEM_CONFIG
    )


def _dispatch_init(
    ns: argparse.Namespace,
    options: GlobalOptions,
    env: Mapping[str, str],
) -> CommandEnvelope:
    target = _resolve_init_target(options, env)
    if options.dry_run:
        return CommandEnvelope(
            "init", True, ExitCode.OK, {"path": str(target), "dry_run": True}
        )
    written = write_default_config(target, force=bool(getattr(ns, "force", False)))
    return CommandEnvelope(
        "init", True, ExitCode.OK, {"path": str(written), "written": True}
    )


def _dispatch_lifecycle(
    ns: argparse.Namespace,
    config: MyAptConfig,
    options: GlobalOptions,
    ops_env: OpsEnv,
) -> CommandEnvelope | None:
    cmd = canonical_command(ns)
    handlers = {
        "update": lambda: op_update(config, dry_run=options.dry_run, env=ops_env),
        "install": lambda: op_install(
            InstallRequest(
                packages=tuple(ns.packages),
                update=bool(ns.update),
                clean=bool(ns.clean),
                no_recommends=bool(ns.no_recommends),
                download_only=bool(ns.download_only),
                allow_removals=bool(ns.allow_removals),
                allow_protected=bool(ns.allow_protected),
                dry_run=options.dry_run,
            ),
            config,
            env=ops_env,
        ),
        "upgrade": lambda: op_upgrade(
            UpgradeRequest(
                full=bool(ns.full),
                security_only=bool(ns.security_only),
                allow_removals=bool(ns.allow_removals),
                allow_protected=bool(ns.allow_protected),
                dry_run=options.dry_run,
            ),
            config,
            env=ops_env,
        ),
        "remove": lambda: op_remove(
            RemoveRequest(
                packages=tuple(ns.packages),
                purge=bool(ns.purge),
                autoremove=bool(ns.autoremove),
                allow_protected=bool(ns.allow_protected),
                dry_run=options.dry_run,
            ),
            config,
            env=ops_env,
        ),
        "autoremove": lambda: op_autoremove(
            AutoremoveRequest(
                purge=bool(ns.purge),
                allow_protected=bool(ns.allow_protected),
                dry_run=options.dry_run,
            ),
            config,
            env=ops_env,
        ),
        "clean": lambda: op_clean(
            config,
            autoclean=bool(ns.autoclean),
            dry_run=options.dry_run,
            env=ops_env,
        ),
        "fix": lambda: op_fix(
            config,
            request=FixRequest(
                allow_removals=bool(ns.allow_removals),
                allow_protected=bool(ns.allow_protected),
                dry_run=options.dry_run,
            ),
            env=ops_env,
        ),
        "hold": lambda: op_hold(
            HoldRequest(packages=tuple(ns.packages), dry_run=options.dry_run),
            config,
            env=ops_env,
        ),
        "unhold": lambda: op_unhold(
            HoldRequest(packages=tuple(ns.packages), dry_run=options.dry_run),
            config,
            env=ops_env,
        ),
    }
    handler = handlers.get(cmd)
    return CommandEnvelope(cmd, True, ExitCode.OK, handler()) if handler else None


def _dispatch_agent_init(
    ns: argparse.Namespace,
    options: GlobalOptions,
) -> CommandEnvelope:
    cmd = canonical_command(ns)
    data, code = run_agent_init(
        str(ns.agent_format),
        check=bool(ns.check),
        write_path=ns.write_path,
        dry_run=options.dry_run,
    )
    if code == ExitCode.OK:
        return CommandEnvelope(cmd, True, code, data)
    target = str(data.get("path", "AGENTS.md"))
    return CommandEnvelope(
        cmd,
        False,
        code,
        data,
        errors=(f"MYAPT_AGENT_GUIDE markers not found in '{target}'.",),
        hints=(f"Run 'myapt agent-init --write {target}' to install the guide.",),
    )


def _route_mutating_command(
    ns: argparse.Namespace,
    config: MyAptConfig,
    options: GlobalOptions,
    env: Mapping[str, str],
) -> CommandEnvelope:
    cmd = canonical_command(ns)
    if cmd == "init":
        return _dispatch_init(ns, options, env)
    if cmd in {"agent-init", "agent-init --write"}:
        return _dispatch_agent_init(ns, options)
    res = _dispatch_repo_mutations(ns, config, options, RepoEnv())
    if res is not None:
        return res
    life = _dispatch_lifecycle(ns, config, options, OpsEnv())
    if life is not None:
        return life
    raise MyAptError(ExitCode.USAGE_ERROR, f"Unknown command: {cmd!r}")


def _is_stdin_tty() -> bool:
    try:
        return bool(sys.stdin is not None and sys.stdin.isatty())
    except (AttributeError, ValueError, OSError):
        return False


def _dispatch_mutating(
    ns: argparse.Namespace,
    config: MyAptConfig,
    options: GlobalOptions,
    env: Mapping[str, str],
) -> CommandEnvelope:
    cmd = canonical_command(ns)
    if cmd in {"install", "remove", "hold", "unhold"}:
        validate_package_specs(getattr(ns, "packages", ()))
    init_target = str(_resolve_init_target(options, env)) if cmd == "init" else None
    ctx = SafetyContext(
        command=cmd,
        dry_run=options.dry_run,
        allow_removals=bool(getattr(ns, "allow_removals", False)),
        allow_protected=bool(getattr(ns, "allow_protected", False)),
        allow_managed_host=bool(getattr(ns, "allow_managed_host", False)),
        assume_yes=bool(getattr(ns, "yes", False)),
        is_tty=_is_stdin_tty(),
        target_path=init_target,
    )
    enforce_pre_mutation_guards(config, ctx, env)
    return _route_mutating_command(ns, config, options, env)


def _safe_print(text: str, *, file: TextIO | None = None) -> bool:
    stream = sys.stdout if file is None else file
    try:
        print(text, file=stream)
    except BrokenPipeError:
        return False
    return True


def _output_stream(envelope: CommandEnvelope, options: GlobalOptions) -> TextIO:
    if not envelope.ok and not options.json_output:
        return sys.stderr
    return sys.stdout


def _emit_envelope(envelope: CommandEnvelope, options: GlobalOptions) -> int:
    stream = _output_stream(envelope, options)
    if not _safe_print(format_output(envelope, options), file=stream):
        return int(ExitCode.OK)
    return int(envelope.exit_code)


def _emit_error(
    command: str,
    err: MyAptError,
    options: GlobalOptions,
) -> int:
    envelope = CommandEnvelope(
        command=command,
        ok=False,
        exit_code=err.exit_code,
        data=err.data,
        errors=(err.message,),
        hints=err.hints,
    )
    return _emit_envelope(envelope, options)


def _load_runtime_config(
    ns: argparse.Namespace,
    env: Mapping[str, str],
) -> MyAptConfig:
    cfg_arg: str | None = getattr(ns, "config_path", None)
    if canonical_command(ns) == "init":
        try:
            return load_config(cfg_arg, env=env)
        except MyAptError:
            return default_config()
    return load_config(cfg_arg, env=env)


def _execute(
    argv: Sequence[str],
    env: Mapping[str, str],
    probe: SystemProbe,
    state: _RunState,
) -> tuple[CommandEnvelope | None, GlobalOptions]:
    parser = build_parser()
    ns = parser.parse_args(list(argv))
    if not ns.subcommand:
        options = extract_options(ns, default_config(), env)
        state.options = options
        if options.json_output:
            help_env = CommandEnvelope(
                "help",
                True,
                ExitCode.OK,
                {
                    "usage": parser.format_usage().strip(),
                    "hint": "Run 'myapt capabilities --json' for subcommands.",
                },
            )
            return help_env, options
        parser.print_help()
        return None, options
    state.command = canonical_command(ns)
    config = _load_runtime_config(ns, env)
    options = extract_options(ns, config, env)
    state.options = options
    ro_result = _dispatch_readonly(ns, config, probe, env)
    if ro_result is not None:
        return ro_result, options
    return _dispatch_mutating(ns, config, options, env), options


def _resolve_runtime_inputs(
    argv: Sequence[str] | None,
    env: Mapping[str, str] | None,
    probe: SystemProbe | None,
) -> tuple[list[str], Mapping[str, str], SystemProbe]:
    return (
        list(sys.argv[1:] if argv is None else argv),
        os.environ if env is None else env,
        SystemProbe() if probe is None else probe,
    )


def _map_unexpected_exception(exc: BaseException) -> MyAptError | None:
    if isinstance(exc, MyAptError):
        return exc
    if isinstance(exc, KeyboardInterrupt):
        return MyAptError(ExitCode.GENERIC_ERROR, "Operation interrupted by user.")
    if isinstance(exc, BrokenPipeError):
        return None
    return MyAptError(
        ExitCode.GENERIC_ERROR,
        f"Unexpected internal error: {type(exc).__name__}: {exc}",
    )


def main(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    probe: SystemProbe | None = None,
) -> int:
    """Entry point for `myapt` CLI returning semantic exit codes."""
    raw_argv, active_env, active_probe = _resolve_runtime_inputs(argv, env, probe)
    state = _RunState(
        command=guess_command(raw_argv),
        options=early_json_options(raw_argv, active_env),
    )
    try:
        envelope, options = _execute(raw_argv, active_env, active_probe, state)
    except (MyAptError, KeyboardInterrupt, BrokenPipeError, Exception) as exc:
        mapped = _map_unexpected_exception(exc)
        return (
            int(ExitCode.OK)
            if mapped is None
            else _emit_error(state.command, mapped, state.options)
        )
    if envelope is None:
        return int(ExitCode.OK)
    return _emit_envelope(envelope, options)
