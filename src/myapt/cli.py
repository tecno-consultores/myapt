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
from typing import Any

from myapt._cli_parser import build_parser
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
    op_install,
    op_remove,
    op_update,
    op_upgrade,
)
from myapt.planner import PlanRequest, simulate_plan
from myapt.reporting import format_output, is_json_mode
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

_MAX_BYTES_MIN = 256
_MAX_BYTES_MAX = 1048576
_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "--config",
        "--max-bytes",
        "--command",
        "--limit",
        "--suite",
        "--uri",
        "--components",
        "--key-url",
        "--key-fingerprint",
        "--key-file",
        "--arch",
        "--format",
        "--write",
    }
)


@dataclass
class _RunState:
    command: str
    options: GlobalOptions


def _extract_options(
    ns: argparse.Namespace,
    config: MyAptConfig,
    env: Mapping[str, str],
) -> GlobalOptions:
    raw_max = getattr(ns, "max_bytes", config.defaults.max_bytes)
    if not (_MAX_BYTES_MIN <= raw_max <= _MAX_BYTES_MAX):
        raise MyAptError(
            ExitCode.USAGE_ERROR,
            f"Invalid --max-bytes value: {raw_max} (valid range: {_MAX_BYTES_MIN}..{_MAX_BYTES_MAX}).",
        )
    return GlobalOptions(
        config_path=getattr(ns, "config_path", None),
        json_output=is_json_mode(bool(getattr(ns, "json_output", False)), env),
        pretty=bool(getattr(ns, "pretty", False)),
        quiet_ok=bool(getattr(ns, "quiet_ok", False)),
        max_bytes=raw_max,
        dry_run=bool(getattr(ns, "dry_run", False)),
        no_color=bool(getattr(ns, "no_color", False)),
    )


def _is_agent_write_mode(ns: argparse.Namespace) -> bool:
    return bool(getattr(ns, "write_path", None)) and not bool(
        getattr(ns, "check", False)
    )


def _canonical_command(ns: argparse.Namespace) -> str:
    sub = str(getattr(ns, "subcommand", "") or "help")
    nested = {"ppa": "ppa_action", "repo": "repo_action"}
    if sub in nested:
        return f"{sub} {getattr(ns, nested[sub], '')}".strip()
    if sub == "agent-init" and _is_agent_write_mode(ns):
        return "agent-init --write"
    return sub


def _resolve_list_mode(ns: argparse.Namespace) -> str:
    if getattr(ns, "upgradable", False):
        return "upgradable"
    if getattr(ns, "manual", False):
        return "manual"
    if getattr(ns, "security", False):
        return "security"
    return "installed"


def _dispatch_readonly(
    ns: argparse.Namespace,
    config: MyAptConfig,
    probe: SystemProbe,
) -> CommandEnvelope | None:
    cmd = _canonical_command(ns)
    if cmd == "capabilities":
        data = view_capabilities(config, getattr(ns, "command_prefix", None))
        return CommandEnvelope(cmd, True, ExitCode.OK, data)
    if cmd == "context":
        return CommandEnvelope(cmd, True, ExitCode.OK, view_context(config, probe))
    if cmd == "doctor":
        data, code = view_doctor(config, probe)
        return CommandEnvelope(cmd, code == ExitCode.OK, code, data)
    return _dispatch_readonly_queries(ns, config, probe)


def _dispatch_readonly_queries(
    ns: argparse.Namespace,
    config: MyAptConfig,
    probe: SystemProbe,
) -> CommandEnvelope | None:
    cmd = _canonical_command(ns)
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
    return _dispatch_readonly_lists(ns, probe)


def _dispatch_readonly_lists(
    ns: argparse.Namespace,
    probe: SystemProbe,
) -> CommandEnvelope | None:
    cmd = _canonical_command(ns)
    if cmd == "list":
        mode = _resolve_list_mode(ns)
        return CommandEnvelope(
            cmd, True, ExitCode.OK, view_list(mode, limit=int(ns.limit), probe=probe)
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
    cmd = _canonical_command(ns)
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
    cmd = _canonical_command(ns)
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
    cmd = _canonical_command(ns)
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
    }
    handler = handlers.get(cmd)
    return CommandEnvelope(cmd, True, ExitCode.OK, handler()) if handler else None


def _dispatch_agent_init(
    ns: argparse.Namespace,
    options: GlobalOptions,
) -> CommandEnvelope:
    data, code = run_agent_init(
        str(ns.agent_format),
        check=bool(ns.check),
        write_path=ns.write_path,
        dry_run=options.dry_run,
    )
    return CommandEnvelope("agent-init", code == ExitCode.OK, code, data)


def _route_mutating_command(
    ns: argparse.Namespace,
    config: MyAptConfig,
    options: GlobalOptions,
    env: Mapping[str, str],
) -> CommandEnvelope:
    cmd = _canonical_command(ns)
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
    cmd = _canonical_command(ns)
    if cmd in {"install", "remove"}:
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


def _extract_max_bytes_raw(argv: Sequence[str], idx: int) -> str | None:
    tok = argv[idx]
    if tok == "--max-bytes" and idx + 1 < len(argv):
        return argv[idx + 1]
    if tok.startswith("--max-bytes="):
        return tok.split("=", 1)[1]
    return None


def _valid_max_bytes_str(raw: str | None) -> int | None:
    if raw is None or not raw.isdigit():
        return None
    val = int(raw)
    return val if _MAX_BYTES_MIN <= val <= _MAX_BYTES_MAX else None


def _parse_early_max_bytes(argv: Sequence[str]) -> int:
    for idx in range(len(argv)):
        parsed = _valid_max_bytes_str(_extract_max_bytes_raw(argv, idx))
        if parsed is not None:
            return parsed
    return 4096


def _early_json_options(
    argv: Sequence[str],
    env: Mapping[str, str],
) -> GlobalOptions:
    cli_json = "--json" in argv
    return GlobalOptions(
        json_output=is_json_mode(cli_json, env),
        pretty="--pretty" in argv,
        quiet_ok="--quiet-ok" in argv,
        max_bytes=_parse_early_max_bytes(argv),
        no_color="--no-color" in argv,
    )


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
    stream = sys.stdout if options.json_output else sys.stderr
    print(format_output(envelope, options), file=stream)
    return int(err.exit_code)


def _load_runtime_config(
    ns: argparse.Namespace,
    env: Mapping[str, str],
) -> MyAptConfig:
    cfg_arg: str | None = getattr(ns, "config_path", None)
    if _canonical_command(ns) == "init":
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
        if state.options.json_output:
            help_env = CommandEnvelope(
                "help",
                True,
                ExitCode.OK,
                {
                    "usage": parser.format_usage().strip(),
                    "hint": "Run 'myapt capabilities --json' for subcommands.",
                },
            )
            return help_env, state.options
        parser.print_help()
        return None, state.options
    state.command = _canonical_command(ns)
    config = _load_runtime_config(ns, env)
    options = _extract_options(ns, config, env)
    state.options = options
    ro_result = _dispatch_readonly(ns, config, probe)
    if ro_result is not None:
        return ro_result, options
    return _dispatch_mutating(ns, config, options, env), options


def _guess_command(raw_argv: Sequence[str]) -> str:
    skip_next = False
    for token in raw_argv:
        if skip_next:
            skip_next = False
            continue
        if token in _VALUE_FLAGS:
            skip_next = True
            continue
        if not token.startswith("-"):
            return token
    return "cli"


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
        command=_guess_command(raw_argv),
        options=_early_json_options(raw_argv, active_env),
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
    print(format_output(envelope, options))
    return int(envelope.exit_code)
