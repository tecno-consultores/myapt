# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""CLI parser, Dual-UX dispatcher, and Wave-1 guardrail orchestration."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, NoReturn

from myapt import __version__
from myapt.agent_init import run_agent_init
from myapt.config import (
    DEFAULT_SYSTEM_CONFIG,
    default_config,
    load_config,
    write_default_config,
)
from myapt.errors import ExitCode, MyAptError
from myapt.models import (
    AutoremoveRequest,
    CommandEnvelope,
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


class _MyAptArgumentParser(argparse.ArgumentParser):
    """ArgumentParser converting usage errors into structured ExitCode.USAGE_ERROR."""

    def error(self, message: str) -> NoReturn:
        raise MyAptError(
            ExitCode.USAGE_ERROR,
            message,
            hints=("Run 'myapt --help' or 'myapt capabilities --json' for usage.",),
        )


def _build_global_parent() -> argparse.ArgumentParser:
    parent = argparse.ArgumentParser(add_help=False)
    common = parent.add_argument_group("Common options")
    common.add_argument(
        "--config",
        dest="config_path",
        default=argparse.SUPPRESS,
        help="Path to TOML configuration file.",
    )
    common.add_argument(
        "--no-color",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Disable colored output (also honors NO_COLOR).",
    )
    ai_grp = parent.add_argument_group("AI / Automation options")
    ai_grp.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit minified JSON envelope (also honors MYAPT_JSON=1).",
    )
    ai_grp.add_argument(
        "--pretty",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Pretty-print JSON output and include empty errors/hints.",
    )
    ai_grp.add_argument(
        "--quiet-ok",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit compact <= 512B JSON summary on success.",
    )
    ai_grp.add_argument(
        "--max-bytes",
        type=int,
        default=argparse.SUPPRESS,
        help="Maximum JSON payload size in bytes (default: 4096).",
    )
    ai_grp.add_argument(
        "--dry-run",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Simulate without mutating disk or APT state.",
    )
    return parent


def _add_readonly_subcommands(
    subparsers: Any,
    parent: argparse.ArgumentParser,
) -> None:
    p_cap = subparsers.add_parser(
        "capabilities",
        parents=[parent],
        help="Show machine-readable CLI capabilities and active policies.",
    )
    p_cap.add_argument("--command", dest="command_prefix", default=None)
    subparsers.add_parser(
        "context",
        parents=[parent],
        help="Show single-call bounded APT/host snapshot (<= 4 KB).",
    )
    subparsers.add_parser(
        "doctor",
        parents=[parent],
        help="Run read-only APT, dpkg, zstd, keyring, lock, and HostGrid checks.",
    )
    p_plan = subparsers.add_parser(
        "plan",
        parents=[parent],
        help="Simulate an APT operation strictly read-only.",
    )
    p_plan.add_argument("operation", choices=("install", "upgrade", "remove", "purge"))
    p_plan.add_argument("packages", nargs="*")
    p_plan.add_argument("--security-only", action="store_true")
    p_search = subparsers.add_parser(
        "search",
        parents=[parent],
        help="Search APT packages with compact bounded output.",
    )
    p_search.add_argument("query")
    p_search.add_argument("--limit", type=int, default=20)
    p_search.add_argument("--installed-only", action="store_true")
    p_policy = subparsers.add_parser(
        "policy",
        parents=[parent],
        help="Show installed vs candidate versions and origins.",
    )
    p_policy.add_argument("packages", nargs="+")
    _add_list_subcommand(subparsers, parent)


def _add_list_subcommand(subparsers: Any, parent: argparse.ArgumentParser) -> None:
    p_list = subparsers.add_parser(
        "list",
        parents=[parent],
        help="List packages filtered by state.",
    )
    group = p_list.add_mutually_exclusive_group()
    group.add_argument("--upgradable", action="store_true")
    group.add_argument("--installed", action="store_true")
    group.add_argument("--manual", action="store_true")
    group.add_argument("--security", action="store_true")
    p_list.add_argument("--limit", type=int, default=50)


def _add_repo_subcommands(subparsers: Any, parent: argparse.ArgumentParser) -> None:
    p_ppa = subparsers.add_parser(
        "ppa",
        parents=[parent],
        help="Manage third-party Launchpad PPAs natively (DEB822).",
    )
    ppa_sub = p_ppa.add_subparsers(dest="ppa_action", required=True)
    ppa_sub.add_parser("list", parents=[parent], help="List configured Launchpad PPAs.")
    p_ppa_add = ppa_sub.add_parser("add", parents=[parent], help="Add a Launchpad PPA.")
    p_ppa_add.add_argument("slug")
    p_ppa_add.add_argument("--suite", default=None)
    p_ppa_add.add_argument("--no-update", action="store_true")
    p_ppa_rm = ppa_sub.add_parser(
        "remove", parents=[parent], help="Remove a myapt-managed PPA."
    )
    p_ppa_rm.add_argument("slug")
    p_ppa_rm.add_argument("--keep-key", action="store_true")

    p_repo = subparsers.add_parser(
        "repo",
        parents=[parent],
        help="Manage signed HTTPS APT repositories (DEB822).",
    )
    repo_sub = p_repo.add_subparsers(dest="repo_action", required=True)
    repo_sub.add_parser("list", parents=[parent], help="List configured APT sources.")
    p_repo_add = repo_sub.add_parser("add", parents=[parent], help="Add a signed repo.")
    p_repo_add.add_argument("name")
    p_repo_add.add_argument("--uri", required=True)
    p_repo_add.add_argument("--suite", required=True)
    p_repo_add.add_argument("--components", required=True)
    p_repo_add.add_argument("--key-url", default=None)
    p_repo_add.add_argument("--key-fingerprint", default=None)
    p_repo_add.add_argument("--key-file", default=None)
    p_repo_add.add_argument("--arch", default=None)
    p_repo_add.add_argument("--no-update", action="store_true")
    p_repo_rm = repo_sub.add_parser(
        "remove", parents=[parent], help="Remove a myapt-managed repo."
    )
    p_repo_rm.add_argument("name")
    p_repo_rm.add_argument("--keep-key", action="store_true")


def _add_lifecycle_subcommands(
    subparsers: Any,
    parent: argparse.ArgumentParser,
) -> None:
    subparsers.add_parser("update", parents=[parent], help="Refresh APT package lists.")
    p_inst = subparsers.add_parser(
        "install", parents=[parent], help="Download in parallel and install packages."
    )
    p_inst.add_argument("packages", nargs="+")
    p_inst.add_argument("--update", action="store_true")
    p_inst.add_argument("--clean", action="store_true")
    p_inst.add_argument("--no-recommends", action="store_true")
    p_inst.add_argument("--download-only", action="store_true")
    p_inst.add_argument("--allow-removals", action="store_true")
    p_inst.add_argument("--allow-protected", action="store_true")

    p_upg = subparsers.add_parser(
        "upgrade", parents=[parent], help="Upgrade installed packages."
    )
    p_upg.add_argument("--full", action="store_true")
    p_upg.add_argument("--security-only", action="store_true")
    p_upg.add_argument("--allow-removals", action="store_true")
    p_upg.add_argument("--allow-protected", action="store_true")
    p_upg.add_argument("--allow-managed-host", action="store_true")

    p_rm = subparsers.add_parser(
        "remove", parents=[parent], help="Remove installed packages."
    )
    p_rm.add_argument("packages", nargs="+")
    p_rm.add_argument("--purge", action="store_true")
    p_rm.add_argument("--autoremove", action="store_true")
    p_rm.add_argument("--yes", action="store_true")
    p_rm.add_argument("--allow-protected", action="store_true")
    p_rm.add_argument("--allow-managed-host", action="store_true")

    p_auto = subparsers.add_parser(
        "autoremove", parents=[parent], help="Remove orphaned dependencies."
    )
    p_auto.add_argument("--purge", action="store_true")
    p_auto.add_argument("--yes", action="store_true")
    p_auto.add_argument("--allow-protected", action="store_true")
    p_auto.add_argument("--allow-managed-host", action="store_true")

    p_clean = subparsers.add_parser(
        "clean", parents=[parent], help="Clean APT package cache."
    )
    p_clean.add_argument("--autoclean", action="store_true")
    subparsers.add_parser("fix", parents=[parent], help="Repair broken dpkg/APT state.")
    p_init = subparsers.add_parser(
        "init", parents=[parent], help="Write default /etc/myapt/config.toml."
    )
    p_init.add_argument("--force", action="store_true")
    p_agent = subparsers.add_parser(
        "agent-init",
        parents=[parent],
        help="Emit, check, or write AI agent governance snippet.",
    )
    p_agent.add_argument(
        "--format",
        dest="agent_format",
        choices=("agents-md", "claude", "cursor"),
        default="agents-md",
    )
    p_agent.add_argument("--check", action="store_true")
    p_agent.add_argument("--write", dest="write_path", default=None)


def build_parser() -> argparse.ArgumentParser:
    """Build complete `myapt` CLI parser with Common and AI/Automation groups."""
    parent = _build_global_parent()
    parser = _MyAptArgumentParser(
        prog="myapt",
        description="Token-efficient parallel APT CLI (pure Python stdlib) for AI agents and Ops-11X.",
        parents=[parent],
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"myapt {__version__}",
    )
    subparsers = parser.add_subparsers(dest="subcommand")
    _add_readonly_subcommands(subparsers, parent)
    _add_repo_subcommands(subparsers, parent)
    _add_lifecycle_subcommands(subparsers, parent)
    return parser


def _extract_options(
    ns: argparse.Namespace,
    config: MyAptConfig,
    env: Mapping[str, str],
) -> GlobalOptions:
    raw_max = getattr(ns, "max_bytes", config.defaults.max_bytes)
    if raw_max < 256:
        raise MyAptError(
            ExitCode.USAGE_ERROR,
            f"Invalid --max-bytes value: {raw_max} (minimum is 256).",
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


def _canonical_command(ns: argparse.Namespace) -> str:
    sub = str(getattr(ns, "subcommand", "") or "help")
    nested = {"ppa": "ppa_action", "repo": "repo_action"}
    if sub in nested:
        return f"{sub} {getattr(ns, nested[sub], '')}".strip()
    if sub == "agent-init" and getattr(ns, "write_path", None):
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
        return CommandEnvelope(
            cmd, True, ExitCode.OK, view_policy(ns.packages, probe=probe)
        )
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
        op_update(config, env=OpsEnv())
        data["updated"] = True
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


def _dispatch_init(ns: argparse.Namespace, options: GlobalOptions) -> CommandEnvelope:
    target = Path(options.config_path or str(DEFAULT_SYSTEM_CONFIG))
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
        "fix": lambda: op_fix(config, dry_run=options.dry_run, env=ops_env),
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
) -> CommandEnvelope:
    cmd = _canonical_command(ns)
    if cmd == "init":
        return _dispatch_init(ns, options)
    if cmd in {"agent-init", "agent-init --write"}:
        return _dispatch_agent_init(ns, options)
    res = _dispatch_repo_mutations(ns, config, options, RepoEnv())
    if res is not None:
        return res
    life = _dispatch_lifecycle(ns, config, options, OpsEnv())
    if life is not None:
        return life
    raise MyAptError(ExitCode.USAGE_ERROR, f"Unknown command: {cmd!r}")


def _dispatch_mutating(
    ns: argparse.Namespace,
    config: MyAptConfig,
    options: GlobalOptions,
    env: Mapping[str, str],
) -> CommandEnvelope:
    cmd = _canonical_command(ns)
    if cmd in {"install", "remove"}:
        validate_package_specs(getattr(ns, "packages", ()))
    ctx = SafetyContext(
        command=cmd,
        dry_run=options.dry_run,
        allow_removals=bool(getattr(ns, "allow_removals", False)),
        allow_protected=bool(getattr(ns, "allow_protected", False)),
        allow_managed_host=bool(getattr(ns, "allow_managed_host", False)),
        assume_yes=bool(getattr(ns, "yes", False)),
        is_tty=sys.stdin.isatty(),
    )
    enforce_pre_mutation_guards(config, ctx, env)
    return _route_mutating_command(ns, config, options)


def _early_json_options(
    argv: Sequence[str],
    env: Mapping[str, str],
) -> GlobalOptions:
    cli_json = "--json" in argv
    return GlobalOptions(
        json_output=is_json_mode(cli_json, env),
        pretty="--pretty" in argv,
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
    cmd = _canonical_command(ns)
    cfg_arg: str | None = getattr(ns, "config_path", None)
    if cmd == "init" and cfg_arg and not Path(cfg_arg).exists():
        if not Path(cfg_arg).is_symlink():
            return default_config()
    return load_config(cfg_arg, env=env)


def _execute(
    argv: Sequence[str],
    env: Mapping[str, str],
    probe: SystemProbe,
) -> tuple[CommandEnvelope | None, GlobalOptions]:
    parser = build_parser()
    ns = parser.parse_args(list(argv))
    if not ns.subcommand:
        parser.print_help()
        return None, _early_json_options(argv, env)
    config = _load_runtime_config(ns, env)
    options = _extract_options(ns, config, env)
    ro_result = _dispatch_readonly(ns, config, probe)
    if ro_result is not None:
        return ro_result, options
    return _dispatch_mutating(ns, config, options, env), options


def _guess_command(raw_argv: Sequence[str]) -> str:
    for token in raw_argv:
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


def main(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    probe: SystemProbe | None = None,
) -> int:
    """Entry point for `myapt` CLI returning semantic exit codes."""
    raw_argv, active_env, active_probe = _resolve_runtime_inputs(argv, env, probe)
    try:
        envelope, options = _execute(raw_argv, active_env, active_probe)
    except MyAptError as err:
        return _emit_error(
            _guess_command(raw_argv), err, _early_json_options(raw_argv, active_env)
        )
    if envelope is None:
        return int(ExitCode.OK)
    print(format_output(envelope, options))
    return int(envelope.exit_code)
