# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""CLI ArgumentParser construction for `myapt`."""

from __future__ import annotations

import argparse
from typing import Any, NoReturn

from myapt import __version__
from myapt.errors import ExitCode, MyAptError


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
        "--version",
        action="version",
        version=f"myapt {__version__}",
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
        help="Maximum JSON payload size in bytes (256..1048576, default: 4096).",
    )
    ai_grp.add_argument(
        "--dry-run",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Simulate without mutating disk or APT state.",
    )
    return parent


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
    p_plan.add_argument("--full", action="store_true")
    p_plan.add_argument("--security-only", action="store_true")
    p_plan.add_argument("--no-recommends", action="store_true")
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
    p_policy.add_argument("--limit", type=int, default=50)
    _add_list_subcommand(subparsers, parent)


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


def _add_pkg_lifecycle_subcommands(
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


def _add_maintenance_subcommands(
    subparsers: Any,
    parent: argparse.ArgumentParser,
) -> None:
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
    p_fix = subparsers.add_parser(
        "fix", parents=[parent], help="Repair broken dpkg/APT state."
    )
    p_fix.add_argument("--allow-removals", action="store_true")
    p_fix.add_argument("--allow-protected", action="store_true")
    p_fix.add_argument("--allow-managed-host", action="store_true")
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
    subparsers = parser.add_subparsers(dest="subcommand")
    _add_readonly_subcommands(subparsers, parent)
    _add_repo_subcommands(subparsers, parent)
    _add_pkg_lifecycle_subcommands(subparsers, parent)
    _add_maintenance_subcommands(subparsers, parent)
    return parser
