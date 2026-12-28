# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Static CLI capability catalog for `myapt capabilities`."""

from __future__ import annotations

from typing import Any

GLOBAL_FLAGS: tuple[str, ...] = (
    "--config",
    "--version",
    "--no-color",
    "--json",
    "--pretty",
    "--quiet-ok",
    "--max-bytes",
    "--dry-run",
)

EXIT_CODE_DESCRIPTIONS: dict[str, str] = {
    "0": "ok",
    "1": "generic_or_apt_error",
    "2": "usage_config_or_suite_error",
    "4": "network_tls_or_integrity_error",
    "5": "partial_or_missing_check",
    "6": "guardrail_or_privilege_blocked",
}

SUBCOMMANDS: tuple[dict[str, Any], ...] = (
    {"name": "capabilities", "mutating": False, "flags": ["--command"]},
    {"name": "context", "mutating": False, "flags": []},
    {"name": "doctor", "mutating": False, "flags": []},
    {
        "name": "plan",
        "mutating": False,
        "flags": ["--full", "--security-only", "--no-recommends"],
    },
    {"name": "search", "mutating": False, "flags": ["--limit", "--installed-only"]},
    {"name": "policy", "mutating": False, "flags": ["--limit"]},
    {
        "name": "list",
        "mutating": False,
        "flags": [
            "--upgradable",
            "--installed",
            "--manual",
            "--security",
            "--held",
            "--limit",
        ],
    },
    {"name": "ppa list", "mutating": False, "flags": []},
    {"name": "ppa add", "mutating": True, "flags": ["--suite", "--no-update"]},
    {"name": "ppa remove", "mutating": True, "flags": ["--keep-key"]},
    {"name": "repo list", "mutating": False, "flags": []},
    {
        "name": "repo add",
        "mutating": True,
        "flags": [
            "--uri",
            "--suite",
            "--components",
            "--key-url",
            "--key-fingerprint",
            "--key-file",
            "--arch",
            "--no-update",
        ],
    },
    {"name": "repo remove", "mutating": True, "flags": ["--keep-key"]},
    {"name": "update", "mutating": True, "flags": []},
    {
        "name": "install",
        "mutating": True,
        "flags": [
            "--update",
            "--clean",
            "--no-recommends",
            "--download-only",
            "--allow-removals",
            "--allow-protected",
        ],
    },
    {
        "name": "upgrade",
        "mutating": True,
        "flags": [
            "--full",
            "--security-only",
            "--allow-removals",
            "--allow-protected",
            "--allow-managed-host",
        ],
    },
    {
        "name": "remove",
        "mutating": True,
        "flags": [
            "--purge",
            "--autoremove",
            "--yes",
            "--allow-protected",
            "--allow-managed-host",
        ],
    },
    {
        "name": "autoremove",
        "mutating": True,
        "flags": ["--purge", "--yes", "--allow-protected", "--allow-managed-host"],
    },
    {"name": "clean", "mutating": True, "flags": ["--autoclean"]},
    {
        "name": "fix",
        "mutating": True,
        "flags": ["--allow-removals", "--allow-protected", "--allow-managed-host"],
    },
    {"name": "hold", "mutating": True, "flags": ["--allow-managed-host"]},
    {"name": "unhold", "mutating": True, "flags": ["--allow-managed-host"]},
    {"name": "init", "mutating": True, "flags": ["--force"]},
    {
        "name": "agent-init",
        "mutating": False,
        "flags": ["--format", "--check"],
    },
    {
        "name": "agent-init --write",
        "mutating": True,
        "flags": ["--format", "--write"],
    },
)
