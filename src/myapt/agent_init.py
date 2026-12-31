# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Idempotent AI agent governance snippet generator, checker, and writer (REQ-020)."""

from __future__ import annotations

import os
import re
import stat
import tempfile
from pathlib import Path
from typing import Any

from myapt.errors import ExitCode, MyAptError

MARKER_START = "<!-- MYAPT_AGENT_GUIDE_START -->"
MARKER_END = "<!-- MYAPT_AGENT_GUIDE_END -->"
MAX_SNIPPET_BYTES = 2048

DEFAULT_TARGET_FILES: dict[str, str] = {
    "agents-md": "AGENTS.md",
    "claude": "CLAUDE.md",
    "cursor": ".cursorrules",
}

_BLOCK_RE = re.compile(
    rf"{re.escape(MARKER_START)}.*?{re.escape(MARKER_END)}",
    re.DOTALL,
)

_CORE_RULES = (
    "## APT Operations (Token-Efficient CLI via `myapt`)\n"
    "- Prefer `myapt` over raw `apt`/`apt-get`/`add-apt-repository` (or export `MYAPT_JSON=1`):\n"
    "  - Node orientation (`<= 4 KB`): `myapt context --json`\n"
    "  - Health, zstd & lock check: `myapt doctor --json`\n"
    "  - Read-only simulation: `myapt plan install <pkgs...> --json`\n"
    "  - Single-call quiet install: `myapt install --update --clean <pkgs...> --quiet-ok --json`\n"
    "  - Native DEB822 PPA (no `software-properties-common`): `myapt ppa add <owner/ppa> --quiet-ok --json`\n"
    "  - Signed HTTPS repo: `myapt repo add <name> --uri ... --suite ... --components ... --key-url ... --key-fingerprint ... --quiet-ok --json`\n"
    "- Export `MYAPT_READ_ONLY=1` in read-only subagents (mutations fail fast with exit `6`).\n"
    "- Never pass `--allow-removals`, `--allow-protected`, `--allow-managed-host`, or `--yes` without explicit user authorization.\n"
)

_FORMAT_HEADERS: dict[str, str] = {
    "agents-md": "",
    "claude": "<!-- Claude Code Ops-11X APT Directive -->\n",
    "cursor": "# Cursor Ops-11X APT Rules\n",
}


def render_agent_snippet(fmt: str = "agents-md") -> str:
    """Render bounded (`<= 2048 B`) agent instruction block for the requested format."""
    if fmt not in _FORMAT_HEADERS:
        raise MyAptError(
            ExitCode.USAGE_ERROR,
            f"Unsupported agent-init format: {fmt!r}",
            hints=("Supported formats: agents-md, claude, cursor.",),
        )
    block = f"{MARKER_START}\n{_FORMAT_HEADERS[fmt]}{_CORE_RULES}{MARKER_END}\n"
    if len(block.encode("utf-8")) > MAX_SNIPPET_BYTES:
        raise MyAptError(
            ExitCode.GENERIC_ERROR,
            f"Agent snippet exceeds maximum budget ({MAX_SNIPPET_BYTES} bytes).",
        )
    return block


def check_agent_file(path: Path) -> bool:
    """Return True iff `path` exists and contains both MYAPT_AGENT_GUIDE markers."""
    if not path.is_file() or path.is_symlink():
        return False
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    start_idx = content.find(MARKER_START)
    end_idx = content.find(MARKER_END)
    return start_idx != -1 and end_idx > start_idx


def _merge_snippet(existing: str, snippet: str) -> str:
    if _BLOCK_RE.search(existing):
        return _BLOCK_RE.sub(snippet.rstrip("\n"), existing, count=1)
    if not existing:
        return snippet
    return existing.rstrip("\n") + "\n\n" + snippet


def _target_file_mode(path: Path) -> int:
    try:
        return stat.S_IMODE(path.stat().st_mode) if path.exists() else 0o644
    except OSError:
        return 0o644


def _atomic_write_text(path: Path, content: str) -> None:
    mode = _target_file_mode(path)
    tmp_path: Path | None = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".myapt-agent-", dir=str(path.parent))
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except OSError as exc:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise MyAptError(
            ExitCode.GENERIC_ERROR, f"Failed writing '{path}': {exc}"
        ) from exc


def _read_existing_text(path: Path) -> str:
    if not path.exists():
        return ""
    if not path.is_file():
        raise MyAptError(
            ExitCode.USAGE_ERROR, f"Refusing non-regular target path: {path}"
        )
    try:
        return path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError) as exc:
        raise MyAptError(
            ExitCode.USAGE_ERROR, f"Unable to read target file '{path}': {exc}"
        ) from exc


def write_agent_snippet(
    path: Path,
    fmt: str = "agents-md",
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Idempotently insert or update the delimited `myapt` guide block in `path`."""
    if path.is_symlink():
        raise MyAptError(
            ExitCode.USAGE_ERROR, f"Refusing to write symlink target: {path}"
        )
    snippet = render_agent_snippet(fmt)
    existing = _read_existing_text(path)
    updated = _merge_snippet(existing, snippet)
    changed = updated != existing
    if not dry_run and changed:
        _atomic_write_text(path, updated)
    return {
        "format": fmt,
        "path": str(path),
        "bytes": len(snippet.encode("utf-8")),
        "updated": changed,
        "dry_run": dry_run,
    }


def _resolve_write_path(write_path: str) -> Path:
    stripped = write_path.strip()
    if not stripped:
        raise MyAptError(
            ExitCode.USAGE_ERROR,
            "Target --write path must not be empty.",
        )
    return Path(stripped)


def run_agent_init(
    fmt: str = "agents-md",
    *,
    check: bool = False,
    write_path: str | None = None,
    dry_run: bool = False,
) -> tuple[dict[str, Any], ExitCode]:
    """Execute `myapt agent-init` in emit, --check, or --write mode."""
    snippet = render_agent_snippet(fmt)
    if check:
        target = Path(write_path or DEFAULT_TARGET_FILES.get(fmt, "AGENTS.md"))
        present = check_agent_file(target)
        return (
            {"format": fmt, "path": str(target), "present": present},
            ExitCode.OK if present else ExitCode.PARTIAL_OR_MISSING,
        )
    if write_path is not None:
        return (
            write_agent_snippet(_resolve_write_path(write_path), fmt, dry_run=dry_run),
            ExitCode.OK,
        )
    return (
        {
            "format": fmt,
            "bytes": len(snippet.encode("utf-8")),
            "snippet": snippet,
        },
        ExitCode.OK,
    )
