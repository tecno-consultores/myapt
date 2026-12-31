# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Read-only parsers for DEB822 `.sources` and legacy `.list` APT definitions."""

from __future__ import annotations

import re
from pathlib import Path

from myapt.models import PpaEntry, RepoEntry

_PPA_URI_RE = re.compile(
    r"^https?://ppa\.launchpad(?:content)?\.net/([^/\s]+)/([^/\s]+)/ubuntu/?\Z",
    re.IGNORECASE,
)
_LEGACY_LINE_RE = re.compile(r"^(?:deb|deb-src)\s+(.*)$")
_LEGACY_OPTS_RE = re.compile(r"^\[([^\]]+)\]\s+(.*)$")
_INLINE_PGP_MARKER = "-----BEGIN PGP PUBLIC KEY BLOCK-----"


def _is_skippable_stanza_line(line: str) -> bool:
    return not line or line.startswith("#")


def _is_stanza_continuation(raw: str, last_key: str) -> bool:
    return bool(last_key) and raw.startswith((" ", "\t"))


def _apply_stanza_line(fields: dict[str, str], last_key: str, raw: str) -> str:
    line = raw.strip()
    if _is_skippable_stanza_line(line):
        return last_key
    if _is_stanza_continuation(raw, last_key):
        fields[last_key] = f"{fields[last_key]} {line}".strip()
        return last_key
    if ":" in line:
        key, val = line.split(":", 1)
        clean_key = key.strip().lower()
        fields[clean_key] = val.strip()
        return clean_key
    return last_key


def _parse_stanza_fields(stanza: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    last_key = ""
    for raw in stanza.splitlines():
        last_key = _apply_stanza_line(fields, last_key, raw)
    return fields


_APT_BOOL_TRUE: frozenset[str] = frozenset({"yes", "true", "with", "1", "on", "enable"})
_APT_BOOL_FALSE: frozenset[str] = frozenset(
    {"no", "false", "without", "0", "off", "disable"}
)


def _apt_string_to_bool(raw: str | None, *, default: bool) -> bool:
    if raw is None:
        return default
    cleaned = raw.strip().lower()
    if cleaned in _APT_BOOL_TRUE:
        return True
    if cleaned in _APT_BOOL_FALSE:
        return False
    return default


def _normalize_signed_by(raw: str | None) -> str | None:
    if not raw:
        return None
    if _INLINE_PGP_MARKER in raw:
        return "(inline-pgp-key)"
    return raw


def parse_deb822_stanza(stanza: str, file_path: Path) -> RepoEntry | None:
    """Parse a single DEB822 stanza into a `RepoEntry`."""
    fields = _parse_stanza_fields(stanza)
    if not fields.get("uris"):
        return None
    return RepoEntry(
        file=str(file_path),
        format="deb822",
        uris=tuple(fields.get("uris", "").split()),
        suites=tuple(fields.get("suites", "").split()),
        components=tuple(fields.get("components", "").split()),
        signed_by=_normalize_signed_by(fields.get("signed-by")),
        trusted_yes=_apt_string_to_bool(fields.get("trusted"), default=False),
        enabled=_apt_string_to_bool(fields.get("enabled"), default=True),
        managed_by_myapt=file_path.name.startswith("myapt-"),
    )


def parse_deb822_file(file_path: Path) -> list[RepoEntry]:
    """Read and parse all stanzas in a `.sources` file."""
    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    blocks = re.split(r"\n\s*\n", text.strip())
    parsed = [parse_deb822_stanza(block, file_path) for block in blocks]
    return [entry for entry in parsed if entry is not None]


def _extract_legacy_option(opts_str: str, name: str) -> str | None:
    prefix = f"{name}="
    for token in opts_str.split():
        if token.lower().startswith(prefix):
            return token.split("=", 1)[1]
    return None


def _split_legacy_options(rest: str) -> tuple[str, str]:
    match = _LEGACY_OPTS_RE.match(rest)
    if match:
        return match.group(1), match.group(2)
    return "", rest


def parse_legacy_line(line: str, file_path: Path) -> RepoEntry | None:
    """Parse a single legacy `deb`/`deb-src` line into a `RepoEntry`."""
    cleaned = line.split("#", 1)[0].strip()
    match = _LEGACY_LINE_RE.match(cleaned)
    if not match:
        return None
    opts_str, body = _split_legacy_options(match.group(1).strip())
    tokens = body.split()
    if len(tokens) < 2:
        return None
    return RepoEntry(
        file=str(file_path),
        format="legacy",
        uris=(tokens[0],),
        suites=(tokens[1],),
        components=tuple(tokens[2:]),
        signed_by=_extract_legacy_option(opts_str, "signed-by"),
        trusted_yes=_apt_string_to_bool(
            _extract_legacy_option(opts_str, "trusted"), default=False
        ),
        enabled=True,
        managed_by_myapt=file_path.name.startswith("myapt-"),
    )


def parse_legacy_file(file_path: Path) -> list[RepoEntry]:
    """Read and parse all entries in a legacy `.list` file."""
    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    parsed = [parse_legacy_line(line, file_path) for line in text.splitlines()]
    return [entry for entry in parsed if entry is not None]


def _parse_sources_child(child: Path) -> list[RepoEntry]:
    if child.name.startswith(".") or not child.is_file():
        return []
    if child.suffix == ".sources":
        return parse_deb822_file(child)
    if child.suffix == ".list":
        return parse_legacy_file(child)
    return []


def _list_sources_children(sources_dir: Path) -> list[Path]:
    try:
        if not sources_dir.is_dir():
            return []
        return sorted(sources_dir.iterdir())
    except OSError:
        return []


def collect_apt_sources(sources_list: Path, sources_dir: Path) -> list[RepoEntry]:
    """Collect parsed APT entries from `sources.list` and `sources.list.d/`."""
    entries: list[RepoEntry] = []
    if sources_list.is_file():
        entries.extend(parse_legacy_file(sources_list))
    for child in _list_sources_children(sources_dir):
        entries.extend(_parse_sources_child(child))
    return entries


def repo_to_ppa(entry: RepoEntry) -> PpaEntry | None:
    """Convert a `RepoEntry` pointing at Launchpad into a `PpaEntry`."""
    for uri in entry.uris:
        match = _PPA_URI_RE.fullmatch(uri)
        if match:
            suite = entry.suites[0] if entry.suites else ""
            return PpaEntry(
                ppa=f"{match.group(1)}/{match.group(2)}",
                suite=suite,
                key_file=entry.signed_by,
                sources_file=entry.file,
                managed_by_myapt=entry.managed_by_myapt,
                enabled=entry.enabled,
            )
    return None
