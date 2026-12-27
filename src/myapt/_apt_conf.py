# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""APT `apt.conf(.d)` proxy and `auth.conf(.d)` host parsers for `myapt.downloader`."""

from __future__ import annotations

import re
import urllib.parse
from pathlib import Path

from myapt.models import MyAptConfig

_APT_CONF_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+\Z")
_APT_CONF_IGNORE_SUFFIXES: tuple[str, ...] = (
    ".dpkg-old",
    ".dpkg-dist",
    ".dpkg-new",
    ".dpkg-tmp",
    ".ucf-old",
    ".ucf-dist",
    ".bak",
    ".save",
    ".disabled",
)
_PROXY_FLAT_RE = re.compile(
    r'^\s*Acquire::(https?)::Proxy\s+"([^"]*)"\s*;',
    re.IGNORECASE,
)
_PROXY_BLOCK_START_RE = re.compile(r"^\s*Acquire\s*\{", re.IGNORECASE)
_PROXY_SCHEME_START_RE = re.compile(r"^\s*(https?)\s*\{", re.IGNORECASE)
_PROXY_NESTED_VAL_RE = re.compile(r'^\s*Proxy\s+"([^"]*)"\s*;', re.IGNORECASE)
_AUTH_MACHINE_RE = re.compile(r"^\s*machine\s+(\S+)", re.IGNORECASE)
_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)


def _read_text_safe(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def normalize_auth_machine(raw: str) -> str:
    """Normalize an `apt_auth.conf(5)` machine token (`[scheme://]host[:port][/path]`) to host."""
    candidate = raw.strip()
    if not candidate:
        return ""
    probe = candidate if "://" in candidate else f"http://{candidate}"
    try:
        host = urllib.parse.urlsplit(probe).hostname
    except ValueError:
        return candidate.lower()
    return (host or candidate).lower()


def parse_auth_hosts_text(text: str) -> set[str]:
    """Extract normalized machine hostnames from `auth.conf` file contents."""
    hosts: set[str] = set()
    for line in text.splitlines():
        if line.strip().startswith("#"):
            continue
        match = _AUTH_MACHINE_RE.match(line)
        if match:
            host = normalize_auth_machine(match.group(1))
            if host:
                hosts.add(host)
    return hosts


def _collect_auth_dir_hosts(auth_dir: Path) -> set[str]:
    if not auth_dir.is_dir():
        return set()
    hosts: set[str] = set()
    for child in sorted(auth_dir.iterdir()):
        if child.is_file() and child.suffix == ".conf":
            hosts.update(parse_auth_hosts_text(_read_text_safe(child)))
    return hosts


def scan_auth_conf_hosts(auth_file: Path, auth_dir: Path) -> set[str]:
    """Collect hostnames configured in `auth.conf` and `auth.conf.d/*.conf`."""
    hosts = _collect_auth_dir_hosts(auth_dir)
    if auth_file.is_file():
        hosts.update(parse_auth_hosts_text(_read_text_safe(auth_file)))
    return hosts


def _is_comment_start(line: str, idx: int) -> bool:
    return line[idx] == "#" or line[idx : idx + 2] == "//"


def _strip_apt_line_comment(line: str) -> str:
    in_quotes = False
    for idx, ch in enumerate(line):
        if ch == '"':
            in_quotes = not in_quotes
        elif not in_quotes and _is_comment_start(line, idx):
            return line[:idx]
    return line


def _normalize_proxy_val(raw: str) -> str:
    val = raw.strip()
    return "" if val.lower() in {"", "false", "direct"} else val


def _match_nested_scheme(line: str, scope: list[str]) -> bool:
    if scope != ["acquire"]:
        return False
    matched = _PROXY_SCHEME_START_RE.match(line)
    if matched:
        scope.append(matched.group(1).lower())
        return True
    return False


def _apply_nested_proxy_line(
    line: str,
    proxies: dict[str, str],
    scope: list[str],
) -> None:
    if _PROXY_BLOCK_START_RE.match(line):
        scope.append("acquire")
        return
    if _match_nested_scheme(line, scope):
        return
    if len(scope) >= 2 and (nv := _PROXY_NESTED_VAL_RE.match(line)):
        proxies[scope[-1]] = _normalize_proxy_val(nv.group(1))


def _apply_apt_proxy_line(
    line: str,
    proxies: dict[str, str],
    scope: list[str],
) -> None:
    flat = _PROXY_FLAT_RE.match(line)
    if flat:
        proxies[flat.group(1).lower()] = _normalize_proxy_val(flat.group(2))
        return
    _apply_nested_proxy_line(line, proxies, scope)
    if "}" in line and scope:
        scope.pop()


def _extract_apt_proxies_from_text(text: str, proxies: dict[str, str]) -> None:
    cleaned = _BLOCK_COMMENT_RE.sub("", text)
    scope: list[str] = []
    for raw in cleaned.splitlines():
        line = _strip_apt_line_comment(raw).strip()
        if line:
            _apply_apt_proxy_line(line, proxies, scope)


def _is_valid_apt_conf_child(path: Path) -> bool:
    name = path.name
    if not path.is_file() or name.startswith("."):
        return False
    if not _APT_CONF_NAME_RE.fullmatch(name):
        return False
    return not name.endswith(_APT_CONF_IGNORE_SUFFIXES)


def _collect_apt_conf_files(apt_file: Path, apt_dir: Path) -> list[Path]:
    files = [apt_file] if apt_file.is_file() else []
    if apt_dir.is_dir():
        files.extend(
            p for p in sorted(apt_dir.iterdir()) if _is_valid_apt_conf_child(p)
        )
    return files


def resolve_apt_proxy(
    config: MyAptConfig,
    apt_file: Path,
    apt_dir: Path,
) -> str:
    """Resolve effective APT proxy honoring `[download].proxy` then APT last-wins rules."""
    if config.download.proxy.strip():
        return config.download.proxy.strip()
    proxies: dict[str, str] = {"http": "", "https": ""}
    for conf_file in _collect_apt_conf_files(apt_file, apt_dir):
        _extract_apt_proxies_from_text(_read_text_safe(conf_file), proxies)
    return proxies["http"] or proxies["https"]
