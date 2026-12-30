# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""APT `apt.conf(.d)` proxy and `auth.conf(.d)` host parsers for `myapt.downloader`."""

from __future__ import annotations

import contextlib
import os
import re
import tempfile
import urllib.parse
from pathlib import Path

from myapt._net_policy import NetPolicy, validate_url
from myapt.errors import ExitCode, MyAptError
from myapt.models import MyAptConfig

_APT_CONF_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+\Z")
_APT_TOKEN_RE = re.compile(
    r'"(?P<str>(?:\\.|[^"\\])*)"'
    r"|/\*[\s\S]*?\*/"
    r"|(?://|#)[^\n]*"
    r"|(?P<punct>[{};])"
    r'|(?P<word>(?:[^\s{};"/#]|/(?![/*]))+)'
)
_AUTH_MACHINE_RE = re.compile(r"^\s*machine\s+(\S+)", re.IGNORECASE)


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


def _iterdir_sorted_safe(directory: Path) -> list[Path]:
    try:
        if not directory.is_dir():
            return []
        return sorted(directory.iterdir())
    except OSError:
        return []


def _collect_auth_dir_hosts(auth_dir: Path) -> set[str]:
    hosts: set[str] = set()
    for child in _iterdir_sorted_safe(auth_dir):
        if child.is_file() and child.suffix == ".conf":
            hosts.update(parse_auth_hosts_text(_read_text_safe(child)))
    return hosts


def scan_auth_conf_hosts(auth_file: Path, auth_dir: Path) -> set[str]:
    """Collect hostnames configured in `auth.conf` and `auth.conf.d/*.conf`."""
    hosts = _collect_auth_dir_hosts(auth_dir)
    if auth_file.is_file():
        hosts.update(parse_auth_hosts_text(_read_text_safe(auth_file)))
    return hosts


def _normalize_proxy_val(raw: str) -> str:
    val = raw.strip()
    return "" if val.lower() in {"", "false", "direct"} else val


def _tokenize_apt_conf(text: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    for match in _APT_TOKEN_RE.finditer(text):
        kind = match.lastgroup
        if kind is not None:
            tokens.append((kind, match.group(kind)))
    return tokens


def _split_key_segments(raw_key: str) -> list[str]:
    return [seg.lower() for seg in raw_key.split("::") if seg]


def _extract_scope_segments(stmt: list[tuple[str, str]]) -> list[str]:
    if not stmt or stmt[0][0] != "word":
        return []
    return _split_key_segments(stmt[0][1])


def _full_key_segments(
    scope_stack: list[list[str]],
    key_token: str,
) -> list[str]:
    segs: list[str] = []
    for frame in scope_stack:
        segs.extend(frame)
    segs.extend(_split_key_segments(key_token))
    return segs


def _match_proxy_scheme(segs: list[str]) -> str | None:
    if len(segs) == 3 and (segs[0], segs[2]) == ("acquire", "proxy"):
        return segs[1] if segs[1] in {"http", "https"} else None
    return None


def _apply_apt_statement(
    scope_stack: list[list[str]],
    stmt: list[tuple[str, str]],
    proxies: dict[str, str | None],
) -> None:
    if len(stmt) != 2 or stmt[0][0] != "word":
        return
    scheme = _match_proxy_scheme(_full_key_segments(scope_stack, stmt[0][1]))
    if scheme is not None:
        proxies[scheme] = _normalize_proxy_val(stmt[1][1])


def _close_apt_stmt(
    scope_stack: list[list[str]],
    stmt: list[tuple[str, str]],
    proxies: dict[str, str | None],
) -> None:
    if stmt:
        _apply_apt_statement(scope_stack, stmt, proxies)
        stmt.clear()


def _handle_punct_token(
    punct: str,
    scope_stack: list[list[str]],
    stmt: list[tuple[str, str]],
    proxies: dict[str, str | None],
) -> None:
    if punct == "{":
        scope_stack.append(_extract_scope_segments(stmt))
        stmt.clear()
        return
    _close_apt_stmt(scope_stack, stmt, proxies)
    if punct == "}" and scope_stack:
        scope_stack.pop()


def _extract_apt_proxies_from_text(
    text: str,
    proxies: dict[str, str | None],
) -> None:
    scope_stack: list[list[str]] = []
    stmt: list[tuple[str, str]] = []
    for kind, val in _tokenize_apt_conf(text):
        if kind == "punct":
            _handle_punct_token(val, scope_stack, stmt, proxies)
        else:
            stmt.append((kind, val))


def _is_valid_apt_conf_child(path: Path) -> bool:
    name = path.name
    if not path.is_file() or name.startswith("."):
        return False
    if not _APT_CONF_NAME_RE.fullmatch(name):
        return False
    return path.suffix in {"", ".conf"}


def _collect_apt_conf_files(apt_file: Path, apt_dir: Path) -> list[Path]:
    files = [p for p in _iterdir_sorted_safe(apt_dir) if _is_valid_apt_conf_child(p)]
    if apt_file.is_file():
        files.append(apt_file)
    return files


def _finalize_proxies(raw: dict[str, str | None]) -> dict[str, str]:
    http_proxy = raw["http"] or ""
    https_proxy = http_proxy if raw["https"] is None else raw["https"]
    return {"http": http_proxy, "https": https_proxy}


def resolve_apt_proxies(
    config: MyAptConfig,
    apt_file: Path,
    apt_dir: Path,
) -> dict[str, str]:
    """Resolve effective HTTP and HTTPS proxies honoring `[download].proxy` then `apt.conf(5)`."""
    explicit = config.download.proxy.strip()
    if explicit:
        return {"http": explicit, "https": explicit}
    raw: dict[str, str | None] = {"http": None, "https": None}
    for conf_file in _collect_apt_conf_files(apt_file, apt_dir):
        _extract_apt_proxies_from_text(_read_text_safe(conf_file), raw)
    return _finalize_proxies(raw)


def resolve_apt_proxy(
    config: MyAptConfig,
    apt_file: Path,
    apt_dir: Path,
    *,
    scheme: str = "",
) -> str:
    """Resolve effective APT proxy honoring `[download].proxy` then `apt.conf(5)` last-wins rules."""
    proxies = resolve_apt_proxies(config, apt_file, apt_dir)
    if scheme:
        return proxies.get(scheme.lower(), "")
    return proxies["http"] or proxies["https"]


_APT_PROXY_POLICY = NetPolicy(
    require_https=False,
    allow_private_lan=True,
    allow_loopback=True,
)
_PROXY_BYPASS: dict[str, str] = {"direct": "DIRECT", "false": "false"}


def validate_apt_proxy(raw_proxy: str) -> str:
    """Validate configured APT proxy against anti-SSRF and APT config syntax."""
    proxy = raw_proxy.strip()
    if not proxy:
        return ""
    bypass = _PROXY_BYPASS.get(proxy.lower())
    if bypass is not None:
        return bypass
    if any(ch in proxy for ch in ('"', "\\")):
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            "Invalid characters in configured APT proxy URL.",
        )
    validate_url(proxy, _APT_PROXY_POLICY, skip_dns_for_proxy=True)
    return proxy


def proxy_has_credentials(proxy: str) -> bool:
    """Return True if proxy URL contains embedded userinfo credentials."""
    parsed = urllib.parse.urlsplit(proxy)
    return parsed.username is not None or parsed.password is not None


def _write_ephemeral_proxy_conf(proxy: str) -> Path:
    fd, raw_path = tempfile.mkstemp(prefix="myapt-proxy-", suffix=".conf")
    path = Path(raw_path)
    try:
        os.fchmod(fd, 0o600)
        body = (
            f'Acquire::http::Proxy "{proxy}";\nAcquire::https::Proxy "{proxy}";\n'
        ).encode()
        os.write(fd, body)
    except OSError as exc:
        path.unlink(missing_ok=True)
        raise MyAptError(
            ExitCode.GENERIC_ERROR,
            f"Unable to write ephemeral APT proxy config: {exc}",
        ) from exc
    finally:
        os.close(fd)
    return path


def prepare_proxy_exec_args(
    args: tuple[str, ...],
    config: MyAptConfig,
) -> tuple[tuple[str, ...], Path | None]:
    """Isolate credentialed APT proxies into a temporary `0600` `-c` config file."""
    proxy = validate_apt_proxy(config.download.proxy)
    if not proxy or not args or args[0] != "apt-get":
        return args, None
    if not proxy_has_credentials(proxy):
        return args, None
    conf_path = _write_ephemeral_proxy_conf(proxy)
    return ("apt-get", "-c", str(conf_path), *args[1:]), conf_path


def cleanup_proxy_conf(proxy_conf: Path | None) -> None:
    """Remove ephemeral proxy config file without masking primary errors."""
    if proxy_conf is not None:
        with contextlib.suppress(OSError):
            proxy_conf.unlink(missing_ok=True)
