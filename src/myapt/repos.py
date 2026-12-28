# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Native DEB822 Launchpad PPA and signed HTTPS repository manager (zero gnupg/add-apt-repository)."""

from __future__ import annotations

import json
import re
import ssl
import time
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from myapt._deb822_io import (
    Deb822Spec,
    read_local_key_nofollow,
    render_deb822,
    write_key_and_sources,
)
from myapt._http_fetch import HttpRequestOptions, fetch_bytes
from myapt._sources import collect_apt_sources, repo_to_ppa
from myapt._sysinfo import SysRunner, probe_dpkg_zstd, read_os_release_fields
from myapt.apt_runner import build_noninteractive_env, default_subprocess_runner
from myapt.errors import ExitCode, MyAptError
from myapt.models import MyAptConfig, PpaAddRequest, RepoAddRequest
from myapt.net_guard import GLOBAL_HTTPS_POLICY, DnsResolver, NetPolicy, validate_url
from myapt.openpgp import (
    extract_v4_fingerprint,
    normalize_fingerprint,
    verify_armored_key_fingerprint,
)

PPA_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]*/[a-z0-9][a-z0-9+.-]*\Z")
REPO_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}\Z")
SUITE_RE = re.compile(
    r"^(?=.{1,63}\Z)(?!.*\.\.)[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)*\Z"
)
COMPONENT_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}\Z")
ARCH_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}\Z")
_PRE_ZSTD_SUITES: frozenset[str] = frozenset({"trusty", "xenial", "bionic", "focal"})
_UNPUBLISHED_SUITE_CODES: frozenset[int] = frozenset({404, 410})

LAUNCHPAD_API_BASE = "https://api.launchpad.net"
PPA_ARCHIVE_BASE = "https://ppa.launchpadcontent.net"
KEYSERVER_BASE = "https://keyserver.ubuntu.com"


@dataclass(frozen=True)
class RepoEnv:
    """Injectable OS, filesystem, and upstream endpoints for hermetic testing."""

    os_release_path: Path = Path("/etc/os-release")
    sources_list_path: Path = Path("/etc/apt/sources.list")
    sources_dir: Path = Path("/etc/apt/sources.list.d")
    keyrings_dir: Path = Path("/etc/apt/keyrings")
    policy: NetPolicy = GLOBAL_HTTPS_POLICY
    launchpad_api_base: str = LAUNCHPAD_API_BASE
    ppa_archive_base: str = PPA_ARCHIVE_BASE
    keyserver_base: str = KEYSERVER_BASE
    proxy_url: str = ""
    resolver: DnsResolver | None = None
    ssl_context: ssl.SSLContext | None = None
    runner: SysRunner = default_subprocess_runner
    sleep_fn: Callable[[float], None] = time.sleep


def validate_ppa_slug(slug: str) -> tuple[str, str]:
    """Validate `<owner/ppa>` slug and return `(owner, ppa)`."""
    if not PPA_SLUG_RE.fullmatch(slug):
        raise MyAptError(
            ExitCode.USAGE_ERROR,
            f"Invalid PPA identifier: {slug!r}",
            hints=("Use lowercase '<owner>/<ppa>' format, e.g., 'sinfallas/stuff'.",),
        )
    owner, ppa = slug.split("/", 1)
    return owner, ppa


def validate_repo_name(name: str) -> str:
    """Validate repository identifier for `myapt-repo-<name>` filenames."""
    if not REPO_NAME_RE.fullmatch(name):
        raise MyAptError(
            ExitCode.USAGE_ERROR,
            f"Invalid repository name: {name!r}",
            hints=(
                "Allowed characters: lowercase letters, digits, '.', '_', '-' (1..63 chars).",
            ),
        )
    return name


def _http_opts(env: RepoEnv, *, retries: int = 3) -> HttpRequestOptions:
    return HttpRequestOptions(
        policy=env.policy,
        timeout_sec=15,
        retries=retries,
        proxy_url=env.proxy_url,
        resolver=env.resolver,
        ssl_context=env.ssl_context,
        sleep_fn=env.sleep_fn,
    )


def _detect_ubuntu_based_suite(
    fields: dict[str, str],
) -> tuple[list[str], str] | None:
    distro = fields.get("ID", "")
    codename = fields.get("VERSION_CODENAME", "")
    if distro == "ubuntu" and SUITE_RE.fullmatch(codename):
        return [codename], "ubuntu_autodetect"
    ub_code = fields.get("UBUNTU_CODENAME", "")
    if SUITE_RE.fullmatch(ub_code):
        return [ub_code], "ubuntu_derivative_autodetect"
    return None


def _candidate_ppa_suites(
    explicit_suite: str | None,
    config: MyAptConfig,
    env: RepoEnv,
) -> tuple[list[str], str]:
    if explicit_suite:
        if not SUITE_RE.fullmatch(explicit_suite):
            raise MyAptError(
                ExitCode.USAGE_ERROR, f"Invalid PPA suite codename: {explicit_suite!r}"
            )
        return [explicit_suite], "explicit"
    detected = _detect_ubuntu_based_suite(read_os_release_fields(env.os_release_path))
    if detected is not None:
        return detected
    return list(config.ppa.non_ubuntu_suite_order), "non_ubuntu_probe"


def _probe_ppa_suite(
    owner: str,
    ppa: str,
    candidates: list[str],
    env: RepoEnv,
) -> str:
    opts = _http_opts(env, retries=1)
    base = env.ppa_archive_base.rstrip("/")
    for suite in candidates:
        release_url = f"{base}/{owner}/{ppa}/ubuntu/dists/{suite}/Release"
        status, _, _ = fetch_bytes(release_url, opts, method="HEAD")
        if status == 200:
            return suite
        if status not in _UNPUBLISHED_SUITE_CODES:
            raise MyAptError(
                ExitCode.NETWORK_INTEGRITY_ERROR,
                f"PPA probe for '{owner}/{ppa}' ({suite}) returned unexpected HTTP {status}.",
                data={"ppa": f"{owner}/{ppa}", "suite": suite, "http_status": status},
            )
    tried = ", ".join(candidates)
    raise MyAptError(
        ExitCode.USAGE_ERROR,
        f"PPA '{owner}/{ppa}' has no published Release for suite(s): {tried}.",
        data={"ppa": f"{owner}/{ppa}", "tried_suites": candidates},
        hints=("Specify a published Ubuntu suite via --suite <codename>.",),
    )


def _enforce_zstd_compatibility(suite: str, env: RepoEnv) -> None:
    if suite in _PRE_ZSTD_SUITES:
        return
    if not probe_dpkg_zstd(env.runner, build_noninteractive_env()):
        raise MyAptError(
            ExitCode.USAGE_ERROR,
            f"Suite '{suite}' requires dpkg zstd compression support, which is unavailable on this host.",
            data={"suite": suite, "dpkg_zstd_supported": False},
            hints=("Pass --suite focal or upgrade dpkg to >= 1.21.18.",),
        )


def _normalize_upstream_fingerprint(raw_fpr: str, slug: str) -> str:
    if not raw_fpr:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Launchpad API response missing signing_key_fingerprint for '{slug}'.",
        )
    try:
        return normalize_fingerprint(raw_fpr)
    except MyAptError as exc:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Malformed Launchpad signing_key_fingerprint for '{slug}': {raw_fpr!r}",
        ) from exc


def _parse_launchpad_fingerprint(body: bytes, slug: str) -> str:
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Invalid JSON from Launchpad API for PPA '{slug}'.",
        ) from exc
    if not isinstance(payload, dict):
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Unexpected non-object JSON from Launchpad API for PPA '{slug}'.",
        )
    return _normalize_upstream_fingerprint(
        str(payload.get("signing_key_fingerprint") or ""), slug
    )


def _fetch_launchpad_fingerprint(owner: str, ppa: str, env: RepoEnv) -> str:
    api_url = f"{env.launchpad_api_base.rstrip('/')}/1.0/~{owner}/+archive/ubuntu/{ppa}"
    status, _, body = fetch_bytes(api_url, _http_opts(env, retries=1))
    if status != 200:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Launchpad API returned HTTP {status} for PPA '{owner}/{ppa}'.",
        )
    return _parse_launchpad_fingerprint(body, f"{owner}/{ppa}")


def _fetch_armored_key(url: str, env: RepoEnv) -> str:
    status, _, body = fetch_bytes(url, _http_opts(env, retries=3))
    if status != 200:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Key server returned HTTP {status} while fetching signing key.",
        )
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            "Fetched OpenPGP key is not valid ASCII-armored UTF-8 text.",
        ) from exc


def _sanitize_slug_part(part: str) -> str:
    return part.replace("+", "_plus_")


def _read_sources_text(sources_path: Path) -> str | None:
    if not sources_path.is_file():
        return None
    try:
        return sources_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _sources_belongs_to_ppa(sources_path: Path, slug: str) -> bool:
    text = _read_sources_text(sources_path)
    return text is not None and "URIs:" in text and f"/{slug}/ubuntu" in text


def _sources_belongs_to_other_ppa(sources_path: Path, slug: str) -> bool:
    text = _read_sources_text(sources_path)
    return text is not None and "URIs:" in text and f"/{slug}/ubuntu" not in text


def _path_present(path: Path) -> bool:
    return path.exists() or path.is_symlink()


def _resolve_ppa_stem_for_add(owner: str, ppa: str, env: RepoEnv) -> str:
    safe_owner = _sanitize_slug_part(owner)
    safe_ppa = _sanitize_slug_part(ppa)
    slug = f"{owner}/{ppa}"
    disambig = f"myapt-ppa-{safe_owner}_{safe_ppa}"
    if _sources_belongs_to_ppa(env.sources_dir / f"{disambig}.sources", slug):
        return disambig
    default = f"myapt-ppa-{safe_owner}-{safe_ppa}"
    if _sources_belongs_to_other_ppa(env.sources_dir / f"{default}.sources", slug):
        return disambig
    return default


def _resolve_ppa_stem_for_remove(owner: str, ppa: str, env: RepoEnv) -> str:
    safe_owner = _sanitize_slug_part(owner)
    safe_ppa = _sanitize_slug_part(ppa)
    disambig = f"myapt-ppa-{safe_owner}_{safe_ppa}"
    if _path_present(env.sources_dir / f"{disambig}.sources"):
        return disambig
    default = f"myapt-ppa-{safe_owner}-{safe_ppa}"
    default_path = env.sources_dir / f"{default}.sources"
    if _sources_belongs_to_other_ppa(default_path, f"{owner}/{ppa}"):
        return disambig
    return default


def _is_conflicting_ppa_entry(
    entry: Any,
    slug: str,
    keyring_path: Path,
) -> bool:
    if entry.managed_by_myapt or not entry.enabled:
        return False
    parsed = repo_to_ppa(entry)
    return bool(parsed and parsed.ppa == slug and entry.signed_by != str(keyring_path))


def _check_foreign_ppa_conflict(
    slug: str,
    keyring_path: Path,
    env: RepoEnv,
) -> None:
    for entry in collect_apt_sources(env.sources_list_path, env.sources_dir):
        if _is_conflicting_ppa_entry(entry, slug, keyring_path):
            raise MyAptError(
                ExitCode.USAGE_ERROR,
                f"Conflicting unmanaged PPA source already exists for '{slug}' in {entry.file}.",
                data={"ppa": slug, "conflicting_file": entry.file},
                hints=(
                    "Remove the conflicting source file first to avoid APT Signed-By conflicts.",
                ),
            )


def _resolve_ppa_env(config: MyAptConfig, env: RepoEnv | None) -> RepoEnv:
    active_env = RepoEnv() if env is None else env
    proxy_url = active_env.proxy_url or config.download.proxy.strip()
    if proxy_url and not active_env.proxy_url:
        return replace(active_env, proxy_url=proxy_url)
    return active_env


def add_ppa(
    request: PpaAddRequest,
    config: MyAptConfig,
    *,
    env: RepoEnv | None = None,
) -> dict[str, Any]:
    """Probe Release + zstd, verify OpenPGP v4 key, and write DEB822 PPA files."""
    active_env = _resolve_ppa_env(config, env)
    owner, ppa = validate_ppa_slug(request.slug)
    slug = f"{owner}/{ppa}"
    candidates, suite_source = _candidate_ppa_suites(request.suite, config, active_env)
    suite = _probe_ppa_suite(owner, ppa, candidates, active_env)
    _enforce_zstd_compatibility(suite, active_env)
    expected_fpr = _fetch_launchpad_fingerprint(owner, ppa, active_env)
    key_url = (
        f"{active_env.keyserver_base.rstrip('/')}"
        f"/pks/lookup?op=get&search=0x{expected_fpr}&exact=on"
    )
    armored_key = _fetch_armored_key(key_url, active_env)
    verified_fpr = verify_armored_key_fingerprint(armored_key, expected_fpr)
    stem = _resolve_ppa_stem_for_add(owner, ppa, active_env)
    keyring_path = active_env.keyrings_dir / f"{stem}.asc"
    sources_path = active_env.sources_dir / f"{stem}.sources"
    _check_foreign_ppa_conflict(slug, keyring_path, active_env)
    uri = f"{active_env.ppa_archive_base.rstrip('/')}/{slug}/ubuntu"
    deb822 = render_deb822(
        Deb822Spec(
            uri=uri, suite=suite, components=("main",), keyring_path=keyring_path
        )
    )
    if not request.dry_run:
        write_key_and_sources(keyring_path, armored_key, sources_path, deb822)
    return {
        "ppa": slug,
        "suite": suite,
        "suite_source": suite_source,
        "sources_file": str(sources_path),
        "keyring_file": str(keyring_path),
        "fingerprint": verified_fpr,
        "fingerprint_verified": True,
        "dry_run": request.dry_run,
    }


def _validate_components(components: tuple[str, ...]) -> None:
    if not components or not all(COMPONENT_RE.fullmatch(c) for c in components):
        raise MyAptError(ExitCode.USAGE_ERROR, "Invalid or empty --components list.")


def _validate_and_normalize_repo_uri(uri: str, env: RepoEnv) -> str:
    validate_url(
        uri,
        env.policy,
        resolver=env.resolver,
        skip_dns_for_proxy=bool(env.proxy_url),
    )
    parsed = urllib.parse.urlsplit(uri)
    if parsed.username is not None or parsed.password is not None:
        raise MyAptError(
            ExitCode.USAGE_ERROR,
            "Credentials in repository --uri are forbidden (0644 .sources file).",
            hints=(
                "Store repository credentials in /etc/apt/auth.conf.d/ (mode 0600).",
            ),
        )
    return urllib.parse.urlunsplit(parsed)


def _validate_repo_request(request: RepoAddRequest, env: RepoEnv) -> str:
    validate_repo_name(request.name)
    normalized_uri = _validate_and_normalize_repo_uri(request.uri, env)
    if not SUITE_RE.fullmatch(request.suite):
        raise MyAptError(ExitCode.USAGE_ERROR, f"Invalid suite: {request.suite!r}")
    _validate_components(request.components)
    if request.arch and not ARCH_RE.fullmatch(request.arch):
        raise MyAptError(
            ExitCode.USAGE_ERROR, f"Invalid architecture: {request.arch!r}"
        )
    return normalized_uri


def _resolve_repo_key(request: RepoAddRequest, env: RepoEnv) -> tuple[str, str]:
    has_url = bool(request.key_url)
    has_file = bool(request.key_file)
    if has_url == has_file:
        raise MyAptError(
            ExitCode.USAGE_ERROR,
            "Specify either (--key-url with --key-fingerprint) or --key-file.",
        )
    if request.key_url:
        if not request.key_fingerprint:
            raise MyAptError(
                ExitCode.USAGE_ERROR,
                "--key-fingerprint (40 hex chars) is mandatory with --key-url.",
            )
        armored = _fetch_armored_key(request.key_url, env)
        return armored, verify_armored_key_fingerprint(armored, request.key_fingerprint)
    armored = read_local_key_nofollow(Path(str(request.key_file)))
    if request.key_fingerprint:
        return armored, verify_armored_key_fingerprint(armored, request.key_fingerprint)
    return armored, extract_v4_fingerprint(armored)


def add_repo(
    request: RepoAddRequest,
    *,
    env: RepoEnv | None = None,
) -> dict[str, Any]:
    """Validate and install a signed third-party HTTPS repository in DEB822 format."""
    active_env = RepoEnv() if env is None else env
    normalized_uri = _validate_repo_request(request, active_env)
    armored_key, verified_fpr = _resolve_repo_key(request, active_env)
    keyring_path = active_env.keyrings_dir / f"myapt-repo-{request.name}.asc"
    sources_path = active_env.sources_dir / f"myapt-repo-{request.name}.sources"
    deb822 = render_deb822(
        Deb822Spec(
            uri=normalized_uri,
            suite=request.suite,
            components=request.components,
            keyring_path=keyring_path,
            arch=request.arch,
        )
    )
    if not request.dry_run:
        write_key_and_sources(keyring_path, armored_key, sources_path, deb822)
    return {
        "name": request.name,
        "uri": normalized_uri,
        "suite": request.suite,
        "components": list(request.components),
        "sources_file": str(sources_path),
        "keyring_file": str(keyring_path),
        "fingerprint": verified_fpr,
        "fingerprint_verified": bool(request.key_fingerprint),
        "dry_run": request.dry_run,
    }


def _safe_unlink(path: Path) -> None:
    try:
        path.unlink()
    except OSError as exc:
        raise MyAptError(
            ExitCode.GENERIC_ERROR,
            f"Failed removing managed APT file '{path}': {exc}",
        ) from exc


def _unlink_managed_pair(
    sources_path: Path,
    keyring_path: Path,
    *,
    keep_key: bool,
) -> bool:
    _safe_unlink(sources_path)
    if keep_key or not _path_present(keyring_path):
        return False
    _safe_unlink(keyring_path)
    return True


def _remove_managed_pair(
    prefix_stem: str,
    *,
    keep_key: bool,
    dry_run: bool,
    env: RepoEnv,
) -> dict[str, Any]:
    sources_path = env.sources_dir / f"{prefix_stem}.sources"
    keyring_path = env.keyrings_dir / f"{prefix_stem}.asc"
    if not _path_present(sources_path):
        raise MyAptError(
            ExitCode.PARTIAL_OR_MISSING,
            f"Managed source file not found: {sources_path}",
            hints=(
                "Only repositories created with the 'myapt-' prefix can be removed.",
            ),
        )
    key_removed = (
        (not keep_key and _path_present(keyring_path))
        if dry_run
        else _unlink_managed_pair(sources_path, keyring_path, keep_key=keep_key)
    )
    return {
        "sources_file": str(sources_path),
        "keyring_file": str(keyring_path),
        "key_removed": key_removed,
        "dry_run": dry_run,
    }


def remove_ppa(
    slug: str,
    *,
    keep_key: bool = False,
    dry_run: bool = False,
    env: RepoEnv | None = None,
) -> dict[str, Any]:
    """Remove a `myapt-ppa-*` managed Launchpad PPA (unlinks source and optional keyring)."""
    active_env = RepoEnv() if env is None else env
    owner, ppa = validate_ppa_slug(slug)
    stem = _resolve_ppa_stem_for_remove(owner, ppa, active_env)
    result = _remove_managed_pair(
        stem,
        keep_key=keep_key,
        dry_run=dry_run,
        env=active_env,
    )
    return {"ppa": f"{owner}/{ppa}", **result}


def remove_repo(
    name: str,
    *,
    keep_key: bool = False,
    dry_run: bool = False,
    env: RepoEnv | None = None,
) -> dict[str, Any]:
    """Remove a `myapt-repo-*` managed custom repository (unlinks source and optional keyring)."""
    active_env = RepoEnv() if env is None else env
    clean = validate_repo_name(name)
    result = _remove_managed_pair(
        f"myapt-repo-{clean}",
        keep_key=keep_key,
        dry_run=dry_run,
        env=active_env,
    )
    return {"name": clean, **result}
