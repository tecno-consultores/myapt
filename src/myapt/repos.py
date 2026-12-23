# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Native DEB822 Launchpad PPA and signed HTTPS repository manager (zero gnupg/add-apt-repository)."""

from __future__ import annotations

import errno
import json
import os
import re
import ssl
import subprocess  # nosec B404
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from myapt._http_fetch import HttpRequestOptions, fetch_bytes
from myapt._sysinfo import SysRunner, probe_dpkg_zstd, read_os_release
from myapt.errors import ExitCode, MyAptError
from myapt.models import AptCommandSpec, MyAptConfig, PpaAddRequest, RepoAddRequest
from myapt.net_guard import GLOBAL_HTTPS_POLICY, DnsResolver, NetPolicy, validate_url
from myapt.openpgp import (
    extract_v4_fingerprint,
    normalize_fingerprint,
    verify_armored_key_fingerprint,
)
from myapt.planner import build_noninteractive_env

PPA_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]*/[a-z0-9][a-z0-9+.-]*\Z")
REPO_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}\Z")
SUITE_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,62}\Z")
COMPONENT_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}\Z")
ARCH_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}\Z")

LAUNCHPAD_API_BASE = "https://api.launchpad.net"
PPA_ARCHIVE_BASE = "https://ppa.launchpadcontent.net"
KEYSERVER_BASE = "https://keyserver.ubuntu.com"


def _default_sys_runner(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603  # nosec B603
        list(spec.args),
        capture_output=True,
        text=True,
        timeout=spec.timeout_sec,
        env=spec.env,
        check=False,
    )


@dataclass(frozen=True)
class RepoEnv:
    """Injectable OS, filesystem, and upstream endpoints for hermetic testing."""

    os_release_path: Path = Path("/etc/os-release")
    sources_dir: Path = Path("/etc/apt/sources.list.d")
    keyrings_dir: Path = Path("/etc/apt/keyrings")
    policy: NetPolicy = GLOBAL_HTTPS_POLICY
    launchpad_api_base: str = LAUNCHPAD_API_BASE
    ppa_archive_base: str = PPA_ARCHIVE_BASE
    keyserver_base: str = KEYSERVER_BASE
    resolver: DnsResolver | None = None
    ssl_context: ssl.SSLContext | None = None
    runner: SysRunner = _default_sys_runner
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
        resolver=env.resolver,
        ssl_context=env.ssl_context,
        sleep_fn=env.sleep_fn,
    )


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
    distro, codename = read_os_release(env.os_release_path)
    if distro == "ubuntu" and SUITE_RE.fullmatch(codename):
        return [codename], "ubuntu_autodetect"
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
    tried = ", ".join(candidates)
    raise MyAptError(
        ExitCode.USAGE_ERROR,
        f"PPA '{owner}/{ppa}' has no published Release for suite(s): {tried}.",
        data={"ppa": f"{owner}/{ppa}", "tried_suites": candidates},
        hints=("Specify a published Ubuntu suite via --suite <codename>.",),
    )


def _enforce_zstd_compatibility(suite: str, env: RepoEnv) -> None:
    if suite == "focal":
        return
    if not probe_dpkg_zstd(env.runner, build_noninteractive_env()):
        raise MyAptError(
            ExitCode.USAGE_ERROR,
            f"Suite '{suite}' requires dpkg zstd compression support, which is unavailable on this host.",
            data={"suite": suite, "dpkg_zstd_supported": False},
            hints=("Pass --suite focal or upgrade dpkg to >= 1.21.18.",),
        )


def _fetch_launchpad_fingerprint(owner: str, ppa: str, env: RepoEnv) -> str:
    api_url = f"{env.launchpad_api_base.rstrip('/')}/1.0/~{owner}/+archive/ubuntu/{ppa}"
    status, _, body = fetch_bytes(api_url, _http_opts(env, retries=1))
    if status != 200:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Launchpad API returned HTTP {status} for PPA '{owner}/{ppa}'.",
        )
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Invalid JSON from Launchpad API for PPA '{owner}/{ppa}'.",
        ) from exc
    raw_fpr = str(payload.get("signing_key_fingerprint") or "")
    if not raw_fpr:
        raise MyAptError(
            ExitCode.NETWORK_INTEGRITY_ERROR,
            f"Launchpad API response missing signing_key_fingerprint for '{owner}/{ppa}'.",
        )
    return normalize_fingerprint(raw_fpr)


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


@dataclass(frozen=True)
class _Deb822Spec:
    uri: str
    suite: str
    components: tuple[str, ...]
    keyring_path: Path
    arch: str | None = None


def _render_deb822(spec: _Deb822Spec) -> str:
    lines = [
        "Types: deb",
        f"URIs: {spec.uri}",
        f"Suites: {spec.suite}",
        f"Components: {' '.join(spec.components)}",
    ]
    if spec.arch:
        lines.append(f"Architectures: {spec.arch}")
    lines.append(f"Signed-By: {spec.keyring_path}")
    return "\n".join(lines) + "\n"


def _atomic_write_0644(target: Path, content: str) -> None:
    if target.is_symlink():
        raise MyAptError(
            ExitCode.USAGE_ERROR, f"Refusing to overwrite symlink path: {target}"
        )
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".myapt-apt-", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, target)
    except OSError as exc:
        tmp_path.unlink(missing_ok=True)
        raise MyAptError(
            ExitCode.GENERIC_ERROR, f"Failed writing '{target}': {exc}"
        ) from exc


def _write_key_and_sources(
    keyring_path: Path,
    armored_key: str,
    sources_path: Path,
    deb822_text: str,
) -> None:
    _atomic_write_0644(keyring_path, armored_key.strip() + "\n")
    try:
        _atomic_write_0644(sources_path, deb822_text)
    except MyAptError:
        keyring_path.unlink(missing_ok=True)
        raise


def add_ppa(
    request: PpaAddRequest,
    config: MyAptConfig,
    *,
    env: RepoEnv | None = None,
) -> dict[str, Any]:
    """Probe Release + zstd, verify OpenPGP v4 key, and write DEB822 PPA files."""
    active_env = RepoEnv() if env is None else env
    owner, ppa = validate_ppa_slug(request.slug)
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
    keyring_path = active_env.keyrings_dir / f"myapt-ppa-{owner}-{ppa}.asc"
    sources_path = active_env.sources_dir / f"myapt-ppa-{owner}-{ppa}.sources"
    uri = f"{active_env.ppa_archive_base.rstrip('/')}/{owner}/{ppa}/ubuntu"
    deb822 = _render_deb822(
        _Deb822Spec(
            uri=uri, suite=suite, components=("main",), keyring_path=keyring_path
        )
    )
    if not request.dry_run:
        _write_key_and_sources(keyring_path, armored_key, sources_path, deb822)
    return {
        "ppa": f"{owner}/{ppa}",
        "suite": suite,
        "suite_source": suite_source,
        "sources_file": str(sources_path),
        "keyring_file": str(keyring_path),
        "fingerprint": verified_fpr,
        "fingerprint_verified": True,
        "dry_run": request.dry_run,
    }


def _read_local_key_nofollow(key_file: Path) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(key_file, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise MyAptError(
                ExitCode.USAGE_ERROR, f"Refusing symlink key file: {key_file}"
            ) from exc
        raise MyAptError(
            ExitCode.USAGE_ERROR, f"Unable to open key file '{key_file}': {exc}"
        ) from exc
    with os.fdopen(fd, "rb") as handle:
        try:
            return handle.read().decode("utf-8")
        except UnicodeDecodeError as exc:
            raise MyAptError(
                ExitCode.NETWORK_INTEGRITY_ERROR,
                f"Key file is not ASCII-armored UTF-8 text: {key_file}",
            ) from exc


def _validate_components(components: tuple[str, ...]) -> None:
    if not components or not all(COMPONENT_RE.fullmatch(c) for c in components):
        raise MyAptError(ExitCode.USAGE_ERROR, "Invalid or empty --components list.")


def _validate_repo_request(request: RepoAddRequest, env: RepoEnv) -> None:
    validate_repo_name(request.name)
    validate_url(request.uri, env.policy, resolver=env.resolver)
    if not SUITE_RE.fullmatch(request.suite):
        raise MyAptError(ExitCode.USAGE_ERROR, f"Invalid suite: {request.suite!r}")
    _validate_components(request.components)
    if request.arch and not ARCH_RE.fullmatch(request.arch):
        raise MyAptError(
            ExitCode.USAGE_ERROR, f"Invalid architecture: {request.arch!r}"
        )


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
    armored = _read_local_key_nofollow(Path(str(request.key_file)))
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
    _validate_repo_request(request, active_env)
    armored_key, verified_fpr = _resolve_repo_key(request, active_env)
    keyring_path = active_env.keyrings_dir / f"myapt-repo-{request.name}.asc"
    sources_path = active_env.sources_dir / f"myapt-repo-{request.name}.sources"
    deb822 = _render_deb822(
        _Deb822Spec(
            uri=request.uri,
            suite=request.suite,
            components=request.components,
            keyring_path=keyring_path,
            arch=request.arch,
        )
    )
    if not request.dry_run:
        _write_key_and_sources(keyring_path, armored_key, sources_path, deb822)
    return {
        "name": request.name,
        "uri": request.uri,
        "suite": request.suite,
        "components": list(request.components),
        "sources_file": str(sources_path),
        "keyring_file": str(keyring_path),
        "fingerprint": verified_fpr,
        "fingerprint_verified": True,
        "dry_run": request.dry_run,
    }


def _unlink_managed_pair(
    sources_path: Path,
    keyring_path: Path,
    *,
    keep_key: bool,
) -> bool:
    sources_path.unlink()
    if keep_key or not keyring_path.exists():
        return False
    keyring_path.unlink()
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
    if not sources_path.exists():
        raise MyAptError(
            ExitCode.PARTIAL_OR_MISSING,
            f"Managed source file not found: {sources_path}",
            hints=(
                "Only repositories created with the 'myapt-' prefix can be removed.",
            ),
        )
    key_removed = (
        not keep_key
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
    """Remove a `myapt-ppa-*` managed Launchpad PPA atomically."""
    active_env = RepoEnv() if env is None else env
    owner, ppa = validate_ppa_slug(slug)
    result = _remove_managed_pair(
        f"myapt-ppa-{owner}-{ppa}",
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
    """Remove a `myapt-repo-*` managed custom repository atomically."""
    active_env = RepoEnv() if env is None else env
    clean = validate_repo_name(name)
    result = _remove_managed_pair(
        f"myapt-repo-{clean}",
        keep_key=keep_key,
        dry_run=dry_run,
        env=active_env,
    )
    return {"name": clean, **result}
