# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Real offline APT/dpkg integration tests against a local .deb repository (--network none)."""

from __future__ import annotations

import hashlib
import http.server
import subprocess
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from myapt.apt_runner import RunnerEnv, default_subprocess_runner
from myapt.downloader import DownloadEnv
from myapt.errors import ExitCode, MyAptError
from myapt.models import (
    AptCommandSpec,
    InstallRequest,
    LoggingConfig,
    MyAptConfig,
    RemoveRequest,
)
from myapt.ops import OpsEnv, op_install, op_remove, op_update
from myapt.planner import PlanRequest, simulate_plan


def _build_real_deb(
    work_dir: Path,
    *,
    name: str,
    version: str,
    depends: str = "",
    recommends: str = "",
    conflicts: str = "",
    postinst: str = "",
) -> Path:
    pkg_root = work_dir / f"{name}_{version}"
    debian_dir = pkg_root / "DEBIAN"
    data_dir = pkg_root / "usr" / "share" / "myapt-demo"
    debian_dir.mkdir(parents=True, exist_ok=True)
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / f"{name}.txt").write_text(f"{name}={version}\n", encoding="utf-8")
    control_lines = [
        f"Package: {name}",
        f"Version: {version}",
        "Section: misc",
        "Priority: optional",
        "Architecture: all",
        "Maintainer: Test Maintainer <test@example.com>",
        f"Description: Real offline test package {name}",
    ]
    if depends:
        control_lines.append(f"Depends: {depends}")
    if recommends:
        control_lines.append(f"Recommends: {recommends}")
    if conflicts:
        control_lines.append(f"Conflicts: {conflicts}")
    (debian_dir / "control").write_text(
        "\n".join(control_lines) + "\n", encoding="utf-8"
    )
    if postinst:
        script = debian_dir / "postinst"
        script.write_text(postinst, encoding="utf-8")
        script.chmod(0o755)
    deb_path = work_dir / f"{name}_{version}_all.deb"
    proc = subprocess.run(
        ["dpkg-deb", "--root-owner-group", "--build", str(pkg_root), str(deb_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"dpkg-deb failed: {proc.stderr}"
    return deb_path


def _generate_repo_metadata(repo_dir: Path, debs: list[Path]) -> None:
    stanzas: list[str] = []
    for deb in debs:
        blob = deb.read_bytes()
        ctrl = subprocess.run(
            ["dpkg-deb", "-f", str(deb)],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        stanzas.append(
            "\n".join(
                [
                    ctrl,
                    f"Filename: pool/{deb.name}",
                    f"Size: {len(blob)}",
                    f"MD5sum: {hashlib.md5(blob, usedforsecurity=False).hexdigest()}",
                    f"SHA256: {hashlib.sha256(blob).hexdigest()}",
                    f"SHA512: {hashlib.sha512(blob).hexdigest()}",
                ]
            )
        )
    packages_bytes = ("\n\n".join(stanzas) + "\n\n").encode("utf-8")
    (repo_dir / "Packages").write_bytes(packages_bytes)
    release_text = (
        "Origin: myapt-offline-test\n"
        "Label: myapt-offline-test\n"
        "Suite: stable\n"
        "Codename: stable\n"
        "Architectures: all amd64\n"
        "MD5Sum:\n"
        f" {hashlib.md5(packages_bytes, usedforsecurity=False).hexdigest()} {len(packages_bytes)} Packages\n"
        "SHA256:\n"
        f" {hashlib.sha256(packages_bytes).hexdigest()} {len(packages_bytes)} Packages\n"
    )
    (repo_dir / "Release").write_text(release_text, encoding="utf-8")


class _RepoServer(http.server.ThreadingHTTPServer):
    repo_root: Path
    required_auth: str | None
    auth_ok_hits: int


class _RepoHandler(http.server.BaseHTTPRequestHandler):
    server: _RepoServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: object) -> None:
        _ = (format, args)

    def _target(self) -> Path | None:
        rel = self.path.split("?", 1)[0].lstrip("/")
        if not rel or ".." in rel:
            return None
        path = (self.server.repo_root / rel).resolve()
        return path if path.is_file() else None

    def _check_auth(self) -> bool:
        expected = self.server.required_auth
        if expected is None:
            return True
        if self.headers.get("Authorization") != expected:
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="myapt-test"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return False
        self.server.auth_ok_hits += 1
        return True

    def do_HEAD(self) -> None:
        if not self._check_auth():
            return
        target = self._target()
        if target is None:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(target.stat().st_size))
        self.send_header("Accept-Ranges", "bytes")
        self.end_headers()

    def do_GET(self) -> None:
        if not self._check_auth():
            return
        target = self._target()
        if target is None:
            self.send_response(404)
            self.end_headers()
            return
        data = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Accept-Ranges", "bytes")
        self.end_headers()
        self.wfile.write(data)


@contextmanager
def _serve_apt_repo(repo_root: Path) -> Iterator[str]:
    server = _RepoServer(("127.0.0.1", 0), _RepoHandler)
    server.repo_root = repo_root
    server.required_auth = None
    server.auth_ok_hits = 0
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


@contextmanager
def _serve_auth_apt_repo(
    repo_root: Path,
    required_auth: str,
) -> Iterator[tuple[str, _RepoServer]]:
    server = _RepoServer(("127.0.0.1", 0), _RepoHandler)
    server.repo_root = repo_root
    server.required_auth = required_auth
    server.auth_ok_hits = 0
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", server
    finally:
        server.shutdown()
        server.server_close()


def _create_isolated_apt_env(
    tmp_path: Path,
    repo_url: str,
    *,
    chrootless: bool = False,
    auth_conf_dir: Path | None = None,
) -> tuple[OpsEnv, Path, MyAptConfig]:
    rootfs = tmp_path / "rootfs"
    dpkg_dir = rootfs / "var" / "lib" / "dpkg"
    for sub in ("info", "updates", "triggers"):
        (dpkg_dir / sub).mkdir(parents=True, exist_ok=True)
    (dpkg_dir / "status").write_text("", encoding="utf-8")

    state_dir = tmp_path / "apt-state"
    (state_dir / "lists" / "partial").mkdir(parents=True, exist_ok=True)
    cache_dir = tmp_path / "apt-cache"
    (cache_dir / "archives" / "partial").mkdir(parents=True, exist_ok=True)
    etc_dir = tmp_path / "apt-etc"
    (etc_dir / "sources.list.d").mkdir(parents=True, exist_ok=True)
    (etc_dir / "preferences.d").mkdir(parents=True, exist_ok=True)
    sources_list = etc_dir / "sources.list"
    sources_list.write_text(f"deb [trusted=yes] {repo_url} ./\n", encoding="utf-8")
    log_dir = tmp_path / "logs"

    extra_apt = [
        "-o",
        f"Dir::State={state_dir}",
        "-o",
        f"Dir::State::status={dpkg_dir / 'status'}",
        "-o",
        f"Dir::Cache={cache_dir}",
        "-o",
        f"Dir::Etc={etc_dir}",
        "-o",
        f"Dir::Etc::sourcelist={sources_list}",
        "-o",
        f"Dir::Etc::sourceparts={etc_dir / 'sources.list.d'}",
        "-o",
        "APT::Sandbox::User=root",
        "-o",
        "Acquire::AllowInsecureRepositories=true",
        "-o",
        "APT::Get::AllowUnauthenticated=true",
        "-o",
        f"Dir::Log={log_dir}",
        "-o",
        f"Dpkg::Options::=--root={rootfs}",
        "-o",
        f"Dpkg::Options::=--admindir={dpkg_dir}",
        "-o",
        "Dpkg::Options::=--force-not-root",
        "-o",
        f"Dpkg::Options::=--log={tmp_path / 'dpkg.log'}",
    ]
    extra_dpkg = [
        f"--root={rootfs}",
        f"--admindir={dpkg_dir}",
        "--force-not-root",
        f"--log={tmp_path / 'dpkg.log'}",
    ]
    if chrootless:
        extra_apt.extend(["-o", "Dpkg::Options::=--force-script-chrootless"])
        extra_dpkg.append("--force-script-chrootless")
    cfg = MyAptConfig(logging=LoggingConfig(dir=str(log_dir)))
    resolved_auth_dir = (
        tmp_path / "no-auth.d" if auth_conf_dir is None else auth_conf_dir
    )
    if auth_conf_dir is not None:
        extra_apt.extend(
            [
                "-o",
                f"Dir::Etc::netrc={tmp_path / 'no-auth'}",
                "-o",
                f"Dir::Etc::netrcparts={auth_conf_dir}",
            ]
        )
    ops_env = OpsEnv(
        runner_env=RunnerEnv(
            which=lambda _c: None,
            reboot_required_path=tmp_path / "reboot-required",
            log_dir_override=log_dir,
        ),
        download_env=DownloadEnv(
            cache_dir=cache_dir / "archives",
            auth_conf_file=tmp_path / "no-auth",
            auth_conf_dir=resolved_auth_dir,
            apt_conf_file=tmp_path / "no-apt",
            apt_conf_dir=tmp_path / "no-apt.d",
            allow_loopback=True,
            sleep_fn=lambda _s: None,
        ),
        extra_apt_args=tuple(extra_apt),
        extra_dpkg_args=tuple(extra_dpkg),
    )
    return ops_env, rootfs, cfg


@pytest.mark.integration
def test_req006_req008_req013_req014_real_offline_apt_install_clean_remove(
    tmp_path: Path,
) -> None:
    """REQ-006/008/013/014: Unmocked offline APT update -> plan -> parallel stdlib fetch -> dpkg install -> clean -> remove."""
    repo_dir = tmp_path / "repo"
    pool_dir = repo_dir / "pool"
    pool_dir.mkdir(parents=True)
    build_dir = tmp_path / "build"
    deb_lib = _build_real_deb(build_dir, name="myapt-demo-lib", version="1.0.0")
    deb_app = _build_real_deb(
        build_dir,
        name="myapt-demo-app",
        version="1.0.0",
        depends="myapt-demo-lib (>= 1.0.0)",
    )
    for deb in (deb_lib, deb_app):
        (pool_dir / deb.name).write_bytes(deb.read_bytes())
    _generate_repo_metadata(repo_dir, [deb_lib, deb_app])

    with _serve_apt_repo(repo_dir) as repo_url:
        ops_env, rootfs, cfg = _create_isolated_apt_env(tmp_path / "sys", repo_url)

        # 1. Real apt-get update against offline local HTTP repo
        upd = op_update(cfg, env=ops_env)
        assert upd["updated"] is True
        assert Path(upd["log_path"]).is_file()

        # 2. Real read-only plan (0 disk writes in rootfs)
        def _extra_sim_runner(
            spec: AptCommandSpec,
        ) -> subprocess.CompletedProcess[str]:
            patched = type(spec)(
                args=(spec.args[0], *ops_env.extra_apt_args, *spec.args[1:]),
                timeout_sec=spec.timeout_sec,
                env=spec.env,
            )
            return ops_env.runner_env.runner(patched)

        plan = simulate_plan(
            PlanRequest("install", ("myapt-demo-app",)),
            cfg,
            runner=_extra_sim_runner,
        )
        assert set(plan.to_install) == {"myapt-demo-lib", "myapt-demo-app"}
        assert not (
            rootfs / "usr" / "share" / "myapt-demo" / "myapt-demo-app.txt"
        ).exists()

        # 3. Real parallel stdlib download + SHA-256 + same-FS staging + --no-download dpkg install + --clean
        inst = op_install(
            InstallRequest(("myapt-demo-app",), update=True, clean=True),
            cfg,
            env=ops_env,
        )
        assert inst["installed"] == 2
        assert inst["download_engine"] == "stdlib"
        assert inst["download_bytes"] == deb_lib.stat().st_size + deb_app.stat().st_size
        assert inst["freed_bytes"] == deb_lib.stat().st_size + deb_app.stat().st_size
        assert inst["services_to_restart"] == []
        assert (
            rootfs / "usr" / "share" / "myapt-demo" / "myapt-demo-app.txt"
        ).read_text(encoding="utf-8") == "myapt-demo-app=1.0.0\n"
        assert (rootfs / "usr" / "share" / "myapt-demo" / "myapt-demo-lib.txt").exists()
        assert not list(ops_env.download_env.cache_dir.glob(".myapt-staging-*"))
        assert (Path(inst["log_path"]).stat().st_mode & 0o777) == 0o640

        # 4. Real dpkg purge removes the installed artifact cleanly
        rm = op_remove(RemoveRequest(("myapt-demo-app",), purge=True), cfg, env=ops_env)
        assert rm["removed"] == 1
        assert rm["purged"] is True
        assert not (
            rootfs / "usr" / "share" / "myapt-demo" / "myapt-demo-app.txt"
        ).exists()


@pytest.mark.integration
def test_req008_real_offline_apt_sha256_corruption_blocks_dpkg(tmp_path: Path) -> None:
    """REQ-008: Tampered .deb on real APT mirror aborts with exit 4 before dpkg runs."""
    repo_dir = tmp_path / "repo"
    pool_dir = repo_dir / "pool"
    pool_dir.mkdir(parents=True)
    deb = _build_real_deb(tmp_path / "build", name="myapt-tampered", version="1.0.0")
    (pool_dir / deb.name).write_bytes(deb.read_bytes())
    _generate_repo_metadata(repo_dir, [deb])
    raw = bytearray((pool_dir / deb.name).read_bytes())
    raw[-1] ^= 0xFF
    (pool_dir / deb.name).write_bytes(bytes(raw))

    with _serve_apt_repo(repo_dir) as repo_url:
        ops_env, rootfs, cfg = _create_isolated_apt_env(tmp_path / "sys", repo_url)
        op_update(cfg, env=ops_env)
        with pytest.raises(MyAptError) as exc:
            op_install(InstallRequest(("myapt-tampered",)), cfg, env=ops_env)
        assert exc.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
        assert not (ops_env.download_env.cache_dir / deb.name).exists()
        assert not list(ops_env.download_env.cache_dir.glob(".myapt-staging-*"))
        assert not (
            rootfs / "usr" / "share" / "myapt-demo" / "myapt-tampered.txt"
        ).exists()


@pytest.mark.integration
def test_req006_real_offline_apt_native_fallback_via_auth_conf(
    tmp_path: Path,
) -> None:
    """REQ-006: Real HTTP 401 Basic Auth + Dir::Etc::netrcparts proves end-to-end auth.conf.d fallback."""
    import base64

    repo_dir = tmp_path / "repo"
    pool_dir = repo_dir / "pool"
    pool_dir.mkdir(parents=True)
    deb = _build_real_deb(tmp_path / "build", name="myapt-native-demo", version="1.0.0")
    (pool_dir / deb.name).write_bytes(deb.read_bytes())
    _generate_repo_metadata(repo_dir, [deb])

    auth_dir = tmp_path / "auth.conf.d"
    auth_dir.mkdir()
    secret_pw = "demo-auth-secret-pass"
    expected_auth = "Basic " + base64.b64encode(f"demo:{secret_pw}".encode()).decode(
        "ascii"
    )

    recorded: list[tuple[str, ...]] = []

    def _recording_runner(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        recorded.append(spec.args)
        return default_subprocess_runner(spec)

    with _serve_auth_apt_repo(repo_dir, expected_auth) as (repo_url, srv):
        auth_file = auth_dir / "10-local.conf"
        auth_file.write_text(
            f"machine http://127.0.0.1:{srv.server_port} login demo password {secret_pw}\n",
            encoding="utf-8",
        )
        auth_file.chmod(0o600)
        base_env, rootfs, cfg = _create_isolated_apt_env(
            tmp_path / "sys", repo_url, auth_conf_dir=auth_dir
        )
        ops_env = OpsEnv(
            runner_env=RunnerEnv(
                runner=_recording_runner,
                which=base_env.runner_env.which,
                reboot_required_path=base_env.runner_env.reboot_required_path,
                log_dir_override=base_env.runner_env.log_dir_override,
            ),
            download_env=base_env.download_env,
            extra_apt_args=base_env.extra_apt_args,
            extra_dpkg_args=base_env.extra_dpkg_args,
        )
        op_update(cfg, env=ops_env)
        inst = op_install(InstallRequest(("myapt-native-demo",)), cfg, env=ops_env)
        assert inst["installed"] == 1
        assert inst["download_engine"] == "apt-native"
        assert inst["download_bytes"] > 0
        assert srv.auth_ok_hits >= 2
        assert (
            rootfs / "usr" / "share" / "myapt-demo" / "myapt-native-demo.txt"
        ).read_text(encoding="utf-8") == "myapt-native-demo=1.0.0\n"
        install_cmd = recorded[-1]
        assert "-y" in install_cmd
        assert "--no-download" not in install_cmd
        assert install_cmd[-3:] == ("install", "--", "myapt-native-demo")
        assert secret_pw not in Path(inst["log_path"]).read_text(encoding="utf-8")
        assert not list(ops_env.download_env.cache_dir.glob(".myapt-staging-*"))


@pytest.mark.integration
def test_req014_real_offline_apt_failing_postinst_fail_verbose(
    tmp_path: Path,
) -> None:
    """REQ-014: Real failing .deb postinst returns Fail-Verbose diagnostics, 0640 log_path, and hints."""
    repo_dir = tmp_path / "repo"
    pool_dir = repo_dir / "pool"
    pool_dir.mkdir(parents=True)
    deb = _build_real_deb(
        tmp_path / "build",
        name="myapt-bad-postinst",
        version="1.0.0",
        postinst="#!/bin/sh\necho 'simulated postinst error code 42' >&2\nexit 1\n",
    )
    (pool_dir / deb.name).write_bytes(deb.read_bytes())
    _generate_repo_metadata(repo_dir, [deb])

    with _serve_apt_repo(repo_dir) as repo_url:
        ops_env, _rootfs, cfg = _create_isolated_apt_env(
            tmp_path / "sys", repo_url, chrootless=True
        )
        op_update(cfg, env=ops_env)
        with pytest.raises(MyAptError) as exc:
            op_install(InstallRequest(("myapt-bad-postinst",)), cfg, env=ops_env)
        assert exc.value.exit_code == ExitCode.GENERIC_ERROR
        assert exc.value.data["stage"] == "dpkg"
        log_path = Path(exc.value.data["log_path"])
        assert log_path.is_file()
        assert (log_path.stat().st_mode & 0o777) == 0o640
        assert "simulated postinst error code 42" in log_path.read_text(
            encoding="utf-8"
        )
        err_blob = " ".join(
            [exc.value.message, *exc.value.data.get("errors_extra", [])]
        ).lower()
        assert "post-installation" in err_blob or "dpkg: error" in err_blob
        hints_blob = " ".join(exc.value.hints)
        assert "myapt fix" in hints_blob
        assert str(log_path) in hints_blob


@pytest.mark.integration
def test_req014_req017_real_offline_conflicts_guardrail_download_only_and_no_recommends(
    tmp_path: Path,
) -> None:
    """REQ-014 / REQ-017: Unmocked Conflicts: removal block, --allow-removals, --download-only, --no-recommends."""
    from myapt.models import SafetyConfig

    repo_dir = tmp_path / "repo"
    pool_dir = repo_dir / "pool"
    pool_dir.mkdir(parents=True)
    build_dir = tmp_path / "build"
    deb_opt = _build_real_deb(build_dir, name="myapt-opt-rec", version="1.0.0")
    deb_old = _build_real_deb(
        build_dir,
        name="myapt-old-svc",
        version="1.0.0",
        recommends="myapt-opt-rec",
    )
    deb_new = _build_real_deb(
        build_dir,
        name="myapt-new-svc",
        version="1.0.0",
        conflicts="myapt-old-svc",
    )
    for deb in (deb_opt, deb_old, deb_new):
        (pool_dir / deb.name).write_bytes(deb.read_bytes())
    _generate_repo_metadata(repo_dir, [deb_opt, deb_old, deb_new])

    with _serve_apt_repo(repo_dir) as repo_url:
        ops_env, rootfs, base_cfg = _create_isolated_apt_env(tmp_path / "sys", repo_url)
        cfg = MyAptConfig(
            logging=base_cfg.logging,
            safety=SafetyConfig(protected_packages=("myapt-old-svc",)),
        )
        op_update(cfg, env=ops_env)

        # 1. --download-only caches deb without installing into rootfs
        dl_only = op_install(
            InstallRequest(("myapt-old-svc",), download_only=True, no_recommends=True),
            cfg,
            env=ops_env,
        )
        assert dl_only["download_only"] is True
        assert dl_only["log_path"] == ""
        assert (ops_env.download_env.cache_dir / deb_old.name).is_file()
        assert not (
            rootfs / "usr" / "share" / "myapt-demo" / "myapt-old-svc.txt"
        ).exists()

        # 2. --no-recommends installs myapt-old-svc WITHOUT myapt-opt-rec
        inst_old = op_install(
            InstallRequest(("myapt-old-svc",), no_recommends=True), cfg, env=ops_env
        )
        assert inst_old["installed"] == 1
        assert (rootfs / "usr" / "share" / "myapt-demo" / "myapt-old-svc.txt").exists()
        assert not (
            rootfs / "usr" / "share" / "myapt-demo" / "myapt-opt-rec.txt"
        ).exists()

        # 3. Installing conflicting package triggers REAL REQ-017 protected/removal exit 6 before dpkg
        with pytest.raises(MyAptError) as exc_prot:
            op_install(InstallRequest(("myapt-new-svc",)), cfg, env=ops_env)
        assert exc_prot.value.exit_code == ExitCode.GUARDRAIL_BLOCKED
        assert exc_prot.value.data["guardrail"] == "protected_packages"

        with pytest.raises(MyAptError) as exc_rem:
            op_install(
                InstallRequest(("myapt-new-svc",), allow_protected=True),
                cfg,
                env=ops_env,
            )
        assert exc_rem.value.exit_code == ExitCode.GUARDRAIL_BLOCKED
        assert exc_rem.value.data["guardrail"] == "unexpected_removals"
        assert "myapt-old-svc" in exc_rem.value.data["to_remove"]

        # 4. Explicit --allow-removals + --allow-protected allows conflicting swap cleanly
        swapped = op_install(
            InstallRequest(
                ("myapt-new-svc",), allow_removals=True, allow_protected=True
            ),
            cfg,
            env=ops_env,
        )
        assert swapped["installed"] == 1
        assert swapped["removed"] == 1
        assert (rootfs / "usr" / "share" / "myapt-demo" / "myapt-new-svc.txt").exists()
        assert not (
            rootfs / "usr" / "share" / "myapt-demo" / "myapt-old-svc.txt"
        ).exists()
