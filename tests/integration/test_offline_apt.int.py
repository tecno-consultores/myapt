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

from myapt.apt_runner import RunnerEnv
from myapt.downloader import DownloadEnv
from myapt.models import InstallRequest, LoggingConfig, MyAptConfig, RemoveRequest
from myapt.ops import OpsEnv, op_install, op_remove, op_update
from myapt.planner import PlanRequest, simulate_plan


def _build_real_deb(
    work_dir: Path,
    *,
    name: str,
    version: str,
    depends: str = "",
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
    (debian_dir / "control").write_text(
        "\n".join(control_lines) + "\n", encoding="utf-8"
    )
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


class _RepoHandler(http.server.BaseHTTPRequestHandler):
    server: _RepoServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: object) -> None:
        _ = (format, args)

    def _target(self) -> Path | None:
        rel = self.path.lstrip("/")
        if not rel or ".." in rel:
            return None
        path = (self.server.repo_root / rel).resolve()
        return path if path.is_file() else None

    def do_HEAD(self) -> None:
        target = self._target()
        if target is None:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(target.stat().st_size))
        self.send_header("Accept-Ranges", "bytes")
        self.end_headers()

    def _serve_range(self, data: bytes, rng: str) -> None:
        start_s, end_s = rng[6:].split("-", 1)
        start, end = int(start_s), int(end_s)
        chunk = data[start : end + 1]
        self.send_response(206)
        self.send_header("Content-Length", str(len(chunk)))
        self.send_header("Content-Range", f"bytes {start}-{end}/{len(data)}")
        self.end_headers()
        self.wfile.write(chunk)

    def do_GET(self) -> None:
        target = self._target()
        if target is None:
            self.send_response(404)
            self.end_headers()
            return
        data = target.read_bytes()
        rng = self.headers.get("Range")
        if rng and rng.startswith("bytes="):
            self._serve_range(data, rng)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Accept-Ranges", "bytes")
        self.end_headers()
        self.wfile.write(data)


@contextmanager
def _serve_apt_repo(repo_root: Path) -> Iterator[str]:
    server = _RepoServer(("127.0.0.1", 0), _RepoHandler)
    server.repo_root = repo_root
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


def _create_isolated_apt_env(
    tmp_path: Path,
    repo_url: str,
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

    extra_apt = (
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
    )
    extra_dpkg = (
        f"--root={rootfs}",
        f"--admindir={dpkg_dir}",
        "--force-not-root",
        f"--log={tmp_path / 'dpkg.log'}",
    )
    cfg = MyAptConfig(logging=LoggingConfig(dir=str(log_dir)))
    ops_env = OpsEnv(
        runner_env=RunnerEnv(
            which=lambda _c: None,
            reboot_required_path=tmp_path / "reboot-required",
            log_dir_override=log_dir,
        ),
        download_env=DownloadEnv(
            cache_dir=cache_dir / "archives",
            auth_conf_file=tmp_path / "no-auth",
            auth_conf_dir=tmp_path / "no-auth.d",
            apt_conf_file=tmp_path / "no-apt",
            apt_conf_dir=tmp_path / "no-apt.d",
            allow_loopback=True,
            sleep_fn=lambda _s: None,
        ),
        extra_apt_args=extra_apt,
        extra_dpkg_args=extra_dpkg,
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
        def _extra_sim_runner(spec):  # type: ignore[no-untyped-def]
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
    from myapt.errors import ExitCode, MyAptError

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
