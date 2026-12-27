# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Real-world unmocked offline E2E integration tests (signed APT, Range>=2MiB, TLS, fcntl locks, proxy, CLI, .deb)."""

from __future__ import annotations

import fcntl
import hashlib
import http.server
import json
import os
import shutil
import ssl
import subprocess
import sys
import threading
import time
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from myapt.apt_runner import RunnerEnv
from myapt.downloader import DownloadEnv, fetch_all
from myapt.errors import ExitCode, MyAptError
from myapt.locks import inspect_active_locks
from myapt.models import (
    AutoremoveRequest,
    DownloadConfig,
    DownloadItem,
    FixRequest,
    InstallRequest,
    LoggingConfig,
    MyAptConfig,
    RepoAddRequest,
    UpgradeRequest,
)
from myapt.net_guard import NetPolicy
from myapt.ops import (
    OpsEnv,
    op_autoremove,
    op_fix,
    op_install,
    op_update,
    op_upgrade,
)
from myapt.planner import PlanRequest, simulate_plan
from myapt.repos import RepoEnv, add_repo


def _build_deb_with_payload(
    work_dir: Path,
    *,
    name: str,
    version: str,
    payload_bytes: bytes = b"",
    depends: str = "",
) -> Path:
    pkg_root = work_dir / f"{name}_{version}"
    (pkg_root / "DEBIAN").mkdir(parents=True, exist_ok=True)
    data_dir = pkg_root / "usr" / "share" / "myapt-e2e"
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / f"{name}.txt").write_text(f"{name}={version}\n", encoding="utf-8")
    if payload_bytes:
        (data_dir / f"{name}.bin").write_bytes(payload_bytes)
    lines = [
        f"Package: {name}",
        f"Version: {version}",
        "Section: misc",
        "Priority: optional",
        "Architecture: all",
        "Maintainer: Test <test@example.com>",
        f"Description: E2E package {name}",
    ]
    if depends:
        lines.append(f"Depends: {depends}")
    (pkg_root / "DEBIAN" / "control").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )
    deb_path = work_dir / f"{name}_{version}_all.deb"
    cmd = [
        "dpkg-deb",
        "--root-owner-group",
        "-Znone",
        "--build",
        str(pkg_root),
        str(deb_path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    return deb_path


def _write_apt_repo_dist(
    repo_dir: Path,
    debs: list[Path],
    *,
    suite: str = "stable",
    component: str = "main",
) -> Path:
    pool_dir = repo_dir / "pool" / component
    bin_dir = repo_dir / "dists" / suite / component / "binary-all"
    pool_dir.mkdir(parents=True, exist_ok=True)
    bin_dir.mkdir(parents=True, exist_ok=True)
    stanzas: list[str] = []
    for deb in debs:
        dest = pool_dir / deb.name
        dest.write_bytes(deb.read_bytes())
        blob = dest.read_bytes()
        ctrl = subprocess.run(
            ["dpkg-deb", "-f", str(dest)], capture_output=True, text=True, check=True
        ).stdout.strip()
        stanzas.append(
            "\n".join(
                [
                    ctrl,
                    f"Filename: pool/{component}/{deb.name}",
                    f"Size: {len(blob)}",
                    f"MD5sum: {hashlib.md5(blob, usedforsecurity=False).hexdigest()}",
                    f"SHA256: {hashlib.sha256(blob).hexdigest()}",
                    f"SHA512: {hashlib.sha512(blob).hexdigest()}",
                ]
            )
        )
    pkg_bytes = ("\n\n".join(stanzas) + "\n\n").encode("utf-8")
    (bin_dir / "Packages").write_bytes(pkg_bytes)
    rel_path = f"{component}/binary-all/Packages"
    release_text = (
        "Origin: myapt-signed-e2e\n"
        "Label: myapt-signed-e2e\n"
        f"Suite: {suite}\n"
        f"Codename: {suite}\n"
        "Date: Sat, 26 Dec 2026 00:00:00 +0000\n"
        "Architectures: all amd64\n"
        f"Components: {component}\n"
        "SHA256:\n"
        f" {hashlib.sha256(pkg_bytes).hexdigest()} {len(pkg_bytes)} {rel_path}\n"
    )
    release_file = repo_dir / "dists" / suite / "Release"
    release_file.write_text(release_text, encoding="utf-8")
    return release_file


def _generate_real_gpg_key_and_sign(
    gpg_home: Path,
    release_file: Path,
    *,
    uid_name: str = "MyApt Signed E2E",
) -> tuple[str, str]:
    gpg_home.mkdir(parents=True, exist_ok=True)
    gpg_home.chmod(0o700)
    batch = (
        "%no-protection\n"
        "Key-Type: RSA\n"
        "Key-Length: 2048\n"
        f"Name-Real: {uid_name}\n"
        "Name-Email: e2e@example.com\n"
        "Expire-Date: 0\n"
        "%commit\n"
    )
    env = {**os.environ, "GNUPGHOME": str(gpg_home)}
    subprocess.run(
        ["gpg", "--batch", "--gen-key"],
        input=batch,
        text=True,
        env=env,
        capture_output=True,
        check=True,
    )
    fpr_out = subprocess.run(
        ["gpg", "--with-colons", "--fingerprint"],
        text=True,
        env=env,
        capture_output=True,
        check=True,
    ).stdout
    fpr = next(
        line.split(":")[9] for line in fpr_out.splitlines() if line.startswith("fpr:")
    )
    armored = subprocess.run(
        ["gpg", "--armor", "--export", fpr],
        text=True,
        env=env,
        capture_output=True,
        check=True,
    ).stdout
    subprocess.run(
        [
            "gpg",
            "--batch",
            "--yes",
            "--digest-algo",
            "SHA256",
            "--clearsign",
            "-o",
            str(release_file.parent / "InRelease"),
            str(release_file),
        ],
        env=env,
        capture_output=True,
        check=True,
    )
    subprocess.run(
        [
            "gpg",
            "--batch",
            "--yes",
            "--digest-algo",
            "SHA256",
            "-abs",
            "-o",
            str(release_file.parent / "Release.gpg"),
            str(release_file),
        ],
        env=env,
        capture_output=True,
        check=True,
    )
    return armored, fpr


class _StaticServer(http.server.ThreadingHTTPServer):
    root_dir: Path
    range_hits: int


class _StaticHandler(http.server.BaseHTTPRequestHandler):
    server: _StaticServer  # type: ignore[assignment]

    def log_message(self, _fmt: str, *_args: object) -> None:
        return

    def _resolve(self) -> Path | None:
        rel = self.path.split("?", 1)[0].lstrip("/")
        if not rel or ".." in rel:
            return None
        path = (self.server.root_dir / rel).resolve()
        return path if path.is_file() else None

    def do_HEAD(self) -> None:
        target = self._resolve()
        if target is None:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(target.stat().st_size))
        self.send_header("Accept-Ranges", "bytes")
        self.end_headers()

    def do_GET(self) -> None:
        target = self._resolve()
        if target is None:
            self.send_response(404)
            self.end_headers()
            return
        data = target.read_bytes()
        rng = self.headers.get("Range")
        if rng and rng.startswith("bytes="):
            self.server.range_hits += 1
            start_s, end_s = rng[6:].split("-", 1)
            start, end = int(start_s), int(end_s)
            chunk = data[start : end + 1]
            self.send_response(206)
            self.send_header("Content-Length", str(len(chunk)))
            self.send_header("Content-Range", f"bytes {start}-{end}/{len(data)}")
            self.end_headers()
            self.wfile.write(chunk)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Accept-Ranges", "bytes")
        self.end_headers()
        self.wfile.write(data)


@contextmanager
def _serve_dir(
    root_dir: Path,
    *,
    ssl_ctx: ssl.SSLContext | None = None,
) -> Iterator[tuple[str, _StaticServer]]:
    server = _StaticServer(("127.0.0.1", 0), _StaticHandler)
    server.root_dir = root_dir
    server.range_hits = 0
    if ssl_ctx is not None:
        server.socket = ssl_ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    scheme = "https" if ssl_ctx is not None else "http"
    try:
        yield f"{scheme}://127.0.0.1:{server.server_port}", server
    finally:
        server.shutdown()
        server.server_close()


def _create_strict_signed_apt_env(
    tmp_path: Path,
    *,
    allow_insecure: bool = False,
) -> tuple[OpsEnv, Path, Path, Path, MyAptConfig]:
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
    sources_dir = etc_dir / "sources.list.d"
    keyrings_dir = etc_dir / "keyrings"
    sources_dir.mkdir(parents=True, exist_ok=True)
    keyrings_dir.mkdir(parents=True, exist_ok=True)
    (etc_dir / "preferences.d").mkdir(parents=True, exist_ok=True)
    sources_list = etc_dir / "sources.list"
    sources_list.write_text("", encoding="utf-8")
    log_dir = tmp_path / "logs"

    extra_apt: list[str] = [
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
        f"Dir::Etc::sourceparts={sources_dir}",
        "-o",
        "APT::Sandbox::User=root",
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
    if allow_insecure:
        extra_apt.extend(
            [
                "-o",
                "Acquire::AllowInsecureRepositories=true",
                "-o",
                "APT::Get::AllowUnauthenticated=true",
            ]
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
            reboot_required_path=tmp_path / "no-reboot",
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
        extra_apt_args=tuple(extra_apt),
        extra_dpkg_args=extra_dpkg,
    )
    return ops_env, rootfs, sources_dir, keyrings_dir, cfg


@pytest.mark.integration
def test_e2e_real_signed_apt_repo_range_2mib_plan_upgrade_autoremove_fix(
    tmp_path: Path,
) -> None:
    """REQ-007, REQ-012, REQ-014: Real GPG-signed repo (ZERO trusted=yes) -> add_repo -> Range>=2MiB -> plan -> install -> upgrade -> autoremove -> fix."""
    repo_dir = tmp_path / "repo"
    build_dir = tmp_path / "build"
    # >= 2 MiB payload so default range_min_bytes (2097152) triggers REAL HTTP Range 206!
    big_payload = (b"MYAPT-RANGE-2MIB-" * 140_000)[:2_200_000]
    dep_v1 = _build_deb_with_payload(build_dir, name="e2e-dep", version="1.0.0")
    app_v1 = _build_deb_with_payload(
        build_dir,
        name="e2e-big-app",
        version="1.0.0",
        payload_bytes=big_payload,
        depends="e2e-dep (>= 1.0.0)",
    )
    release_file = _write_apt_repo_dist(repo_dir, [dep_v1, app_v1])
    armored_key, real_fpr = _generate_real_gpg_key_and_sign(
        tmp_path / "gnupg", release_file
    )
    (repo_dir / "repo.asc").write_text(armored_key, encoding="utf-8")

    with _serve_dir(repo_dir) as (repo_url, srv):
        ops_env, rootfs, sources_dir, keyrings_dir, cfg = _create_strict_signed_apt_env(
            tmp_path / "sys", allow_insecure=False
        )
        # 1. Real add_repo verifies real GPG OpenPGP v4 key & writes DEB822 (0 Trusted: yes!)
        repo_env = RepoEnv(
            sources_dir=sources_dir,
            keyrings_dir=keyrings_dir,
            policy=NetPolicy(require_https=False, allow_loopback=True),
            sleep_fn=lambda _s: None,
        )
        added = add_repo(
            RepoAddRequest(
                name="signed-e2e",
                uri=repo_url,
                suite="stable",
                components=("main",),
                key_url=f"{repo_url}/repo.asc",
                key_fingerprint=real_fpr,
            ),
            env=repo_env,
        )
        assert added["fingerprint"] == real_fpr
        assert "Trusted:" not in Path(added["sources_file"]).read_text(encoding="utf-8")

        # 2. Real apt-get update cryptographically verifies InRelease using myapt's .sources + .asc!
        upd = op_update(cfg, env=ops_env)
        assert upd["updated"] is True

        # 3. Real simulate_plan computes non-zero download_bytes via --print-uris (H-04!)
        def _sim_runner(spec: Any) -> subprocess.CompletedProcess[str]:
            patched = type(spec)(
                args=(spec.args[0], *ops_env.extra_apt_args, *spec.args[1:]),
                timeout_sec=spec.timeout_sec,
                env=spec.env,
            )
            return ops_env.runner_env.runner(patched)

        plan = simulate_plan(
            PlanRequest("install", ("e2e-big-app",)), cfg, runner=_sim_runner
        )
        assert set(plan.to_install) == {"e2e-dep", "e2e-big-app"}
        assert plan.download_bytes >= 2_200_000

        # 4. Real install triggers Range 206 (>= 2 MiB) + SHA-256 + dpkg install
        inst = op_install(InstallRequest(("e2e-big-app",)), cfg, env=ops_env)
        assert inst["installed"] == 2
        assert inst["download_engine"] == "stdlib"
        assert srv.range_hits >= 2
        assert (rootfs / "usr" / "share" / "myapt-e2e" / "e2e-big-app.txt").read_text(
            encoding="utf-8"
        ) == "e2e-big-app=1.0.0\n"

        # 5. Publish v2.0.0 (re-signed!), update, and run REAL op_upgrade!
        app_v2 = _build_deb_with_payload(build_dir, name="e2e-big-app", version="2.0.0")
        release_v2 = _write_apt_repo_dist(repo_dir, [dep_v1, app_v2])
        # Re-sign with original trusted key so existing .asc validates v2
        env_gpg = {**os.environ, "GNUPGHOME": str(tmp_path / "gnupg")}
        subprocess.run(
            [
                "gpg",
                "--batch",
                "--yes",
                "--digest-algo",
                "SHA256",
                "--clearsign",
                "-o",
                str(release_v2.parent / "InRelease"),
                str(release_v2),
            ],
            env=env_gpg,
            capture_output=True,
            check=True,
        )
        op_update(cfg, env=ops_env)
        upg = op_upgrade(UpgradeRequest(), cfg, env=ops_env)
        assert upg["upgraded"] == 1
        assert (rootfs / "usr" / "share" / "myapt-e2e" / "e2e-big-app.txt").read_text(
            encoding="utf-8"
        ) == "e2e-big-app=2.0.0\n"

        # 6. Real op_autoremove (e2e-dep is now orphaned since v2 dropped Depends) + op_fix
        auto = op_autoremove(AutoremoveRequest(purge=True), cfg, env=ops_env)
        assert auto["removed"] == 1
        fixed = op_fix(cfg, request=FixRequest(), env=ops_env)
        assert fixed["fixed"] is True

        # 7. Tampering signed InRelease MUST fail apt-get update against our Signed-By keyring
        inrelease = release_v2.parent / "InRelease"
        orig_inrelease = inrelease.read_text(encoding="utf-8")
        assert "Origin: myapt-signed-e2e" in orig_inrelease
        inrelease.write_text(
            orig_inrelease.replace("Origin: myapt-signed-e2e", "Origin: tampered-evil"),
            encoding="utf-8",
        )
        future = time.time() + 15.0
        os.utime(inrelease, (future, future))
        lists_dir = tmp_path / "sys" / "apt-state" / "lists"
        for cached_file in lists_dir.glob("*InRelease*"):
            cached_file.unlink()
        with pytest.raises(MyAptError) as exc_sig:
            op_update(cfg, env=ops_env)
        assert exc_sig.value.exit_code == ExitCode.GENERIC_ERROR


def _make_ephemeral_tls_contexts(
    tmp_path: Path,
) -> tuple[ssl.SSLContext, ssl.SSLContext, ssl.SSLContext]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    ca_key = tmp_path / "ca.key"
    ca_crt = tmp_path / "ca.crt"
    srv_key = tmp_path / "srv.key"
    srv_csr = tmp_path / "srv.csr"
    srv_crt = tmp_path / "srv.crt"
    ext_cfg = tmp_path / "ext.cnf"
    ext_cfg.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:repo.myapt.test,IP:127.0.0.1\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_crt),
            "-days",
            "1",
            "-subj",
            "/CN=MyAptTestCA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        capture_output=True,
        check=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(srv_key),
            "-out",
            str(srv_csr),
            "-subj",
            "/CN=repo.myapt.test",
        ],
        capture_output=True,
        check=True,
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(srv_csr),
            "-CA",
            str(ca_crt),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(srv_crt),
            "-days",
            "1",
            "-extfile",
            str(ext_cfg),
        ],
        capture_output=True,
        check=True,
    )
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.load_cert_chain(certfile=str(srv_crt), keyfile=str(srv_key))
    good_client = ssl.create_default_context(cafile=str(ca_crt))
    bad_client = ssl.create_default_context()
    return srv_ctx, good_client, bad_client


@pytest.mark.integration
def test_e2e_real_tls_https_sni_pinning_and_untrusted_ca_fail_closed(
    tmp_path: Path,
) -> None:
    """Real HTTPS + SNI hostname + DNS pinning succeeds with trusted CA and fails closed on untrusted CA."""
    srv_ctx, good_ctx, bad_ctx = _make_ephemeral_tls_contexts(tmp_path / "tls")
    files_dir = tmp_path / "www"
    files_dir.mkdir()
    blob = b"real-tls-verified-deb-payload" * 64
    (files_dir / "tls_1.0_all.deb").write_bytes(blob)

    with _serve_dir(files_dir, ssl_ctx=srv_ctx) as (https_base, _srv):
        port = int(https_base.rsplit(":", 1)[1])
        url = f"https://repo.myapt.test:{port}/tls_1.0_all.deb"
        item = DownloadItem(
            url,
            "tls_1.0_all.deb",
            len(blob),
            "SHA256",
            hashlib.sha256(blob).hexdigest(),
        )
        cfg = MyAptConfig(download=DownloadConfig(require_https=True, retries=0))
        ok_env = DownloadEnv(
            cache_dir=tmp_path / "cache-ok",
            auth_conf_file=tmp_path / "no-auth",
            auth_conf_dir=tmp_path / "no-auth.d",
            apt_conf_file=tmp_path / "no-apt",
            apt_conf_dir=tmp_path / "no-apt.d",
            allow_loopback=True,
            resolver=lambda _h, _p: ["127.0.0.1"],
            ssl_context=good_ctx,
            sleep_fn=lambda _s: None,
        )
        rep = fetch_all([item], cfg, env=ok_env)
        assert rep.downloaded_count == 1
        assert (ok_env.cache_dir / "tls_1.0_all.deb").read_bytes() == blob

        # Untrusted CA MUST abort with exit 4 (fail-closed TLS verification)
        bad_env = DownloadEnv(
            cache_dir=tmp_path / "cache-bad",
            auth_conf_file=tmp_path / "no-auth",
            auth_conf_dir=tmp_path / "no-auth.d",
            apt_conf_file=tmp_path / "no-apt",
            apt_conf_dir=tmp_path / "no-apt.d",
            allow_loopback=True,
            resolver=lambda _h, _p: ["127.0.0.1"],
            ssl_context=bad_ctx,
            sleep_fn=lambda _s: None,
        )
        with pytest.raises(MyAptError) as exc_tls:
            fetch_all([item], cfg, env=bad_env)
        assert exc_tls.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
        assert not (bad_env.cache_dir / "tls_1.0_all.deb").exists()


@pytest.mark.integration
def test_e2e_real_fcntl_lock_and_proc_locks_inspection(tmp_path: Path) -> None:
    """REQ-019: Real POSIX fcntl write lock in child process is detected via live /proc/locks."""
    lock_file = tmp_path / "lock-frontend"
    lock_file.write_text("", encoding="utf-8")
    ready_file = tmp_path / "locked.ready"
    holder_code = (
        "import fcntl, pathlib, time; "
        f"f = open({str(lock_file)!r}, 'r+b'); "
        "fcntl.lockf(f.fileno(), fcntl.LOCK_EX); "
        f"pathlib.Path({str(ready_file)!r}).write_text('ok'); "
        "time.sleep(15)"
    )
    proc = subprocess.Popen([sys.executable, "-c", holder_code])
    try:
        deadline = time.monotonic() + 5.0
        while not ready_file.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert ready_file.exists(), "Lock holder child did not signal readiness"
        active = inspect_active_locks([lock_file])
        assert len(active) == 1
        assert active[0].pid == proc.pid
        assert active[0].process is not None
        assert "python" in active[0].process.lower()
    finally:
        proc.terminate()
        proc.wait(timeout=5)
    assert inspect_active_locks([lock_file]) == []
    _ = fcntl  # explicit reference


class _ForwardProxyHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, _fmt: str, *_args: object) -> None:
        return

    def do_GET(self) -> None:
        hits: list[str] = getattr(self.server, "proxy_hits", [])
        hits.append(self.path)
        with urllib.request.urlopen(self.path, timeout=5) as resp:  # noqa: S310
            data = resp.read()
            self.send_response(resp.status)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)


@pytest.mark.integration
def test_e2e_real_loopback_http_proxy_with_production_default_policy(
    tmp_path: Path,
) -> None:
    """E-05: Local 127.0.0.1 proxy works even with allow_loopback=False (apt-cacher-ng default)."""
    origin_dir = tmp_path / "origin"
    origin_dir.mkdir()
    blob = b"proxied-artifact-bytes" * 400
    (origin_dir / "proxied.deb").write_bytes(blob)

    proxy_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ForwardProxyHandler)
    proxy_hits: list[str] = []
    proxy_srv.proxy_hits = proxy_hits  # type: ignore[attr-defined]
    proxy_thread = threading.Thread(
        target=proxy_srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    proxy_thread.start()
    try:
        with _serve_dir(origin_dir) as (origin_url, _osrv):
            proxy_url = f"http://127.0.0.1:{proxy_srv.server_port}"
            cfg = MyAptConfig(
                download=DownloadConfig(
                    proxy=proxy_url, range_min_bytes=1024, range_chunks=4, retries=0
                )
            )
            env = DownloadEnv(
                cache_dir=tmp_path / "cache",
                auth_conf_file=tmp_path / "no-auth",
                auth_conf_dir=tmp_path / "no-auth.d",
                apt_conf_file=tmp_path / "no-apt",
                apt_conf_dir=tmp_path / "no-apt.d",
                allow_loopback=False,  # production default!
                sleep_fn=lambda _s: None,
            )
            # Proxy URL uses 127.0.0.1; target uses hostname so proxy resolves it
            port = int(origin_url.rsplit(":", 1)[1])
            item = DownloadItem(
                f"http://localhost:{port}/proxied.deb",
                "proxied.deb",
                len(blob),
                "SHA256",
                hashlib.sha256(blob).hexdigest(),
            )
            rep = fetch_all([item], cfg, env=env)
            assert rep.proxy_used is True
            assert rep.range_used_count == 0
            assert rep.downloaded_count == 1
            assert len(proxy_hits) == 1
            assert (env.cache_dir / "proxied.deb").read_bytes() == blob
    finally:
        proxy_srv.shutdown()
        proxy_srv.server_close()


@pytest.mark.integration
def test_e2e_real_cli_subprocess_and_system_queries(tmp_path: Path) -> None:
    """Real `python3 -m myapt` subprocess tests against live system dpkg/apt and guardrails."""
    base_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(tmp_path),
        "PYTHONPATH": str(Path("src").resolve()),
    }

    def run_cli(
        args: list[str], extra: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        env = {**base_env, **(extra or {})}
        return subprocess.run(
            [sys.executable, "-m", "myapt", *args],
            capture_output=True,
            text=True,
            env=env,
            timeout=20,
            check=False,
        )

    # 1. Version, help, bare --json, capabilities, context, doctor
    assert run_cli(["--version"]).returncode == 0
    assert run_cli(["context", "--version"]).returncode == 0
    bare_json = run_cli(["--json"])
    assert bare_json.returncode == 0
    assert json.loads(bare_json.stdout)["command"] == "help"

    ctx_proc = run_cli(["context", "--json"])
    assert ctx_proc.returncode == 0
    ctx_doc = json.loads(ctx_proc.stdout)
    assert ctx_doc["ok"] is True
    assert ctx_doc["data"]["dpkg_healthy"] is True

    doc_proc = run_cli(["doctor", "--json"])
    assert doc_proc.returncode in (0, 5)
    assert json.loads(doc_proc.stdout)["schema_version"] == "1.0"

    # 2. Real dpkg-query list --installed & apt-cache policy on real system packages
    lst = run_cli(["list", "--installed", "--limit", "5", "--json"])
    assert lst.returncode == 0
    lst_doc = json.loads(lst.stdout)
    assert lst_doc["data"]["count"] == 5

    pol = run_cli(["policy", "dpkg", "nonexistent-pkg-xyz-11x", "--json"])
    assert pol.returncode == 0
    pol_doc = json.loads(pol.stdout)
    assert pol_doc["data"]["items"][0]["package"] == "dpkg"
    assert pol_doc["data"]["missing"] == ["nonexistent-pkg-xyz-11x"]

    # 3. Repair broken config via MYAPT_CONFIG + init --force; non-root update blocked (exit 6)
    cfg_path = tmp_path / "broken.toml"
    cfg_path.write_text("invalid = [\n", encoding="utf-8")
    cfg_path.chmod(0o666)
    rep = run_cli(["init", "--force", "--json"], {"MYAPT_CONFIG": str(cfg_path)})
    assert rep.returncode == 0
    assert json.loads(rep.stdout)["data"]["written"] is True

    upd = run_cli(["--config", str(cfg_path), "update", "--json"])
    assert upd.returncode == int(ExitCode.GUARDRAIL_BLOCKED)
    upd_doc = json.loads(upd.stdout)
    assert upd_doc["command"] == "update"
    assert upd_doc["data"]["guardrail"] == "root_required"

    # 4. Real HostGrid enrollment detection via subprocess config pointing to real file
    hg_file = tmp_path / "hostgrid-agent.json"
    hg_file.write_text('{"enrolled":true}\n', encoding="utf-8")
    hg_cfg = tmp_path / "hg.toml"
    hg_cfg.write_text(
        f'[hostgrid]\nagent_config_path = "{hg_file}"\n', encoding="utf-8"
    )
    hg_cfg.chmod(0o644)
    hg_ctx = run_cli(["--config", str(hg_cfg), "context", "--json"])
    assert hg_ctx.returncode == 0
    assert json.loads(hg_ctx.stdout)["data"]["hostgrid_enrolled"] is True

    # 5. agent-init --write & --check --write under MYAPT_READ_ONLY=1
    agents_md = tmp_path / "AGENTS.md"
    w_proc = run_cli(["agent-init", "--write", str(agents_md), "--json"])
    assert w_proc.returncode == 0
    chk_ro = run_cli(
        ["agent-init", "--check", "--write", str(agents_md), "--json"],
        {"MYAPT_READ_ONLY": "1"},
    )
    assert chk_ro.returncode == 0
    assert json.loads(chk_ro.stdout)["data"]["present"] is True


@pytest.mark.integration
def test_e2e_real_deb_package_install_postinst_entrypoint_and_purge(
    tmp_path: Path,
) -> None:
    """REQ-021: Assemble real myapt .deb, install via dpkg (--root), run /usr/bin/myapt, verify postinst/conffile/postrm."""
    pkg = tmp_path / "deb-build"
    (pkg / "DEBIAN").mkdir(parents=True)
    py_dest = pkg / "usr" / "lib" / "python3" / "dist-packages" / "myapt"
    shutil.copytree(Path("src/myapt"), py_dest)
    bin_dir = pkg / "usr" / "bin"
    bin_dir.mkdir(parents=True)
    entrypoint = bin_dir / "myapt"
    entrypoint.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        "sys.path.insert(0, '/usr/lib/python3/dist-packages')\n"
        "from myapt.cli import main\n"
        "raise SystemExit(main())\n",
        encoding="utf-8",
    )
    entrypoint.chmod(0o755)
    (pkg / "etc" / "myapt").mkdir(parents=True)
    shutil.copy2(Path("config/config.toml"), pkg / "etc" / "myapt" / "config.toml")
    (pkg / "var" / "log" / "myapt").mkdir(parents=True)
    (pkg / "DEBIAN" / "conffiles").write_text(
        "/etc/myapt/config.toml\n", encoding="utf-8"
    )
    (pkg / "DEBIAN" / "control").write_text(
        "Package: myapt\nVersion: 0.1.0-1\nArchitecture: all\n"
        "Maintainer: Jesus Palencia <sinfallas@gmail.com>\n"
        "Description: Token-efficient parallel APT CLI\n",
        encoding="utf-8",
    )
    # Strip #DEBHELPER# for direct dpkg-deb smoke and install real postinst/postrm
    for script_name in ("postinst", "postrm"):
        src_text = Path("debian", script_name).read_text(encoding="utf-8")
        dst = pkg / "DEBIAN" / script_name
        dst.write_text(src_text.replace("#DEBHELPER#", ""), encoding="utf-8")
        dst.chmod(0o755)

    deb_file = tmp_path / "myapt_0.1.0-1_all.deb"
    build = subprocess.run(
        ["dpkg-deb", "--root-owner-group", "--build", str(pkg), str(deb_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert build.returncode == 0, build.stderr

    rootfs = tmp_path / "rootfs"
    dpkg_dir = rootfs / "var" / "lib" / "dpkg"
    for sub in ("info", "updates", "triggers"):
        (dpkg_dir / sub).mkdir(parents=True, exist_ok=True)
    (dpkg_dir / "status").write_text("", encoding="utf-8")

    inst = subprocess.run(
        [
            "dpkg",
            f"--root={rootfs}",
            f"--admindir={dpkg_dir}",
            "--force-not-root",
            "--force-script-chrootless",
            "-i",
            str(deb_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert inst.returncode == 0, inst.stderr
    assert (rootfs / "etc" / "myapt" / "config.toml").is_file()
    assert (rootfs / "var" / "log" / "myapt").is_dir()

    # Execute installed entrypoint using installed dist-packages inside rootfs
    installed_bin = rootfs / "usr" / "bin" / "myapt"
    run_ver = subprocess.run(
        [
            sys.executable,
            "-c",
            f"import sys; sys.path.insert(0, {str(rootfs / 'usr/lib/python3/dist-packages')!r}); "
            "from myapt.cli import main; raise SystemExit(main(['capabilities', '--json']))",
        ],
        capture_output=True,
        text=True,
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp_path)},
        check=False,
    )
    assert installed_bin.is_file()
    assert run_ver.returncode == 0, run_ver.stderr
    assert json.loads(run_ver.stdout)["data"]["version"] == "0.1.0"

    # Verify conffile registration via real dpkg-query and purge via debian/postrm
    cf = subprocess.run(
        ["dpkg-query", f"--admindir={dpkg_dir}", "-W", "-f=${Conffiles}\n", "myapt"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert "/etc/myapt/config.toml" in cf

    purge = subprocess.run(
        [
            "dpkg",
            f"--root={rootfs}",
            f"--admindir={dpkg_dir}",
            "--force-not-root",
            "--force-script-chrootless",
            "--purge",
            "myapt",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert purge.returncode == 0, purge.stderr
    assert not (rootfs / "etc" / "myapt" / "config.toml").exists()


class _FlakySlowHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, _fmt: str, *_args: object) -> None:
        return

    def do_GET(self) -> None:
        counts: dict[str, int] = getattr(self.server, "counts", {})
        counts[self.path] = counts.get(self.path, 0) + 1
        if self.path == "/slow.deb":
            time.sleep(2.5)
            return
        if self.path == "/retry429.deb":
            self.send_response(429)
            self.send_header("Retry-After", "0")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(502)
        self.send_header("Content-Length", "0")
        self.end_headers()


@pytest.mark.integration
def test_e2e_real_http_timeout_and_retry_exhaustion_429_502(tmp_path: Path) -> None:
    """Real slow socket timeout and 429/502 retry exhaustion fail closed with exit code 4."""
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _FlakySlowHandler)
    counts: dict[str, int] = {}
    srv.counts = counts  # type: ignore[attr-defined]
    thread = threading.Thread(
        target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    try:
        base = f"http://127.0.0.1:{srv.server_port}"
        sleeps: list[float] = []
        env = DownloadEnv(
            cache_dir=tmp_path / "cache",
            auth_conf_file=tmp_path / "no-auth",
            auth_conf_dir=tmp_path / "no-auth.d",
            apt_conf_file=tmp_path / "no-apt",
            apt_conf_dir=tmp_path / "no-apt.d",
            allow_loopback=True,
            sleep_fn=sleeps.append,
        )
        slow_cfg = MyAptConfig(download=DownloadConfig(http_timeout_sec=1, retries=0))
        with pytest.raises(MyAptError) as exc_to:
            fetch_all(
                [DownloadItem(f"{base}/slow.deb", "slow.deb", 4, "SHA256", "0" * 64)],
                slow_cfg,
                env=env,
            )
        assert exc_to.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

        retry_cfg = MyAptConfig(download=DownloadConfig(http_timeout_sec=5, retries=2))
        for path in ("/retry429.deb", "/retry502.deb"):
            with pytest.raises(MyAptError) as exc_retry:
                fetch_all(
                    [
                        DownloadItem(
                            f"{base}{path}",
                            path.lstrip("/"),
                            4,
                            "SHA256",
                            "0" * 64,
                        )
                    ],
                    retry_cfg,
                    env=env,
                )
            assert exc_retry.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
            assert counts[path] == 3
        assert 0.0 in sleeps  # honored Retry-After: 0 on 429
    finally:
        srv.shutdown()
        srv.server_close()
