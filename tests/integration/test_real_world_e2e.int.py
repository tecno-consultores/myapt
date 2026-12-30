# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Real-world unmocked offline E2E integration tests (signed APT, Range>=2MiB, TLS, fcntl locks, proxy, CLI, .deb)."""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import re
import select
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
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
    DefaultsConfig,
    DownloadConfig,
    DownloadItem,
    FixRequest,
    HoldRequest,
    InstallRequest,
    LoggingConfig,
    MyAptConfig,
    PpaAddRequest,
    RepoAddRequest,
    UpgradeRequest,
)
from myapt.net_guard import NetPolicy
from myapt.ops import (
    OpsEnv,
    op_autoremove,
    op_fix,
    op_hold,
    op_install,
    op_unhold,
    op_update,
    op_upgrade,
)
from myapt.planner import PlanRequest, simulate_plan
from myapt.repos import RepoEnv, add_ppa, add_repo


def _build_deb_with_payload(
    work_dir: Path,
    *,
    name: str,
    version: str,
    payload_bytes: bytes = b"",
    depends: str = "",
    postinst: str = "",
    compression: str = "none",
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
    if postinst:
        script = pkg_root / "DEBIAN" / "postinst"
        script.write_text(postinst, encoding="utf-8")
        script.chmod(0o755)
    deb_path = work_dir / f"{name}_{version}_all.deb"
    cmd = [
        "dpkg-deb",
        "--root-owner-group",
        f"-Z{compression}",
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
    hits_lock: threading.Lock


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
            with self.server.hits_lock:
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
    server.hits_lock = threading.Lock()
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
    chrootless: bool = False,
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
        extra_dpkg_args=tuple(extra_dpkg),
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


@contextmanager
def _hold_fcntl_lock(lock_file: Path) -> Iterator[subprocess.Popen[str]]:
    holder_code = (
        "import fcntl, sys; "
        f"f = open({str(lock_file)!r}, 'r+b'); "
        "fcntl.lockf(f.fileno(), fcntl.LOCK_EX); "
        "print('LOCKED', flush=True); "
        "sys.stdin.read()"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", holder_code],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        ready = proc.stdout.readline().strip()
        assert ready == "LOCKED", "Lock holder child did not signal readiness"
        yield proc
    finally:
        for pipe in (proc.stdin, proc.stdout):
            if pipe is not None:
                pipe.close()
        proc.terminate()
        proc.wait(timeout=5)


@pytest.mark.integration
def test_e2e_real_fcntl_lock_and_proc_locks_inspection(tmp_path: Path) -> None:
    """REQ-019: Real POSIX fcntl write lock in child process is detected via live /proc/locks."""
    lock_file = tmp_path / "lock-frontend"
    lock_file.write_text("", encoding="utf-8")
    with _hold_fcntl_lock(lock_file) as proc:
        active = inspect_active_locks([lock_file])
        assert len(active) == 1
        assert active[0].pid == proc.pid
        assert active[0].process is not None
        assert "python" in active[0].process.lower()
    assert inspect_active_locks([lock_file]) == []


class _ForwardProxyServer(http.server.ThreadingHTTPServer):
    proxy_hits: list[str]
    hits_lock: threading.Lock


class _ForwardProxyHandler(http.server.BaseHTTPRequestHandler):
    server: _ForwardProxyServer  # type: ignore[assignment]

    def log_message(self, _fmt: str, *_args: object) -> None:
        return

    def do_GET(self) -> None:
        with self.server.hits_lock:
            self.server.proxy_hits.append(self.path)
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

    proxy_srv = _ForwardProxyServer(("127.0.0.1", 0), _ForwardProxyHandler)
    proxy_srv.proxy_hits = []
    proxy_srv.hits_lock = threading.Lock()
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
            assert len(proxy_srv.proxy_hits) == 1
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
        args: list[str],
        extra: dict[str, str] | None = None,
        *,
        stdin: int | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = {**base_env, **(extra or {})}
        return subprocess.run(
            [sys.executable, "-m", "myapt", *args],
            stdin=stdin,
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
    assert len(ctx_proc.stdout.encode("utf-8")) <= 4096
    ctx_doc = json.loads(ctx_proc.stdout)
    assert ctx_doc["ok"] is True
    assert ctx_doc["data"]["dpkg_healthy"] is True
    assert isinstance(ctx_doc["data"]["held_count"], int)

    doc_proc = run_cli(["doctor", "--json"])
    assert doc_proc.returncode in (0, 5)
    doc_payload = json.loads(doc_proc.stdout)
    assert doc_payload["schema_version"] == "1.0"
    assert doc_payload["data"]["healthy"] == (doc_proc.returncode == 0)
    checks_by_name = {c["name"]: c["status"] for c in doc_payload["data"]["checks"]}
    assert checks_by_name["apt_get"] == "PASS"
    assert checks_by_name["dpkg_audit"] == "PASS"
    assert len(checks_by_name) >= 9
    assert set(checks_by_name.values()) <= {"PASS", "WARN", "FAIL", "SKIPPED"}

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

    # 3. Broken 0666 config fails context (exit 2), repaired via init --force; non-root update blocked (exit 6)
    cfg_path = tmp_path / "broken.toml"
    cfg_path.write_text("invalid = [\n", encoding="utf-8")
    cfg_path.chmod(0o666)
    bad_cfg = run_cli(["context", "--json"], {"MYAPT_CONFIG": str(cfg_path)})
    assert bad_cfg.returncode == int(ExitCode.USAGE_ERROR)
    assert json.loads(bad_cfg.stdout)["ok"] is False

    rep = run_cli(["init", "--force", "--json"], {"MYAPT_CONFIG": str(cfg_path)})
    assert rep.returncode == 0
    assert json.loads(rep.stdout)["data"]["written"] is True

    upd = run_cli(["--config", str(cfg_path), "update", "--json"])
    assert upd.returncode == int(ExitCode.GUARDRAIL_BLOCKED)
    upd_doc = json.loads(upd.stdout)
    assert upd_doc["command"] == "update"
    assert upd_doc["data"]["guardrail"] == "root_required"

    # 4. Real HostGrid enrollment detection + Day-2 upgrade block (exit 6)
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

    hg_upg = run_cli(["--config", str(hg_cfg), "upgrade", "--json"])
    assert hg_upg.returncode == int(ExitCode.GUARDRAIL_BLOCKED)
    assert json.loads(hg_upg.stdout)["data"]["guardrail"] == "hostgrid_managed_host"

    # 5. agent-init --write & --check --write under MYAPT_READ_ONLY=1 (mutating write blocked exit 6)
    agents_md = tmp_path / "AGENTS.md"
    w_proc = run_cli(["agent-init", "--write", str(agents_md), "--json"])
    assert w_proc.returncode == 0
    chk_ro = run_cli(
        ["agent-init", "--check", "--write", str(agents_md), "--json"],
        {"MYAPT_READ_ONLY": "1"},
    )
    assert chk_ro.returncode == 0
    assert json.loads(chk_ro.stdout)["data"]["present"] is True

    ro_agents = tmp_path / "RO_AGENTS.md"
    ro_agents.write_text("# sentinel\n", encoding="utf-8")
    w_ro = run_cli(
        ["agent-init", "--write", str(ro_agents), "--json"],
        {"MYAPT_READ_ONLY": "1"},
    )
    assert w_ro.returncode == int(ExitCode.GUARDRAIL_BLOCKED)
    assert json.loads(w_ro.stdout)["data"]["guardrail"] == "read_only"
    assert ro_agents.read_text(encoding="utf-8") == "# sentinel\n"

    # 6. Non-TTY remove without --yes blocked (exit 6) and flag-injected pkg in human mode (exit 2)
    no_hg = tmp_path / "no-hg.json"
    plain_cfg = tmp_path / "plain.toml"
    plain_cfg.write_text(
        f'[hostgrid]\nagent_config_path = "{no_hg}"\n', encoding="utf-8"
    )
    plain_cfg.chmod(0o644)
    rm_ntty = run_cli(
        ["--config", str(plain_cfg), "remove", "curl", "--json"],
        stdin=subprocess.DEVNULL,
    )
    assert rm_ntty.returncode == int(ExitCode.GUARDRAIL_BLOCKED)
    assert json.loads(rm_ntty.stdout)["data"]["guardrail"] == "non_tty_confirmation"

    bad_pkg = run_cli(["install", "--", "-oBad=1"])
    assert bad_pkg.returncode == int(ExitCode.USAGE_ERROR)
    assert bad_pkg.stdout == ""
    assert "[FAIL]" in bad_pkg.stderr

    # 7. Real subprocess verification for v0.2.0 list --held & hold/unhold guardrails (REQ-023..027)
    held_ro = run_cli(["list", "--held", "--json"], {"MYAPT_READ_ONLY": "1"})
    assert held_ro.returncode == 0
    held_doc = json.loads(held_ro.stdout)
    assert held_doc["data"]["filter"] == "held"
    assert isinstance(held_doc["data"]["items"], list)

    for hold_cmd in ("hold", "unhold"):
        ro_blk = run_cli([hold_cmd, "dpkg", "--json"], {"MYAPT_READ_ONLY": "1"})
        assert ro_blk.returncode == int(ExitCode.GUARDRAIL_BLOCKED)
        assert json.loads(ro_blk.stdout)["data"]["guardrail"] == "read_only"

        nonroot_blk = run_cli(["--config", str(plain_cfg), hold_cmd, "dpkg", "--json"])
        assert nonroot_blk.returncode == int(ExitCode.GUARDRAIL_BLOCKED)
        assert json.loads(nonroot_blk.stdout)["data"]["guardrail"] == "root_required"

        hg_blk = run_cli(["--config", str(hg_cfg), hold_cmd, "dpkg", "--json"])
        assert hg_blk.returncode == int(ExitCode.GUARDRAIL_BLOCKED)
        assert json.loads(hg_blk.stdout)["data"]["guardrail"] == "hostgrid_managed_host"


@pytest.mark.integration
def test_e2e_real_deb_package_install_postinst_entrypoint_and_purge(
    tmp_path: Path,
) -> None:
    """REQ-021: Verify debian/postinst & postrm directly under isolated DPKG_ROOT (0750, ! -L, statoverride, purge)."""
    changelog_first = (
        Path("debian/changelog").read_text(encoding="utf-8").splitlines()[0]
    )
    ver_match = re.match(r"^myapt\s+\(([^)]+)\)", changelog_first)
    assert ver_match is not None, f"Cannot parse version from {changelog_first!r}"
    upstream_version = ver_match.group(1).split("-", 1)[0]

    # Render maintainer scripts (stripping #DEBHELPER#) into isolated executable scripts (zero local .deb build)
    scripts_dir = tmp_path / "maint"
    scripts_dir.mkdir()
    rendered: dict[str, Path] = {}
    for name in ("postinst", "postrm"):
        text = (
            Path("debian", name).read_text(encoding="utf-8").replace("#DEBHELPER#", "")
        )
        dst = scripts_dir / name
        dst.write_text(text, encoding="utf-8")
        dst.chmod(0o755)
        rendered[name] = dst

    rootfs = tmp_path / "rootfs"
    dpkg_dir = rootfs / "var" / "lib" / "dpkg"
    dpkg_dir.mkdir(parents=True)
    (dpkg_dir / "statoverride").write_text("", encoding="utf-8")
    (rootfs / "etc" / "myapt").mkdir(parents=True)
    shutil.copy2(Path("config/config.toml"), rootfs / "etc" / "myapt" / "config.toml")
    maint_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "DPKG_ROOT": str(rootfs),
        "DPKG_ADMINDIR": str(dpkg_dir),
    }

    # 1. postinst configure tightens unpacked /var/log/myapt from 0755 to 0750 cleanly
    log_dir = rootfs / "var" / "log" / "myapt"
    log_dir.mkdir(parents=True)
    log_dir.chmod(0o755)
    p_inst = subprocess.run(
        [str(rendered["postinst"]), "configure"],
        env=maint_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_inst.returncode == 0, p_inst.stderr
    assert log_dir.is_dir()
    assert (log_dir.stat().st_mode & 0o777) == 0o750

    # 2. dpkg-statoverride respected (postinst preserves administrator custom mode 0755)
    log_dir.chmod(0o755)
    (dpkg_dir / "statoverride").write_text(
        "root adm 0755 /var/log/myapt\n", encoding="utf-8"
    )
    p_override = subprocess.run(
        [str(rendered["postinst"]), "configure"],
        env=maint_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_override.returncode == 0, p_override.stderr
    assert (log_dir.stat().st_mode & 0o777) == 0o755

    # 3. postrm purge removes /var/log/myapt and logs cleanly
    (log_dir / "sample.log").write_text("sample log\n", encoding="utf-8")
    p_purge = subprocess.run(
        [str(rendered["postrm"]), "purge"],
        env=maint_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_purge.returncode == 0, p_purge.stderr
    assert not log_dir.exists()

    # 4. Symlink refusal (! -L): neither postinst nor postrm touches symlinked /var/log/myapt target
    outside = tmp_path / "outside-target"
    outside.mkdir()
    outside.chmod(0o700)
    (outside / "keep.txt").write_text("keep\n", encoding="utf-8")
    log_dir.symlink_to(outside)
    p_sym_inst = subprocess.run(
        [str(rendered["postinst"]), "configure"],
        env=maint_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_sym_inst.returncode == 0, p_sym_inst.stderr
    assert (outside.stat().st_mode & 0o777) == 0o700
    p_sym_purge = subprocess.run(
        [str(rendered["postrm"]), "purge"],
        env=maint_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_sym_purge.returncode == 0, p_sym_purge.stderr
    assert (outside / "keep.txt").read_text(encoding="utf-8") == "keep\n"

    # 5. Packaged config/config.toml parses cleanly via CLI entrypoint with matching version
    run_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(tmp_path),
        "PYTHONPATH": str(Path("src").resolve()),
    }
    run_cap = subprocess.run(
        [
            sys.executable,
            "-m",
            "myapt",
            "--config",
            str(rootfs / "etc" / "myapt" / "config.toml"),
            "capabilities",
            "--json",
        ],
        capture_output=True,
        text=True,
        env=run_env,
        check=False,
    )
    assert run_cap.returncode == 0, run_cap.stderr
    assert json.loads(run_cap.stdout)["data"]["version"] == upstream_version


class _FlakySlowServer(http.server.ThreadingHTTPServer):
    counts: dict[str, int]
    counts_lock: threading.Lock
    stop_event: threading.Event


class _FlakySlowHandler(http.server.BaseHTTPRequestHandler):
    server: _FlakySlowServer  # type: ignore[assignment]

    def log_message(self, _fmt: str, *_args: object) -> None:
        return

    def do_GET(self) -> None:
        with self.server.counts_lock:
            self.server.counts[self.path] = self.server.counts.get(self.path, 0) + 1
        if self.path == "/slow.deb":
            self.server.stop_event.wait(2.5)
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
    srv = _FlakySlowServer(("127.0.0.1", 0), _FlakySlowHandler)
    srv.counts = {}
    srv.counts_lock = threading.Lock()
    srv.stop_event = threading.Event()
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
        assert not (env.cache_dir / "slow.deb").exists()
        assert not list(env.cache_dir.glob(".myapt-staging-*"))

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
            assert srv.counts[path] == 3
        assert not list(env.cache_dir.glob(".myapt-staging-*"))
        assert 0.0 in sleeps  # honored Retry-After: 0 on 429
    finally:
        srv.stop_event.set()
        srv.shutdown()
        srv.server_close()


@pytest.mark.integration
def test_e2e_real_op_fix_recovers_interrupted_unconfigured_dpkg(
    tmp_path: Path,
) -> None:
    """REQ-004 / REQ-014: op_fix replays interrupted dpkg journal and configures unpacked package."""
    deb = _build_deb_with_payload(
        tmp_path / "build",
        name="e2e-unconf",
        version="1.0.0",
        postinst=(
            "#!/bin/sh\nset -e\n"
            'printf "configured=1\\n" > '
            '"${DPKG_ROOT:-}/usr/share/myapt-e2e/e2e-unconf.configured"\n'
        ),
    )
    ops_env, rootfs, _sources, _keyrings, cfg = _create_strict_signed_apt_env(
        tmp_path / "sys", allow_insecure=True, chrootless=True
    )
    dpkg_dir = rootfs / "var" / "lib" / "dpkg"
    unpack = subprocess.run(
        [
            "dpkg",
            f"--root={rootfs}",
            f"--admindir={dpkg_dir}",
            "--force-not-root",
            "--force-script-chrootless",
            "--unpack",
            str(deb),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert unpack.returncode == 0, unpack.stderr

    status_before = subprocess.run(
        [
            "dpkg-query",
            f"--admindir={dpkg_dir}",
            "-W",
            "-f=${Status}\n",
            "e2e-unconf",
        ],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    assert status_before == "install ok unpacked"
    marker = rootfs / "usr" / "share" / "myapt-e2e" / "e2e-unconf.configured"
    assert not marker.exists()

    # Dry-run stays strictly read-only
    dry = op_fix(cfg, request=FixRequest(dry_run=True), env=ops_env)
    assert dry["dry_run"] is True
    assert not marker.exists()

    # Write dpkg updates journal simulating interrupted dpkg transaction
    journal = dpkg_dir / "updates" / "0000"
    status_snapshot = (dpkg_dir / "status").read_text(encoding="utf-8")
    journal.write_text(status_snapshot, encoding="utf-8")

    fixed = op_fix(cfg, request=FixRequest(), env=ops_env)
    assert fixed["fixed"] is True
    assert not journal.exists()
    assert marker.read_text(encoding="utf-8") == "configured=1\n"
    status_after = subprocess.run(
        [
            "dpkg-query",
            f"--admindir={dpkg_dir}",
            "-W",
            "-f=${Status}\n",
            "e2e-unconf",
        ],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    assert status_after == "install ok installed"


@pytest.mark.integration
def test_e2e_real_apt_lock_failure_reports_live_proc_holder(tmp_path: Path) -> None:
    """REQ-019: Real fcntl lock on isolated APT lock file yields exit 1 with live PID from /proc/locks."""
    base_env, _rootfs, _sources, _keyrings, _cfg = _create_strict_signed_apt_env(
        tmp_path / "sys", allow_insecure=True
    )
    lists_lock = tmp_path / "sys" / "apt-state" / "lists" / "lock"
    lists_lock.write_text("", encoding="utf-8")
    cfg = MyAptConfig(
        defaults=DefaultsConfig(lock_timeout_sec=0),
        logging=LoggingConfig(dir=str(tmp_path / "sys" / "logs")),
    )
    lock_env = OpsEnv(
        runner_env=RunnerEnv(
            which=lambda _c: None,
            reboot_required_path=tmp_path / "sys" / "no-reboot",
            proc_root=Path("/proc"),
            lock_paths=(lists_lock,),
            log_dir_override=tmp_path / "sys" / "logs",
        ),
        download_env=base_env.download_env,
        extra_apt_args=base_env.extra_apt_args,
        extra_dpkg_args=base_env.extra_dpkg_args,
    )
    with _hold_fcntl_lock(lists_lock) as holder:
        with pytest.raises(MyAptError) as exc_lock:
            op_update(cfg, env=lock_env)
        assert exc_lock.value.exit_code == ExitCode.GENERIC_ERROR
        assert str(holder.pid) in exc_lock.value.message
        locks_data = exc_lock.value.data["active_locks"]
        assert len(locks_data) == 1
        assert locks_data[0]["pid"] == holder.pid
        assert "python" in str(locks_data[0]["process"]).lower()


class _LaunchpadStubServer(_StaticServer):
    api_path: str
    expected_fpr: str
    armored_key: str


class _LaunchpadStubHandler(_StaticHandler):
    server: _LaunchpadStubServer  # type: ignore[assignment]

    def _send_bytes(self, body: bytes, content_type: str) -> None:
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _serve_pks_lookup(self, query: str) -> None:
        params = urllib.parse.parse_qs(query)
        expected_search = f"0x{self.server.expected_fpr}"
        valid = (
            params.get("op") == ["get"]
            and params.get("search") == [expected_search]
            and params.get("exact") == ["on"]
        )
        if not valid:
            self.send_response(404)
            self.end_headers()
            return
        self._send_bytes(self.server.armored_key.encode("utf-8"), "text/plain")

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == self.server.api_path:
            payload = json.dumps(
                {"signing_key_fingerprint": self.server.expected_fpr}
            ).encode("utf-8")
            self._send_bytes(payload, "application/json")
            return
        if parsed.path == "/pks/lookup":
            self._serve_pks_lookup(parsed.query)
            return
        super().do_GET()


@contextmanager
def _serve_launchpad_stub(
    root_dir: Path,
    *,
    api_path: str,
    expected_fpr: str,
    armored_key: str,
) -> Iterator[str]:
    server = _LaunchpadStubServer(("127.0.0.1", 0), _LaunchpadStubHandler)
    server.root_dir = root_dir
    server.range_hits = 0
    server.hits_lock = threading.Lock()
    server.api_path = api_path
    server.expected_fpr = expected_fpr
    server.armored_key = armored_key
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.integration
def test_e2e_real_add_ppa_launchpad_stub_and_signed_apt_update(
    tmp_path: Path,
) -> None:
    """REQ-010: Real add_ppa against local GPG-signed Launchpad stub + real signed apt-get update."""
    ppa_root = tmp_path / "ppa-root"
    ubuntu_root = ppa_root / "sinfallas" / "stuff" / "ubuntu"
    deb = _build_deb_with_payload(
        tmp_path / "build", name="e2e-ppa-pkg", version="1.0.0"
    )
    release_file = _write_apt_repo_dist(
        ubuntu_root, [deb], suite="jammy", component="main"
    )
    armored_key, real_fpr = _generate_real_gpg_key_and_sign(
        tmp_path / "gnupg", release_file, uid_name="MyApt PPA E2E"
    )

    with _serve_launchpad_stub(
        ppa_root,
        api_path="/1.0/~sinfallas/+archive/ubuntu/stuff",
        expected_fpr=real_fpr,
        armored_key=armored_key,
    ) as stub_url:
        ops_env, rootfs, sources_dir, keyrings_dir, cfg = _create_strict_signed_apt_env(
            tmp_path / "sys", allow_insecure=False
        )
        os_rel = tmp_path / "os-release"
        os_rel.write_text("ID=debian\nVERSION_CODENAME=bookworm\n", encoding="utf-8")
        repo_env = RepoEnv(
            os_release_path=os_rel,
            sources_dir=sources_dir,
            keyrings_dir=keyrings_dir,
            policy=NetPolicy(require_https=False, allow_loopback=True),
            launchpad_api_base=stub_url,
            ppa_archive_base=stub_url,
            keyserver_base=stub_url,
            sleep_fn=lambda _s: None,
        )
        added = add_ppa(PpaAddRequest(slug="sinfallas/stuff"), cfg, env=repo_env)
        assert added["ppa"] == "sinfallas/stuff"
        assert added["suite"] == "jammy"
        assert added["suite_source"] == "non_ubuntu_probe"
        assert added["fingerprint"] == real_fpr
        assert added["fingerprint_verified"] is True

        sources_file = Path(added["sources_file"])
        keyring_file = Path(added["keyring_file"])
        assert (sources_file.stat().st_mode & 0o777) == 0o644
        assert (keyring_file.stat().st_mode & 0o777) == 0o644
        src_text = sources_file.read_text(encoding="utf-8")
        assert f"Signed-By: {keyring_file}" in src_text
        assert "Trusted:" not in src_text

        upd = op_update(cfg, env=ops_env)
        assert upd["updated"] is True
        inst = op_install(InstallRequest(("e2e-ppa-pkg",)), cfg, env=ops_env)
        assert inst["installed"] == 1
        assert (rootfs / "usr" / "share" / "myapt-e2e" / "e2e-ppa-pkg.txt").read_text(
            encoding="utf-8"
        ) == "e2e-ppa-pkg=1.0.0\n"


class _PacedHttpHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, _fmt: str, *_args: object) -> None:
        return

    def _serve_active(self) -> None:
        self.send_response(200)
        self.send_header("Content-Length", "30")
        self.end_headers()
        gate = threading.Event()
        for _ in range(3):
            gate.wait(0.45)
            self.wfile.write(b"0123456789")
            self.wfile.flush()

    def _serve_stalled(self) -> None:
        self.send_response(200)
        self.send_header("Content-Length", "20")
        self.end_headers()
        self.wfile.write(b"12345")
        self.wfile.flush()
        stop_ev: threading.Event | None = getattr(self.server, "stop_event", None)
        (stop_ev or threading.Event()).wait(1.5)

    def _serve_trickle(self) -> None:
        self.send_response(200)
        self.send_header("Content-Length", "3")
        self.end_headers()
        gate: threading.Event = (
            getattr(self.server, "stop_event", None) or threading.Event()
        )
        for ch in (b"a", b"b", b"c"):
            if gate.wait(0.55):
                return
            try:
                self.wfile.write(ch)
                self.wfile.flush()
            except OSError:
                return

    def do_GET(self) -> None:
        if self.path == "/active.deb":
            self._serve_active()
        elif self.path == "/stalled.deb":
            self._serve_stalled()
        else:
            self._serve_trickle()


@pytest.mark.integration
def test_e2e_real_http_active_stream_vs_stalled_and_trickle_metadata(
    tmp_path: Path,
) -> None:
    """REQ-006: Active stream survives past idle timeout; stalled stream & trickle metadata abort."""
    from myapt._http_fetch import HttpRequestOptions, fetch_bytes, stream_to_file

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _PacedHttpHandler)
    srv.daemon_threads = True
    stop_event = threading.Event()
    srv.stop_event = stop_event  # type: ignore[attr-defined]
    thread = threading.Thread(
        target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    try:
        base = f"http://127.0.0.1:{srv.server_port}"
        opts = HttpRequestOptions(
            policy=NetPolicy(require_https=False, allow_loopback=True),
            timeout_sec=1,
            retries=0,
            sleep_fn=lambda _s: None,
        )
        dest_ok = tmp_path / "active.deb"
        status, written = stream_to_file(f"{base}/active.deb", dest_ok, opts)
        assert status == 200
        assert written == 30
        assert dest_ok.read_bytes() == b"0123456789" * 3

        with pytest.raises(MyAptError) as exc_stall:
            stream_to_file(f"{base}/stalled.deb", tmp_path / "stalled.deb", opts)
        assert exc_stall.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
        assert not (tmp_path / "stalled.deb").exists()

        started = time.monotonic()
        with pytest.raises(MyAptError) as exc_meta:
            fetch_bytes(f"{base}/trickle.txt", opts)
        elapsed = time.monotonic() - started
        assert exc_meta.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
        assert elapsed < 1.85
    finally:
        stop_event.set()
        srv.shutdown()
        srv.server_close()


def _forward_chunk(src: socket.socket, dst: socket.socket) -> bool:
    try:
        data = src.recv(65536)
        if not data:
            return False
        dst.sendall(data)
        return True
    except OSError:
        return False


def _pump_ready(
    readable: list[socket.socket],
    peers: dict[socket.socket, socket.socket],
) -> bool:
    for sock in readable:
        if not _forward_chunk(sock, peers[sock]):
            return False
    return True


def _relay_bidirectional(left: socket.socket, right: socket.socket) -> None:
    peers = {left: right, right: left}
    active = [left, right]
    while True:
        readable, _, errored = select.select(active, [], active, 5.0)
        if errored or not readable:
            return
        if not _pump_ready(readable, peers):
            return


class _ConnectProxyServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    expected_auth: str
    expected_host: str
    connect_hits: list[str]
    auth_rejects: int
    hits_lock: threading.Lock


class _ConnectProxyHandler(http.server.BaseHTTPRequestHandler):
    server: _ConnectProxyServer  # type: ignore[assignment]

    def log_message(self, _fmt: str, *_args: object) -> None:
        return

    def _reject_407(self) -> None:
        with self.server.hits_lock:
            self.server.auth_rejects += 1
        self.send_response(407, "Proxy Authentication Required")
        self.send_header("Proxy-Authenticate", 'Basic realm="myapt-e2e"')
        self.send_header("Content-Length", "0")
        self.end_headers()
        self.close_connection = True

    def do_CONNECT(self) -> None:
        if self.headers.get("Proxy-Authorization") != self.server.expected_auth:
            self._reject_407()
            return
        host, port_s = self.path.rsplit(":", 1)
        assert host == self.server.expected_host
        with self.server.hits_lock:
            self.server.connect_hits.append(self.path)
        with socket.create_connection(("127.0.0.1", int(port_s)), timeout=5) as up:
            self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self.wfile.flush()
            _relay_bidirectional(self.connection, up)
        self.close_connection = True


@contextmanager
def _serve_connect_proxy(
    *,
    expected_auth: str,
    expected_host: str,
) -> Iterator[tuple[int, _ConnectProxyServer]]:
    server = _ConnectProxyServer(("127.0.0.1", 0), _ConnectProxyHandler)
    server.expected_auth = expected_auth
    server.expected_host = expected_host
    server.connect_hits = []
    server.auth_rejects = 0
    server.hits_lock = threading.Lock()
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    try:
        yield server.server_port, server
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.integration
def test_e2e_real_https_connect_proxy_auth_and_tls_sni(tmp_path: Path) -> None:
    """REQ-006 / REQ-007: Real HTTPS CONNECT tunnel enforces Proxy-Authorization (407) and TLS SNI."""
    srv_ctx, good_ctx, bad_ctx = _make_ephemeral_tls_contexts(tmp_path / "tls")
    files_dir = tmp_path / "www"
    files_dir.mkdir()
    blob = b"https-connect-tunnel-payload" * 200
    (files_dir / "tunneled.deb").write_bytes(blob)
    token = base64.b64encode(b"puser:ppass").decode("ascii")
    expected_auth = f"Basic {token}"
    proxy_cm = _serve_connect_proxy(
        expected_auth=expected_auth, expected_host="repo.myapt.test"
    )

    with (
        _serve_dir(files_dir, ssl_ctx=srv_ctx) as (https_base, _tls_srv),
        proxy_cm as (proxy_port, proxy_srv),
    ):
        tls_port = int(https_base.rsplit(":", 1)[1])
        item = DownloadItem(
            f"https://repo.myapt.test:{tls_port}/tunneled.deb",
            "tunneled.deb",
            len(blob),
            "SHA256",
            hashlib.sha256(blob).hexdigest(),
        )
        env_ok = DownloadEnv(
            cache_dir=tmp_path / "cache-ok",
            auth_conf_file=tmp_path / "no-auth",
            auth_conf_dir=tmp_path / "no-auth.d",
            apt_conf_file=tmp_path / "no-apt",
            apt_conf_dir=tmp_path / "no-apt.d",
            allow_loopback=False,
            ssl_context=good_ctx,
            sleep_fn=lambda _s: None,
        )
        cfg_noauth = MyAptConfig(
            download=DownloadConfig(
                proxy=f"http://127.0.0.1:{proxy_port}",
                require_https=True,
                range_min_bytes=1024,
                range_chunks=4,
                retries=0,
            )
        )
        with pytest.raises(MyAptError) as exc_407:
            fetch_all([item], cfg_noauth, env=env_ok)
        assert exc_407.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
        assert proxy_srv.auth_rejects >= 1
        assert not (env_ok.cache_dir / "tunneled.deb").exists()

        cfg_auth = MyAptConfig(
            download=DownloadConfig(
                proxy=f"http://puser:ppass@127.0.0.1:{proxy_port}",
                require_https=True,
                range_min_bytes=1024,
                range_chunks=4,
                retries=0,
            )
        )
        rep = fetch_all([item], cfg_auth, env=env_ok)
        assert rep.proxy_used is True
        assert rep.range_used_count == 0
        assert rep.downloaded_count == 1
        assert f"repo.myapt.test:{tls_port}" in proxy_srv.connect_hits
        assert (env_ok.cache_dir / "tunneled.deb").read_bytes() == blob

        env_bad = DownloadEnv(
            cache_dir=tmp_path / "cache-bad",
            auth_conf_file=tmp_path / "no-auth",
            auth_conf_dir=tmp_path / "no-auth.d",
            apt_conf_file=tmp_path / "no-apt",
            apt_conf_dir=tmp_path / "no-apt.d",
            allow_loopback=False,
            ssl_context=bad_ctx,
            sleep_fn=lambda _s: None,
        )
        with pytest.raises(MyAptError) as exc_tls:
            fetch_all([item], cfg_auth, env=env_bad)
        assert exc_tls.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
        assert not (env_bad.cache_dir / "tunneled.deb").exists()


def _sign_release_with_existing_key(gpg_home: Path, release_file: Path) -> None:
    env = {**os.environ, "GNUPGHOME": str(gpg_home)}
    for flag, out_name in (("--clearsign", "InRelease"), ("-abs", "Release.gpg")):
        out_path = release_file.parent / out_name
        subprocess.run(
            [
                "gpg",
                "--batch",
                "--yes",
                "--digest-algo",
                "SHA256",
                flag,
                "-o",
                str(out_path),
                str(release_file),
            ],
            env=env,
            capture_output=True,
            check=True,
        )
        future = time.time() + 15.0
        os.utime(out_path, (future, future))


@pytest.mark.integration
def test_e2e_real_apt_security_only_upgrade_filters_suites(tmp_path: Path) -> None:
    """REQ-014 / REQ-016: Real APT --security-only plan & upgrade update only stable-security packages."""
    repo_dir = tmp_path / "repo"
    build_dir = tmp_path / "build"
    gpg_home = tmp_path / "gnupg"
    reg_v1 = _build_deb_with_payload(build_dir, name="pkg-regular", version="1.0.0")
    sec_v1 = _build_deb_with_payload(build_dir, name="pkg-sec", version="1.0.0")
    rel_stable = _write_apt_repo_dist(repo_dir, [reg_v1], suite="stable")
    rel_sec = _write_apt_repo_dist(repo_dir, [sec_v1], suite="stable-security")
    armored_key, real_fpr = _generate_real_gpg_key_and_sign(gpg_home, rel_stable)
    _sign_release_with_existing_key(gpg_home, rel_sec)
    (repo_dir / "repo.asc").write_text(armored_key, encoding="utf-8")

    with _serve_dir(repo_dir) as (repo_url, _srv):
        ops_env, rootfs, sources_dir, keyrings_dir, cfg = _create_strict_signed_apt_env(
            tmp_path / "sys", allow_insecure=False
        )
        repo_env = RepoEnv(
            sources_dir=sources_dir,
            keyrings_dir=keyrings_dir,
            policy=NetPolicy(require_https=False, allow_loopback=True),
            sleep_fn=lambda _s: None,
        )
        for name, suite in (("e2e-stable", "stable"), ("e2e-sec", "stable-security")):
            add_repo(
                RepoAddRequest(
                    name=name,
                    uri=repo_url,
                    suite=suite,
                    components=("main",),
                    key_url=f"{repo_url}/repo.asc",
                    key_fingerprint=real_fpr,
                ),
                env=repo_env,
            )
        assert op_update(cfg, env=ops_env)["updated"] is True
        inst = op_install(InstallRequest(("pkg-regular", "pkg-sec")), cfg, env=ops_env)
        assert inst["installed"] == 2

        reg_v2 = _build_deb_with_payload(build_dir, name="pkg-regular", version="2.0.0")
        sec_v2 = _build_deb_with_payload(build_dir, name="pkg-sec", version="2.0.0")
        rel_stable_v2 = _write_apt_repo_dist(repo_dir, [reg_v1, reg_v2], suite="stable")
        rel_sec_v2 = _write_apt_repo_dist(
            repo_dir, [sec_v1, sec_v2], suite="stable-security"
        )
        _sign_release_with_existing_key(gpg_home, rel_stable_v2)
        _sign_release_with_existing_key(gpg_home, rel_sec_v2)
        lists_dir = tmp_path / "sys" / "apt-state" / "lists"
        for cached_file in lists_dir.glob("*InRelease*"):
            cached_file.unlink()
        upd2 = op_update(cfg, env=ops_env)
        assert upd2["upgradable"] == 2
        assert upd2["security_upgradable"] == 1

        def _sim_runner(spec: Any) -> subprocess.CompletedProcess[str]:
            patched = type(spec)(
                args=(spec.args[0], *ops_env.extra_apt_args, *spec.args[1:]),
                timeout_sec=spec.timeout_sec,
                env=spec.env,
            )
            return ops_env.runner_env.runner(patched)

        sec_plan = simulate_plan(
            PlanRequest("upgrade", security_only=True), cfg, runner=_sim_runner
        )
        assert sec_plan.to_upgrade == ("pkg-sec",)
        assert "pkg-regular" not in sec_plan.to_upgrade
        assert sec_plan.download_bytes > 0

        upg = op_upgrade(UpgradeRequest(security_only=True), cfg, env=ops_env)
        assert upg["upgraded"] == 1
        data_dir = rootfs / "usr" / "share" / "myapt-e2e"
        sec_txt = (data_dir / "pkg-sec.txt").read_text(encoding="utf-8")
        reg_txt = (data_dir / "pkg-regular.txt").read_text(encoding="utf-8")
        assert sec_txt == "pkg-sec=2.0.0\n"
        assert reg_txt == "pkg-regular=1.0.0\n"


@pytest.mark.integration
def test_req023_req024_req026_req027_e2e_real_hold_unhold_lifecycle(
    tmp_path: Path,
) -> None:
    """REQ-023 / REQ-024 / REQ-026 / REQ-027: Real unmocked apt-mark hold/unhold, list --held & upgrade gate."""
    from myapt.views import SystemProbe, view_context, view_list

    repo_dir = tmp_path / "repo"
    build_dir = tmp_path / "build"
    gpg_home = tmp_path / "gnupg"
    deb_v1 = _build_deb_with_payload(build_dir, name="pkg-holdable", version="1.0.0")
    rel_v1 = _write_apt_repo_dist(repo_dir, [deb_v1], suite="stable")
    armored_pub, real_fpr = _generate_real_gpg_key_and_sign(gpg_home, rel_v1)
    (repo_dir / "repo.asc").write_text(armored_pub, encoding="utf-8")

    with _serve_dir(repo_dir) as (repo_url, _srv):
        ops_env, rootfs, sources_dir, keyrings_dir, cfg = _create_strict_signed_apt_env(
            tmp_path / "sys", allow_insecure=False
        )
        repo_env = RepoEnv(
            sources_dir=sources_dir,
            keyrings_dir=keyrings_dir,
            policy=NetPolicy(require_https=False, allow_loopback=True),
            sleep_fn=lambda _s: None,
        )
        add_repo(
            RepoAddRequest(
                name="e2e-hold",
                uri=repo_url,
                suite="stable",
                components=("main",),
                key_url=f"{repo_url}/repo.asc",
                key_fingerprint=real_fpr,
            ),
            env=repo_env,
        )
        assert op_update(cfg, env=ops_env)["updated"] is True
        inst = op_install(InstallRequest(("pkg-holdable",)), cfg, env=ops_env)
        assert inst["installed"] == 1

        deb_v2 = _build_deb_with_payload(
            build_dir, name="pkg-holdable", version="2.0.0"
        )
        rel_v2 = _write_apt_repo_dist(repo_dir, [deb_v1, deb_v2], suite="stable")
        _sign_release_with_existing_key(gpg_home, rel_v2)
        for cached_file in (tmp_path / "sys" / "apt-state" / "lists").glob(
            "*InRelease*"
        ):
            cached_file.unlink()
        assert op_update(cfg, env=ops_env)["upgradable"] == 1

        held = op_hold(HoldRequest(("pkg-holdable",)), cfg, env=ops_env)
        assert held["changed"] == ["pkg-holdable"]
        assert held["held_count"] == 1

        probe = SystemProbe(
            sources_list_path=tmp_path / "sys" / "apt-etc" / "sources.list",
            sources_dir=sources_dir,
            keyrings_dir=keyrings_dir,
            lock_paths=(),
            extra_dpkg_args=ops_env.extra_dpkg_args,
        )
        listed = view_list("held", probe=probe)
        assert listed["count"] == 1
        assert listed["items"][0]["name"] == "pkg-holdable"
        assert listed["items"][0]["version"] == "1.0.0"
        assert view_context(cfg, probe)["held_count"] == 1

        def _sim_runner(spec: Any) -> subprocess.CompletedProcess[str]:
            patched = type(spec)(
                args=(spec.args[0], *ops_env.extra_apt_args, *spec.args[1:]),
                timeout_sec=spec.timeout_sec,
                env=spec.env,
            )
            return ops_env.runner_env.runner(patched)

        held_plan = simulate_plan(PlanRequest("upgrade"), cfg, runner=_sim_runner)
        assert "pkg-holdable" not in held_plan.to_upgrade
        assert "pkg-holdable" in held_plan.kept_back

        with pytest.raises(MyAptError) as exc_miss:
            op_hold(HoldRequest(("not-installed-e2e",)), cfg, env=ops_env)
        assert exc_miss.value.exit_code == ExitCode.USAGE_ERROR
        assert view_list("held", probe=probe)["count"] == 1

        unheld = op_unhold(HoldRequest(("pkg-holdable",)), cfg, env=ops_env)
        assert unheld["changed"] == ["pkg-holdable"]
        assert unheld["held_count"] == 0
        assert view_list("held", probe=probe)["count"] == 0

        upg = op_upgrade(UpgradeRequest(), cfg, env=ops_env)
        assert upg["upgraded"] == 1
        data_txt = (
            rootfs / "usr" / "share" / "myapt-e2e" / "pkg-holdable.txt"
        ).read_text(encoding="utf-8")
        assert data_txt == "pkg-holdable=2.0.0\n"


@pytest.mark.integration
def test_req028_e2e_trixie_and_resolute_ppa_matrix(tmp_path: Path) -> None:
    """REQ-028: Offline E2E PPA Release probe + zstd .deb + real op_update/op_install on trixie & resolute."""
    repo_dir = tmp_path / "ppa-srv"
    build_dir = tmp_path / "build"
    gpg_home = tmp_path / "gnupg"
    deb_pkg = _build_deb_with_payload(
        build_dir, name="pkg-matrix", version="1.0.0", compression="zstd"
    )
    ppa_root = repo_dir / "sinfallas" / "stuff" / "ubuntu"
    rel_noble = _write_apt_repo_dist(ppa_root, [deb_pkg], suite="noble")
    rel_resolute = _write_apt_repo_dist(ppa_root, [deb_pkg], suite="resolute")
    armored_pub, real_fpr = _generate_real_gpg_key_and_sign(gpg_home, rel_noble)
    _sign_release_with_existing_key(gpg_home, rel_resolute)

    trixie_os = tmp_path / "os-trixie"
    trixie_os.write_text(
        'ID=debian\nVERSION_ID="13"\nVERSION_CODENAME=trixie\n', encoding="utf-8"
    )
    resolute_os = tmp_path / "os-resolute"
    resolute_os.write_text(
        'ID=ubuntu\nVERSION_ID="26.04"\nVERSION_CODENAME=resolute\nUBUNTU_CODENAME=resolute\n',
        encoding="utf-8",
    )

    with _serve_launchpad_stub(
        repo_dir,
        api_path="/1.0/~sinfallas/+archive/ubuntu/stuff",
        expected_fpr=real_fpr,
        armored_key=armored_pub,
    ) as base_url:
        for label, os_file, expected_suite, expected_source in (
            ("trixie", trixie_os, "noble", "non_ubuntu_probe"),
            ("resolute", resolute_os, "resolute", "ubuntu_autodetect"),
        ):
            ops_env, rootfs, sources_dir, keyrings_dir, cfg = (
                _create_strict_signed_apt_env(
                    tmp_path / f"sys-{label}", allow_insecure=False
                )
            )
            repo_env = RepoEnv(
                os_release_path=os_file,
                sources_list_path=tmp_path
                / f"sys-{label}"
                / "apt-etc"
                / "sources.list",
                sources_dir=sources_dir,
                keyrings_dir=keyrings_dir,
                policy=NetPolicy(require_https=False, allow_loopback=True),
                launchpad_api_base=base_url,
                ppa_archive_base=base_url,
                keyserver_base=base_url,
                sleep_fn=lambda _s: None,
            )
            res = add_ppa(PpaAddRequest("sinfallas/stuff"), MyAptConfig(), env=repo_env)
            assert res["suite"] == expected_suite
            assert res["suite_source"] == expected_source
            assert res["fingerprint"] == real_fpr
            src_path = Path(res["sources_file"])
            key_path = Path(res["keyring_file"])
            assert (src_path.stat().st_mode & 0o777) == 0o644
            assert (key_path.stat().st_mode & 0o777) == 0o644
            assert "Trusted:" not in src_path.read_text(encoding="utf-8")

            upd = op_update(cfg, env=ops_env)
            assert upd["updated"] is True
            inst = op_install(InstallRequest(("pkg-matrix",)), cfg, env=ops_env)
            assert inst["installed"] == 1
            assert (
                rootfs / "usr" / "share" / "myapt-e2e" / "pkg-matrix.txt"
            ).read_text(encoding="utf-8") == "pkg-matrix=1.0.0\n"
