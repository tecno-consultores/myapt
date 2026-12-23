# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for native Launchpad PPA & signed DEB822 repo manager (REQ-010..012)."""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
import subprocess
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from myapt.cli import main
from myapt.errors import ExitCode, MyAptError
from myapt.models import AptCommandSpec, MyAptConfig, PpaAddRequest, RepoAddRequest
from myapt.net_guard import NetPolicy
from myapt.openpgp import compute_crc24
from myapt.repos import (
    RepoEnv,
    add_ppa,
    add_repo,
    remove_ppa,
    remove_repo,
    validate_ppa_slug,
    validate_repo_name,
)


def _make_valid_v4_key(seed: int = 0x77) -> tuple[str, str]:
    body = bytes([4, 0x65, 0x10, 0x20, 0x30, 1]) + bytes([seed]) * 26
    raw = bytes([0xC6, len(body)]) + body
    crc = compute_crc24(raw).to_bytes(3, "big")
    armored = (
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n"
        f"{base64.b64encode(raw).decode('ascii')}\n"
        f"={base64.b64encode(crc).decode('ascii')}\n"
        "-----END PGP PUBLIC KEY BLOCK-----\n"
    )
    fpr = (
        hashlib.sha1(
            b"\x99" + len(body).to_bytes(2, "big") + body, usedforsecurity=False
        )
        .hexdigest()
        .upper()
    )
    return armored, fpr


class _UpstreamState:
    def __init__(
        self,
        *,
        published_suites: set[str],
        api_fingerprint: str | None,
        key_payload: bytes,
        keyserver_flaky_once: bool,
    ) -> None:
        self.published_suites = published_suites
        self.api_fingerprint = api_fingerprint
        self.key_payload = key_payload
        self.keyserver_flaky_once = keyserver_flaky_once
        self.ks_hits = 0


class _UpstreamServer(http.server.ThreadingHTTPServer):
    state: _UpstreamState


class _UpstreamHandler(http.server.BaseHTTPRequestHandler):
    server: _UpstreamServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: object) -> None:
        _ = (format, args)

    def do_HEAD(self) -> None:
        for suite in self.server.state.published_suites:
            if self.path.endswith(f"/ubuntu/dists/{suite}/Release"):
                self.send_response(200)
                self.end_headers()
                return
        self.send_response(404)
        self.end_headers()

    def _serve_api(self) -> None:
        fpr = self.server.state.api_fingerprint
        if fpr is None:
            self.send_response(404)
            self.end_headers()
            return
        body = json.dumps({"signing_key_fingerprint": fpr}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def _serve_key(self) -> None:
        st = self.server.state
        st.ks_hits += 1
        if st.keyserver_flaky_once and st.ks_hits == 1:
            self.send_response(503)
            self.end_headers()
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(st.key_payload)

    def do_GET(self) -> None:
        if self.path.startswith("/1.0/~"):
            self._serve_api()
            return
        if self.path.startswith("/pks/lookup") or self.path == "/repo.asc":
            self._serve_key()
            return
        self.send_response(404)
        self.end_headers()


@contextmanager
def _upstream_stub_server(
    *,
    published_suites: set[str],
    api_fingerprint: str | None,
    key_payload: bytes,
    keyserver_flaky_once: bool = False,
) -> Iterator[str]:
    server = _UpstreamServer(("127.0.0.1", 0), _UpstreamHandler)
    server.state = _UpstreamState(
        published_suites=published_suites,
        api_fingerprint=api_fingerprint,
        key_payload=key_payload,
        keyserver_flaky_once=keyserver_flaky_once,
    )
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


def _make_repo_env(
    tmp_path: Path,
    base_url: str,
    *,
    os_release: str = "ID=ubuntu\nVERSION_CODENAME=noble\n",
    zstd_supported: bool = True,
) -> RepoEnv:
    tmp_path.mkdir(parents=True, exist_ok=True)
    os_rel = tmp_path / "os-release"
    os_rel.write_text(os_release, encoding="utf-8")

    def runner(spec: AptCommandSpec) -> subprocess.CompletedProcess[str]:
        if spec.args[:2] == ("dpkg", "--version"):
            ver = "version 1.22.6" if zstd_supported else "version 1.20.9"
            return subprocess.CompletedProcess(list(spec.args), 0, ver, "")
        out = "gzip, xz, zstd" if zstd_supported else "gzip, xz"
        return subprocess.CompletedProcess(list(spec.args), 0, out, "")

    return RepoEnv(
        os_release_path=os_rel,
        sources_dir=tmp_path / "sources.list.d",
        keyrings_dir=tmp_path / "keyrings",
        policy=NetPolicy(require_https=False, allow_loopback=True),
        launchpad_api_base=base_url,
        ppa_archive_base=base_url,
        keyserver_base=base_url,
        runner=runner,
        sleep_fn=lambda _s: None,
    )


def test_req010_ppa_add_ubuntu_and_debian_probe_and_remove(tmp_path: Path) -> None:
    """REQ-010 / REQ-012: ppa add probes Release, checks zstd, verifies v4 key, writes 0644 DEB822."""
    armored, fpr = _make_valid_v4_key()
    with _upstream_stub_server(
        published_suites={"jammy", "noble"},
        api_fingerprint=fpr,
        key_payload=armored.encode("utf-8"),
        keyserver_flaky_once=True,
    ) as base:
        # Debian 12 with zstd probes focal (404) -> jammy (200)
        env = _make_repo_env(
            tmp_path / "deb",
            base,
            os_release="ID=debian\nVERSION_CODENAME=bookworm\n",
            zstd_supported=True,
        )
        res = add_ppa(PpaAddRequest("ondrej/php"), MyAptConfig(), env=env)
        assert res["suite"] == "jammy"
        assert res["suite_source"] == "non_ubuntu_probe"
        assert res["fingerprint_verified"] is True

        src_file = Path(res["sources_file"])
        key_file = Path(res["keyring_file"])
        assert (src_file.stat().st_mode & 0o777) == 0o644
        assert (key_file.stat().st_mode & 0o777) == 0o644
        deb822 = src_file.read_text(encoding="utf-8")
        assert f"Signed-By: {key_file}" in deb822
        assert "Trusted: yes" not in deb822

        # remove_ppa with --keep-key preserves keyring
        rm_keep = remove_ppa("ondrej/php", keep_key=True, env=env)
        assert rm_keep["key_removed"] is False
        assert not src_file.exists()
        assert key_file.exists()

        # Re-add on Ubuntu autodetect + full remove
        env_ub = _make_repo_env(tmp_path / "ub", base)
        dry = add_ppa(
            PpaAddRequest("sinfallas/stuff", dry_run=True), MyAptConfig(), env=env_ub
        )
        assert dry["dry_run"] is True
        assert not Path(dry["sources_file"]).exists()

        res_ub = add_ppa(PpaAddRequest("sinfallas/stuff"), MyAptConfig(), env=env_ub)
        assert res_ub["suite"] == "noble"
        assert res_ub["suite_source"] == "ubuntu_autodetect"
        rm_all = remove_ppa("sinfallas/stuff", keep_key=False, env=env_ub)
        assert rm_all["key_removed"] is True
        assert not Path(res_ub["keyring_file"]).exists()


def test_req011_ppa_fail_closed_zero_files_written(tmp_path: Path) -> None:
    """REQ-011: Bad slug, 404 suite, missing zstd, API error, or key mismatch writes 0 files."""
    for bad_slug in ("invalid", "Upper/ppa", "owner/ppa/extra", "-bad/ppa"):
        with pytest.raises(MyAptError) as exc_s:
            validate_ppa_slug(bad_slug)
        assert exc_s.value.exit_code == ExitCode.USAGE_ERROR

    armored, fpr = _make_valid_v4_key(0x88)
    wrong_armored, _ = _make_valid_v4_key(0x99)

    # 1. No zstd on jammy -> exit 2, 0 files written
    with _upstream_stub_server(
        published_suites={"jammy"}, api_fingerprint=fpr, key_payload=armored.encode()
    ) as base:
        env_noz = _make_repo_env(tmp_path / "noz", base, zstd_supported=False)
        with pytest.raises(MyAptError) as exc_z:
            add_ppa(
                PpaAddRequest("ondrej/php", suite="jammy"), MyAptConfig(), env=env_noz
            )
        assert exc_z.value.exit_code == ExitCode.USAGE_ERROR
        assert not env_noz.sources_dir.exists()

    # 2. All candidate suites 404 -> exit 2, 0 files written
    with _upstream_stub_server(
        published_suites=set(), api_fingerprint=fpr, key_payload=armored.encode()
    ) as base:
        env_404 = _make_repo_env(tmp_path / "s404", base)
        with pytest.raises(MyAptError) as exc_404:
            add_ppa(PpaAddRequest("ondrej/php"), MyAptConfig(), env=env_404)
        assert exc_404.value.exit_code == ExitCode.USAGE_ERROR
        assert not env_404.sources_dir.exists()

    # 3. Fingerprint mismatch -> exit 4, 0 files written
    with _upstream_stub_server(
        published_suites={"noble"},
        api_fingerprint=fpr,
        key_payload=wrong_armored.encode(),
    ) as base:
        env_mm = _make_repo_env(tmp_path / "mm", base)
        with pytest.raises(MyAptError) as exc_mm:
            add_ppa(PpaAddRequest("ondrej/php"), MyAptConfig(), env=env_mm)
        assert exc_mm.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
        assert not env_mm.keyrings_dir.exists()

    # 4. Launchpad API 404 -> exit 4
    with _upstream_stub_server(
        published_suites={"noble"}, api_fingerprint=None, key_payload=armored.encode()
    ) as base:
        env_api = _make_repo_env(tmp_path / "api", base)
        with pytest.raises(MyAptError) as exc_api:
            add_ppa(PpaAddRequest("ondrej/php"), MyAptConfig(), env=env_api)
        assert exc_api.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR


def test_req012_custom_repo_add_and_remove_and_cli_wiring(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-012: Custom repo add (--key-url+--key-fingerprint or --key-file) and remove."""
    armored, fpr = _make_valid_v4_key(0x44)
    local_key = tmp_path / "docker.asc"
    local_key.write_text(armored, encoding="utf-8")
    symlink_key = tmp_path / "link.asc"
    symlink_key.symlink_to(local_key)

    with pytest.raises(MyAptError) as exc_name:
        validate_repo_name("../bad")
    assert exc_name.value.exit_code == ExitCode.USAGE_ERROR

    with _upstream_stub_server(
        published_suites=set(), api_fingerprint=fpr, key_payload=armored.encode()
    ) as base:
        env = _make_repo_env(tmp_path / "repo", base)
        res_url = add_repo(
            RepoAddRequest(
                name="docker-ce",
                uri=f"{base}/linux/ubuntu",
                suite="noble",
                components=("stable",),
                key_url=f"{base}/repo.asc",
                key_fingerprint=fpr,
                arch="amd64",
            ),
            env=env,
        )
        assert res_url["fingerprint"] == fpr
        src_text = Path(res_url["sources_file"]).read_text(encoding="utf-8")
        assert "Architectures: amd64" in src_text
        assert f"Signed-By: {res_url['keyring_file']}" in src_text

        # --key-file flow + symlink rejection + missing fingerprint error
        res_file = add_repo(
            RepoAddRequest(
                name="pgdg",
                uri=f"{base}/pgdg",
                suite="bookworm",
                components=("main",),
                key_file=str(local_key),
            ),
            env=env,
        )
        assert res_file["fingerprint"] == fpr

        with pytest.raises(MyAptError) as exc_sym:
            add_repo(
                RepoAddRequest(
                    name="sym",
                    uri=f"{base}/pgdg",
                    suite="bookworm",
                    components=("main",),
                    key_file=str(symlink_key),
                ),
                env=env,
            )
        assert exc_sym.value.exit_code == ExitCode.USAGE_ERROR

        with pytest.raises(MyAptError) as exc_nofpr:
            add_repo(
                RepoAddRequest(
                    name="nofpr",
                    uri=f"{base}/pgdg",
                    suite="bookworm",
                    components=("main",),
                    key_url=f"{base}/repo.asc",
                ),
                env=env,
            )
        assert exc_nofpr.value.exit_code == ExitCode.USAGE_ERROR

        # Dry-run remove + real remove + missing exit 5
        assert remove_repo("pgdg", dry_run=True, env=env)["dry_run"] is True
        assert remove_repo("pgdg", env=env)["key_removed"] is True
        with pytest.raises(MyAptError) as exc_miss:
            remove_repo("pgdg", env=env)
        assert exc_miss.value.exit_code == ExitCode.PARTIAL_OR_MISSING

        # CLI dispatch wiring for ppa/repo mutations under root + dry-run
        monkeypatch.setattr("myapt.cli.RepoEnv", lambda: env)
        monkeypatch.setattr("os.geteuid", lambda: 0)
        rc = main(
            [
                "repo",
                "add",
                "cli-repo",
                "--uri",
                f"{base}/cli",
                "--suite",
                "noble",
                "--components",
                "main",
                "--key-file",
                str(local_key),
                "--dry-run",
                "--json",
            ],
            env={},
        )
        assert rc == 0
        assert json.loads(capsys.readouterr().out)["data"]["name"] == "cli-repo"
