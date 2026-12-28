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
        head_status_override: dict[str, int] | None = None,
    ) -> None:
        self.published_suites = published_suites
        self.api_fingerprint = api_fingerprint
        self.key_payload = key_payload
        self.keyserver_flaky_once = keyserver_flaky_once
        self.head_status_override = (
            {} if head_status_override is None else dict(head_status_override)
        )
        self.ks_hits = 0


class _UpstreamServer(http.server.ThreadingHTTPServer):
    state: _UpstreamState


class _UpstreamHandler(http.server.BaseHTTPRequestHandler):
    server: _UpstreamServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: object) -> None:
        _ = (format, args)

    def do_HEAD(self) -> None:
        suite = self.path.rsplit("/ubuntu/dists/", 1)[-1].removesuffix("/Release")
        code = self.server.state.head_status_override.get(suite)
        if code is None:
            code = 200 if suite in self.server.state.published_suites else 404
        self.send_response(code)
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
    head_status_override: dict[str, int] | None = None,
) -> Iterator[str]:
    server = _UpstreamServer(("127.0.0.1", 0), _UpstreamHandler)
    server.state = _UpstreamState(
        published_suites=published_suites,
        api_fingerprint=api_fingerprint,
        key_payload=key_payload,
        keyserver_flaky_once=keyserver_flaky_once,
        head_status_override=head_status_override,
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
        sources_list_path=tmp_path / "sources.list",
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

        # Ubuntu derivative (Linux Mint with UBUNTU_CODENAME=noble) selects noble, NOT focal (E-14)
        env_mint = _make_repo_env(
            tmp_path / "mint",
            base,
            os_release="ID=linuxmint\nVERSION_CODENAME=wilma\nUBUNTU_CODENAME=noble\n",
            zstd_supported=True,
        )
        res_mint = add_ppa(
            PpaAddRequest("sinfallas/stuff"), MyAptConfig(), env=env_mint
        )
        assert res_mint["suite"] == "noble"
        assert res_mint["suite_source"] == "ubuntu_derivative_autodetect"

        # E-15: PPA slug collision (a-b/c vs a/b-c) & '+' sanitization
        env_col = _make_repo_env(tmp_path / "col", base)
        r1 = add_ppa(PpaAddRequest("a-b/c"), MyAptConfig(), env=env_col)
        r2 = add_ppa(PpaAddRequest("a/b-c"), MyAptConfig(), env=env_col)
        assert r1["sources_file"] != r2["sources_file"]
        remove_ppa("a/b-c", env=env_col)
        assert Path(r1["sources_file"]).exists()
        assert not Path(r2["sources_file"]).exists()

        r_plus = add_ppa(PpaAddRequest("owner/gcc+14"), MyAptConfig(), env=env_col)
        assert "+" not in Path(r_plus["sources_file"]).name
        assert remove_ppa("owner/gcc+14", env=env_col)["key_removed"] is True

        # OMI-01: Conflicting unmanaged PPA with different Signed-By is rejected
        env_conf = _make_repo_env(tmp_path / "conf", base)
        env_conf.sources_dir.mkdir(parents=True, exist_ok=True)
        (env_conf.sources_dir / "ubuntu-ppa.sources").write_text(
            "Types: deb\nURIs: https://ppa.launchpadcontent.net/sinfallas/stuff/ubuntu\n"
            "Suites: noble\nComponents: main\nSigned-By: /etc/apt/keyrings/other.gpg\n",
            encoding="utf-8",
        )
        with pytest.raises(MyAptError) as exc_conf:
            add_ppa(PpaAddRequest("sinfallas/stuff"), MyAptConfig(), env=env_conf)
        assert exc_conf.value.exit_code == ExitCode.USAGE_ERROR

        # BUG-15: dry_run remove reports key_removed=False when keyring file is absent
        res_ub = add_ppa(PpaAddRequest("sinfallas/stuff"), MyAptConfig(), env=env_ub)
        assert res_ub["suite"] == "noble"
        assert res_ub["suite_source"] == "ubuntu_autodetect"
        Path(res_ub["keyring_file"]).unlink()
        assert (
            remove_ppa("sinfallas/stuff", dry_run=True, env=env_ub)["key_removed"]
            is False
        )
        rm_all = remove_ppa("sinfallas/stuff", keep_key=False, env=env_ub)
        assert rm_all["key_removed"] is False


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

        # H-01 & E-23: DEB822 injection via newline/space or credentials in --uri rejected
        for bad_uri in (
            f"{base}/repo\nTrusted: yes",
            f"{base}/repo {base}/other",
            "http://user:dummy-pass-9@127.0.0.1:9/repo",
        ):
            with pytest.raises(MyAptError) as exc_uri:
                add_repo(
                    RepoAddRequest(
                        name="bad-uri",
                        uri=bad_uri,
                        suite="noble",
                        components=("main",),
                        key_file=str(local_key),
                    ),
                    env=env,
                )
            assert exc_uri.value.exit_code in (
                ExitCode.USAGE_ERROR,
                ExitCode.NETWORK_INTEGRITY_ERROR,
            )

        # H-02: Keyserver smuggling a second armored key block is rejected with 0 files written
        rogue_armored, _ = _make_valid_v4_key(0x55)
        with _upstream_stub_server(
            published_suites=set(),
            api_fingerprint=fpr,
            key_payload=(armored + rogue_armored).encode("utf-8"),
        ) as smuggle_base:
            env_sm = _make_repo_env(tmp_path / "smuggle", smuggle_base)
            with pytest.raises(MyAptError) as exc_sm:
                add_repo(
                    RepoAddRequest(
                        name="smuggled",
                        uri=f"{smuggle_base}/repo",
                        suite="noble",
                        components=("main",),
                        key_url=f"{smuggle_base}/repo.asc",
                        key_fingerprint=fpr,
                    ),
                    env=env_sm,
                )
            assert exc_sm.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
            assert not env_sm.keyrings_dir.exists()

        # Hermetic CLI dispatch wiring for repo add + partial update failure (exit 5) + remove
        cfg = tmp_path / "cfg.toml"
        cfg.write_text("[defaults]\nmax_bytes = 4096\n", encoding="utf-8")
        cfg.chmod(0o644)
        monkeypatch.setattr("myapt.cli.RepoEnv", lambda: env)
        monkeypatch.setattr(
            "myapt.config._check_root_owner_and_group", lambda *_a: None
        )
        monkeypatch.setattr("os.geteuid", lambda: 0)
        rc = main(
            [
                "--config",
                str(cfg),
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

        # E-36: If post-add op_update fails, CLI returns exit 5 with added repo data
        def fail_update(*_a: object, **_k: object) -> dict[str, object]:
            raise MyAptError(ExitCode.GENERIC_ERROR, "apt update failed")

        monkeypatch.setattr("myapt.cli.op_update", fail_update)
        rc_part = main(
            [
                "--config",
                str(cfg),
                "repo",
                "add",
                "cli-live",
                "--uri",
                f"{base}/cli",
                "--suite",
                "noble",
                "--components",
                "main",
                "--key-file",
                str(local_key),
                "--json",
            ],
            env={},
        )
        assert rc_part == ExitCode.PARTIAL_OR_MISSING
        part_doc = json.loads(capsys.readouterr().out)
        assert part_doc["data"]["updated"] is False
        assert part_doc["data"]["name"] == "cli-live"

        rc_rm_cli = main(
            [
                "--config",
                str(cfg),
                "repo",
                "remove",
                "cli-live",
                "--keep-key",
                "--json",
            ],
            env={},
        )
        assert rc_rm_cli == 0
        assert json.loads(capsys.readouterr().out)["data"]["key_removed"] is False


def test_req010_req012_deb822_io_and_upstream_edge_cases(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cover DEB822 rollback, symlink refusal, local key bounds, and malformed upstream JSON."""
    from myapt._deb822_io import (
        Deb822Spec,
        ensure_single_line_field,
        read_local_key_nofollow,
        render_deb822,
        stage_temp_0644,
        write_key_and_sources,
    )
    from myapt.repos import _parse_launchpad_fingerprint

    with pytest.raises(MyAptError) as exc_nl:
        ensure_single_line_field("URIs", "https://example.com\nTrusted: yes")
    assert exc_nl.value.exit_code == ExitCode.USAGE_ERROR
    assert "URIs" in exc_nl.value.message
    with pytest.raises(MyAptError) as exc_cr:
        ensure_single_line_field("Suites", "noble\r")
    assert exc_cr.value.exit_code == ExitCode.USAGE_ERROR
    with pytest.raises(MyAptError) as exc_ctl:
        ensure_single_line_field("Components", "main\x1f")
    assert exc_ctl.value.exit_code == ExitCode.USAGE_ERROR
    with pytest.raises(MyAptError) as exc_del:
        ensure_single_line_field("Components", "main\x7f")
    assert exc_del.value.exit_code == ExitCode.USAGE_ERROR

    rendered_plain = render_deb822(
        Deb822Spec("https://example.com", "noble", ("main", "universe"), Path("/k.asc"))
    )
    assert rendered_plain == (
        "Types: deb\n"
        "URIs: https://example.com\n"
        "Suites: noble\n"
        "Components: main universe\n"
        "Signed-By: /k.asc\n"
    )
    rendered_arch = render_deb822(
        Deb822Spec(
            "https://example.com",
            "noble",
            ("main",),
            Path("/k.asc"),
            arch="amd64",
        )
    )
    assert "Architectures: amd64\n" in rendered_arch

    sym_dst = tmp_path / "sym.sources"
    sym_dst.symlink_to(tmp_path / "missing")
    with pytest.raises(MyAptError) as exc_sym:
        stage_temp_0644(sym_dst, "Types: deb\n")
    assert exc_sym.value.exit_code == ExitCode.USAGE_ERROR
    assert "symlink" in exc_sym.value.message.lower()

    # E-33: Rollback restores previous keyring when sources os.replace fails
    armored, fpr = _make_valid_v4_key(0x21)
    armored2, _ = _make_valid_v4_key(0x22)
    kp = tmp_path / "k.asc"
    sp = tmp_path / "r.sources"
    write_key_and_sources(kp, armored, sp, "Types: deb\n")
    real_os_replace = __import__("os").replace
    call_n = {"n": 0}

    def fail_second_replace(src: Path, dst: Path) -> None:
        call_n["n"] += 1
        if call_n["n"] == 2:
            raise OSError("simulated-disk-full")
        real_os_replace(src, dst)

    monkeypatch.setattr("myapt._deb822_io.os.replace", fail_second_replace)
    with pytest.raises(MyAptError) as exc_rb:
        write_key_and_sources(kp, armored2, sp, "Types: deb\n")
    assert exc_rb.value.exit_code == ExitCode.GENERIC_ERROR
    assert kp.read_text(encoding="utf-8") == armored

    # Local key size cap, bad UTF-8, missing file
    huge_key = tmp_path / "huge.asc"
    huge_key.write_bytes(b"A" * (2 * 1024 * 1024 + 5))
    with pytest.raises(MyAptError) as exc_hk:
        read_local_key_nofollow(huge_key)
    assert exc_hk.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    bad_utf = tmp_path / "bad.asc"
    bad_utf.write_bytes(b"\xff\xfe")
    with pytest.raises(MyAptError) as exc_bu:
        read_local_key_nofollow(bad_utf)
    assert exc_bu.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    with pytest.raises(MyAptError) as exc_mk:
        read_local_key_nofollow(tmp_path / "absent.asc")
    assert exc_mk.value.exit_code == ExitCode.USAGE_ERROR

    # Upstream Launchpad API error branches (non-JSON, non-dict, missing fpr, bad fpr)
    for bad_body in (b"{bad", b"[1,2]", b"{}", b'{"signing_key_fingerprint":"bad"}'):
        with pytest.raises(MyAptError) as exc_lp:
            _parse_launchpad_fingerprint(bad_body, "owner/ppa")
        assert exc_lp.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR

    # add_repo validation edge cases (both key sources, bad suite/components/arch, key_file+fpr)
    local_k = tmp_path / "local.asc"
    local_k.write_text(armored, encoding="utf-8")
    env_val = _make_repo_env(tmp_path / "val", "http://127.0.0.1:9")
    for bad_req in (
        RepoAddRequest(
            "r", "http://127.0.0.1:9", "BAD SUITE", ("main",), key_file=str(local_k)
        ),
        RepoAddRequest("r", "http://127.0.0.1:9", "noble", (), key_file=str(local_k)),
        RepoAddRequest(
            "r",
            "http://127.0.0.1:9",
            "noble",
            ("main",),
            arch="BAD!",
            key_file=str(local_k),
        ),
        RepoAddRequest(
            "r",
            "http://127.0.0.1:9",
            "noble",
            ("main",),
            key_url="http://127.0.0.1:9/k",
            key_file=str(local_k),
        ),
    ):
        with pytest.raises(MyAptError) as exc_vr:
            add_repo(bad_req, env=env_val)
        assert exc_vr.value.exit_code == ExitCode.USAGE_ERROR

    ok_k = add_repo(
        RepoAddRequest(
            "pinned-local",
            "http://127.0.0.1:9/repo",
            "noble",
            ("main",),
            key_file=str(local_k),
            key_fingerprint=fpr,
            dry_run=True,
        ),
        env=env_val,
    )
    assert ok_k["fingerprint"] == fpr


def test_req010_req011_suite_traversal_and_codename_fallback(
    tmp_path: Path,
) -> None:
    """REQ-010/011: Suite traversal blocked and missing VERSION_CODENAME falls back cleanly."""
    armored, fpr = _make_valid_v4_key(0x61)
    local_key = tmp_path / "k.asc"
    local_key.write_text(armored, encoding="utf-8")

    env_trav = _make_repo_env(tmp_path / "trav", "http://127.0.0.1:9")
    for bad_suite in (
        "a/../../etc",
        "..",
        "a/..",
        "a..b",
        "/noble",
        "noble/",
        "a//b",
        "a/./b",
    ):
        with pytest.raises(MyAptError) as exc_ppa:
            add_ppa(
                PpaAddRequest("owner/ppa", suite=bad_suite),
                MyAptConfig(),
                env=env_trav,
            )
        assert exc_ppa.value.exit_code == ExitCode.USAGE_ERROR

        with pytest.raises(MyAptError) as exc_repo:
            add_repo(
                RepoAddRequest(
                    "trav-repo",
                    "http://127.0.0.1:9/repo",
                    bad_suite,
                    ("main",),
                    key_file=str(local_key),
                ),
                env=env_trav,
            )
        assert exc_repo.value.exit_code == ExitCode.USAGE_ERROR
    assert not env_trav.sources_dir.exists()

    ok_sub = add_repo(
        RepoAddRequest(
            "sec-repo",
            "http://127.0.0.1:9/debian-security",
            "bullseye/updates",
            ("main",),
            key_file=str(local_key),
            dry_run=True,
        ),
        env=env_trav,
    )
    assert ok_sub["suite"] == "bullseye/updates"

    with _upstream_stub_server(
        published_suites={"jammy", "noble"},
        api_fingerprint=fpr,
        key_payload=armored.encode("utf-8"),
    ) as base:
        env_no_vc = _make_repo_env(
            tmp_path / "no-vc",
            base,
            os_release="ID=ubuntu\nUBUNTU_CODENAME=noble\n",
        )
        res_vc = add_ppa(
            PpaAddRequest("sinfallas/stuff", dry_run=True),
            MyAptConfig(),
            env=env_no_vc,
        )
        assert res_vc["suite"] == "noble"
        assert res_vc["suite_source"] == "ubuntu_derivative_autodetect"

        env_neither = _make_repo_env(
            tmp_path / "no-both",
            base,
            os_release="ID=ubuntu\n",
        )
        res_both = add_ppa(
            PpaAddRequest("sinfallas/stuff", dry_run=True),
            MyAptConfig(),
            env=env_neither,
        )
        assert res_both["suite"] == "jammy"
        assert res_both["suite_source"] == "non_ubuntu_probe"


def test_req010_req012_deb822_0755_dir_binary_rollback_and_foreign_preserve(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-010/012: Keyrings dir gets 0755 under umask 0077, binary rollback is lossless, foreign files untouched."""
    import os

    from myapt._deb822_io import stage_temp_0644, write_key_and_sources

    armored, _ = _make_valid_v4_key(0x61)
    armored2, _ = _make_valid_v4_key(0x62)

    old_umask = os.umask(0o077)
    try:
        new_dir = tmp_path / "stig-keyrings"
        staged = stage_temp_0644(new_dir / "myapt-test.asc", armored)
        assert (new_dir.stat().st_mode & 0o777) == 0o755
        assert (staged.stat().st_mode & 0o777) == 0o644
        staged.unlink()
    finally:
        os.umask(old_umask)

    bin_dir = tmp_path / "bin-rb"
    bin_dir.mkdir()
    bin_kp = bin_dir / "k.asc"
    bin_sp = bin_dir / "r.sources"
    raw_binary_key = b"\x99\x01\xff\xfe\x00binary-openpgp-keyring"
    bin_kp.write_bytes(raw_binary_key)
    real_replace = os.replace
    calls = {"n": 0}

    def fail_on_second(src: Path, dst: Path) -> None:
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError("disk full on sources")
        real_replace(src, dst)

    monkeypatch.setattr("myapt._deb822_io.os.replace", fail_on_second)
    with pytest.raises(MyAptError) as exc_bin_rb:
        write_key_and_sources(bin_kp, armored2, bin_sp, "Types: deb\n")
    assert exc_bin_rb.value.exit_code == ExitCode.GENERIC_ERROR
    assert bin_kp.read_bytes() == raw_binary_key

    calls2 = {"n": 0}

    def fail_second_and_third(src: Path, dst: Path) -> None:
        calls2["n"] += 1
        if calls2["n"] >= 2:
            raise OSError("persistent disk error")
        real_replace(src, dst)

    monkeypatch.setattr("myapt._deb822_io.os.replace", fail_second_and_third)
    with pytest.raises(MyAptError):
        write_key_and_sources(bin_kp, armored2, bin_sp, "Types: deb\n")
    assert not list(bin_dir.glob(".myapt-apt-*"))
    monkeypatch.setattr("myapt._deb822_io.os.replace", real_replace)

    env_foreign = _make_repo_env(tmp_path / "foreign", "http://127.0.0.1:9")
    env_foreign.sources_dir.mkdir(parents=True, exist_ok=True)
    env_foreign.keyrings_dir.mkdir(parents=True, exist_ok=True)
    foreign_src = env_foreign.sources_dir / "custom.sources"
    foreign_key = env_foreign.keyrings_dir / "custom.asc"
    foreign_src.write_text("Types: deb\n", encoding="utf-8")
    foreign_key.write_text("foreign-key\n", encoding="utf-8")
    with pytest.raises(MyAptError) as exc_for:
        remove_repo("custom", env=env_foreign)
    assert exc_for.value.exit_code == ExitCode.PARTIAL_OR_MISSING
    assert foreign_src.read_text(encoding="utf-8") == "Types: deb\n"
    assert foreign_key.read_text(encoding="utf-8") == "foreign-key\n"


class _FailReadHandle:
    def __init__(self, fd: int) -> None:
        self._fd = fd

    def fileno(self) -> int:
        return self._fd

    def read(self, _n: int = -1) -> bytes:
        raise OSError("simulated-io-error")

    def __enter__(self) -> _FailReadHandle:
        return self

    def __exit__(self, *_a: object) -> None:
        import os

        os.close(self._fd)


def test_req012_read_local_key_nofollow_rejects_dir_and_read_oserror(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-012: read_local_key_nofollow rejects directories and maps read OSError."""
    from myapt._deb822_io import read_local_key_nofollow

    key_dir = tmp_path / "key-as-dir"
    key_dir.mkdir()
    with pytest.raises(MyAptError) as exc_dir:
        read_local_key_nofollow(key_dir)
    assert exc_dir.value.exit_code == ExitCode.USAGE_ERROR
    assert "regular file" in exc_dir.value.message

    real_file = tmp_path / "real.asc"
    real_file.write_text("placeholder", encoding="utf-8")
    monkeypatch.setattr(
        "myapt._deb822_io.os.fdopen",
        lambda fd, _mode="rb": _FailReadHandle(fd),
    )
    with pytest.raises(MyAptError) as exc_rd:
        read_local_key_nofollow(real_file)
    assert exc_rd.value.exit_code == ExitCode.USAGE_ERROR


def test_req012_write_key_and_sources_replace_rollback_exact(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-012: write_key_and_sources skips rollback on 1st fail and unlinks on 2nd fail."""
    import os

    from myapt._deb822_io import write_key_and_sources

    armored, _ = _make_valid_v4_key(0x31)
    kp1 = tmp_path / "first-fail" / "k.asc"
    sp1 = tmp_path / "first-fail" / "r.sources"
    kp1.parent.mkdir()
    kp1.write_bytes(b"existing-untouched-key")
    monkeypatch.setattr("myapt._deb822_io._read_backup_bytes", lambda _p: None)

    def _fail_first_replace(_src: Path, _dst: Path) -> None:
        raise OSError("first-replace-failed")

    monkeypatch.setattr("myapt._deb822_io.os.replace", _fail_first_replace)
    with pytest.raises(MyAptError) as exc_first:
        write_key_and_sources(kp1, armored, sp1, "Types: deb\n")
    assert exc_first.value.exit_code == ExitCode.GENERIC_ERROR
    assert kp1.read_bytes() == b"existing-untouched-key"
    monkeypatch.undo()

    kp2 = tmp_path / "fresh-rb" / "k.asc"
    sp2 = tmp_path / "fresh-rb" / "r.sources"
    real_replace = os.replace
    n_calls = {"n": 0}

    def _fail_second_fresh(src: Path, dst: Path) -> None:
        n_calls["n"] += 1
        if n_calls["n"] == 2:
            raise OSError("second-replace-failed")
        real_replace(src, dst)

    monkeypatch.setattr("myapt._deb822_io.os.replace", _fail_second_fresh)
    with pytest.raises(MyAptError) as exc_sec:
        write_key_and_sources(kp2, armored, sp2, "Types: deb\n")
    assert exc_sec.value.exit_code == ExitCode.GENERIC_ERROR
    assert not kp2.exists()
    assert not sp2.exists()


def test_req010_req012_repos_probe_stem_conflict_fingerprint_and_symlink_remove(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-010..012: Probe HTTP errors, stem reuse, sources.list conflict, fingerprint_verified, symlink unlink."""
    armored, fpr = _make_valid_v4_key(0x52)

    # 1. Non-404/410 probe status (403/503) raises NETWORK_INTEGRITY_ERROR; 410 is unpublished
    with _upstream_stub_server(
        published_suites={"jammy"},
        api_fingerprint=fpr,
        key_payload=armored.encode("utf-8"),
        head_status_override={"noble": 403, "focal": 410},
    ) as base:
        env_403 = _make_repo_env(tmp_path / "p403", base)
        with pytest.raises(MyAptError) as exc_403:
            add_ppa(PpaAddRequest("sinfallas/stuff"), MyAptConfig(), env=env_403)
        assert exc_403.value.exit_code == ExitCode.NETWORK_INTEGRITY_ERROR
        assert exc_403.value.data["http_status"] == 403

        env_410 = _make_repo_env(
            tmp_path / "p410",
            base,
            os_release="ID=debian\nVERSION_CODENAME=bookworm\n",
        )
        res_410 = add_ppa(
            PpaAddRequest("sinfallas/stuff", dry_run=True),
            MyAptConfig(),
            env=env_410,
        )
        assert res_410["suite"] == "jammy"

    # 2. Disambiguated stem is reused on re-add after colliding default PPA is removed
    with _upstream_stub_server(
        published_suites={"noble"},
        api_fingerprint=fpr,
        key_payload=armored.encode("utf-8"),
    ) as base:
        env_stem = _make_repo_env(tmp_path / "stem", base)
        add_ppa(PpaAddRequest("a-b/c"), MyAptConfig(), env=env_stem)
        r_dis = add_ppa(PpaAddRequest("a/b-c"), MyAptConfig(), env=env_stem)
        assert Path(r_dis["sources_file"]).name == "myapt-ppa-a_b-c.sources"
        remove_ppa("a-b/c", env=env_stem)
        r_readd = add_ppa(PpaAddRequest("a/b-c"), MyAptConfig(), env=env_stem)
        assert r_readd["sources_file"] == r_dis["sources_file"]
        assert not (env_stem.sources_dir / "myapt-ppa-a-b-c.sources").exists()

        # 3. Conflict in sources.list detected even when sources.list.d does not exist
        env_sl = _make_repo_env(tmp_path / "slist", base)
        env_sl.sources_list_path.write_text(
            "deb https://ppa.launchpadcontent.net/sinfallas/stuff/ubuntu noble main\n",
            encoding="utf-8",
        )
        assert not env_sl.sources_dir.exists()
        with pytest.raises(MyAptError) as exc_sl:
            add_ppa(PpaAddRequest("sinfallas/stuff"), MyAptConfig(), env=env_sl)
        assert exc_sl.value.exit_code == ExitCode.USAGE_ERROR
        assert exc_sl.value.data["conflicting_file"] == str(env_sl.sources_list_path)

        # 4. add_repo sets fingerprint_verified=False when --key-file has no --key-fingerprint
        local_key = tmp_path / "unpinned.asc"
        local_key.write_text(armored, encoding="utf-8")
        res_unpinned = add_repo(
            RepoAddRequest(
                "unpinned",
                f"{base}/repo",
                "noble",
                ("main",),
                key_file=str(local_key),
                dry_run=True,
            ),
            env=env_stem,
        )
        assert res_unpinned["fingerprint_verified"] is False
        res_pinned = add_repo(
            RepoAddRequest(
                "pinned",
                f"{base}/repo",
                "noble",
                ("main",),
                key_file=str(local_key),
                key_fingerprint=fpr,
                dry_run=True,
            ),
            env=env_stem,
        )
        assert res_pinned["fingerprint_verified"] is True

    # 5. Dangling symlinks are detected and removed; unlink OSError raises GENERIC_ERROR
    env_sym = _make_repo_env(tmp_path / "sym-rm", "http://127.0.0.1:9")
    env_sym.sources_dir.mkdir(parents=True)
    env_sym.keyrings_dir.mkdir(parents=True)
    dangling_src = env_sym.sources_dir / "myapt-ppa-a_b-c.sources"
    dangling_key = env_sym.keyrings_dir / "myapt-ppa-a_b-c.asc"
    dangling_src.symlink_to(tmp_path / "missing-target-src")
    dangling_key.symlink_to(tmp_path / "missing-target-key")

    dry_sym = remove_ppa("a/b-c", dry_run=True, env=env_sym)
    assert dry_sym["key_removed"] is True
    assert dry_sym["sources_file"] == str(dangling_src)

    real_unlink = Path.unlink

    def _fail_unlink(self: Path, missing_ok: bool = False) -> None:
        if self == dangling_src:
            raise PermissionError("cannot unlink")
        real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", _fail_unlink)
    with pytest.raises(MyAptError) as exc_ul:
        remove_ppa("a/b-c", env=env_sym)
    assert exc_ul.value.exit_code == ExitCode.GENERIC_ERROR

    monkeypatch.setattr(Path, "unlink", real_unlink)
    removed_sym = remove_ppa("a/b-c", env=env_sym)
    assert removed_sym["key_removed"] is True
    assert not dangling_src.is_symlink()
    assert not dangling_key.is_symlink()


def test_req009_req010_d01_add_ppa_ignores_private_download_proxy(
    tmp_path: Path,
) -> None:
    """REQ-009 / D-01 OPT-B: add_ppa ignores [download].proxy (no private proxy inheritance)."""
    from myapt.models import DownloadConfig

    armored, fpr = _make_valid_v4_key(0x5A)
    with _upstream_stub_server(
        published_suites={"noble"},
        api_fingerprint=fpr,
        key_payload=armored.encode("utf-8"),
    ) as base:
        env = _make_repo_env(tmp_path / "d01-optb", base)
        cfg = MyAptConfig(download=DownloadConfig(proxy="http://192.168.1.10:3142"))
        result = add_ppa(PpaAddRequest("sinfallas/stuff", dry_run=True), cfg, env=env)
        assert result["ppa"] == "sinfallas/stuff"
        assert result["suite"] == "noble"
        assert result["fingerprint"] == fpr
