# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Real infrastructure, packaging, manpage, compose, and mutmut gate contract tests."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

import pytest

from myapt import __version__
from myapt._cli_parser import build_parser
from myapt.config import render_default_toml
from myapt.errors import ExitCode


def _load_mutmut_gates() -> Any:
    spec = importlib.util.spec_from_file_location(
        "mutmut_gates_mod", Path("mutmut_gates.py").resolve()
    )
    assert spec is not None
    assert spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_infra_compose_hardening_and_live_offline_isolation() -> None:
    """Verify docker-compose.qa.yml enforces Rule Zero and the live runtime is truly offline."""
    compose = Path("docker-compose.qa.yml").read_text(encoding="utf-8")
    assert "network_mode: none" in compose
    assert "read_only: true" in compose
    assert "- ALL" in compose
    assert "no-new-privileges:true" in compose
    assert 'restart: "no"' in compose
    assert "@sha256:" in compose
    assert ".:/app:ro" in compose

    if os.environ.get("QA_OFFLINE") == "1":
        for tool in ("apt-get", "dpkg", "dpkg-deb", "dpkg-query", "gpg", "openssl"):
            assert shutil.which(tool) is not None, f"Missing required QA binary: {tool}"
        with pytest.raises(OSError, match=r"Network is unreachable|Errno"):
            socket.create_connection(("1.1.1.1", 80), timeout=1)


def test_infra_makefile_never_silently_skips_integration_or_scripts() -> None:
    """Makefile qa-integration, qa-scripts-test, and qa-deb enforce fail-closed Rule Zero."""
    mk = Path("Makefile").read_text(encoding="utf-8")
    assert "SKIPPED: no tests/integration" not in mk
    assert "tests/integration/*.int.py suites are required" in mk
    assert "tests/scripts/*.bats suites are required" in mk
    assert "QA_DEB_IMAGE ?= ubuntu:24.04" not in mk
    assert "qa-deb:" in mk
    assert "qa-lab:" in mk

    qa_deb_section = mk.split("qa-deb:", 1)[1].split("qa-ci:", 1)[0]
    assert "@sha256:" in qa_deb_section
    assert "--read-only" in qa_deb_section
    assert "--network none" in qa_deb_section
    assert '-u "$(QA_UID):$(QA_GID)"' in qa_deb_section
    assert "--exclude=.git" in qa_deb_section
    assert "if command -v lintian" not in qa_deb_section
    assert "lintian --fail-on error" in qa_deb_section
    assert "dpkg --root=/tmp/rootfs" in qa_deb_section
    assert "--force-script-chrootless" in qa_deb_section
    assert "--purge myapt" in qa_deb_section

    wf = Path(".github/workflows/qa-11x-pr.yml").read_text(encoding="utf-8")
    assert "concurrency:" in wf
    assert "qa-deb-packaging:" in wf
    assert "ubuntu-24.04" in wf
    assert "lintian --fail-on error" in wf
    assert "dpkg --purge myapt" in wf
    assert "qa-trivy-audit:" in wf


def test_infra_version_single_source_parity() -> None:
    """Version must match across __init__, pyproject, changelog, manpage, and CALM model."""
    pyproj = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
    assert pyproj["project"]["version"] == __version__

    changelog = Path("debian/changelog").read_text(encoding="utf-8")
    assert changelog.startswith(f"myapt ({__version__}-")

    manpage = Path("debian/myapt.1").read_text(encoding="utf-8")
    assert f'"myapt {__version__}"' in manpage

    calm = json.loads(Path("architecture/myapt.calm.json").read_text(encoding="utf-8"))
    meta_entry = (
        calm["metadata"][0] if isinstance(calm["metadata"], list) else calm["metadata"]
    )
    assert meta_entry["qa-11x"]["version"] == __version__


def test_infra_manpage_matches_cli_and_exit_codes() -> None:
    """Manpage documents every CLI subcommand, global flag, and exact ExitCode semantics."""
    man = Path("debian/myapt.1").read_text(encoding="utf-8").replace("\\-", "-")
    parser = build_parser()
    subcommands = {
        "capabilities",
        "context",
        "doctor",
        "plan",
        "search",
        "policy",
        "list",
        "update",
        "install",
        "upgrade",
        "remove",
        "autoremove",
        "clean",
        "fix",
        "ppa",
        "repo",
        "init",
        "agent-init",
    }
    help_text = parser.format_help()
    for cmd in subcommands:
        assert cmd in help_text
        assert cmd in man, f"Subcommand '{cmd}' missing from debian/myapt.1"
    for flag in (
        "--config",
        "--version",
        "--no-color",
        "--json",
        "--pretty",
        "--quiet-ok",
        "--max-bytes",
        "--dry-run",
    ):
        assert flag in man, f"Global flag '{flag}' missing from debian/myapt.1"
    for env_var in ("MYAPT_JSON", "MYAPT_READ_ONLY", "MYAPT_CONFIG", "NO_COLOR"):
        assert env_var in man

    # H-06 regression guard: exit 5 is NOT lock timeout; exit 1 covers lock timeout
    assert "5=lock timeout" not in man
    exit_sec = man.split(".SH EXIT STATUS", 1)[1]
    assert "lock timeout" in exit_sec.split(".B 2", 1)[0].lower()
    assert str(int(ExitCode.PARTIAL_OR_MISSING)) in exit_sec
    assert str(int(ExitCode.GUARDRAIL_BLOCKED)) in exit_sec


def test_infra_codeowners_and_debian_packaging_completeness() -> None:
    """CODEOWNERS uses valid user/team handles; debian files & config.toml are consistent."""
    owners_lines = [
        line.strip()
        for line in Path(".github/CODEOWNERS").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert owners_lines
    for line in owners_lines:
        handles = [tok for tok in line.split()[1:] if tok.startswith("@")]
        assert handles
        assert "@tecno-consultores" not in handles

    assert Path("debian/install").read_text(encoding="utf-8").strip() == (
        "config/config.toml etc/myapt"
    )
    assert Path("debian/dirs").read_text(encoding="utf-8").strip() == "var/log/myapt"
    postinst = Path("debian/postinst")
    postrm = Path("debian/postrm")
    assert postinst.is_file()
    assert postinst.stat().st_mode & 0o111
    assert postrm.is_file()
    assert postrm.stat().st_mode & 0o111
    postinst_txt = postinst.read_text(encoding="utf-8")
    postrm_txt = postrm.read_text(encoding="utf-8")
    assert "DPKG_ROOT" in postinst_txt
    assert "! -L" in postinst_txt
    assert "dpkg-statoverride" in postinst_txt
    assert '[ -z "$2" ]' not in postinst_txt
    assert "DPKG_ROOT" in postrm_txt
    assert "! -L" in postrm_txt
    assert "purge)" in postrm_txt
    assert "python3-wheel" in Path("debian/control").read_text(encoding="utf-8")
    rules_txt = Path("debian/rules").read_text(encoding="utf-8")
    assert "execute_after_dh_fixperms:" in rules_txt
    assert "\tchmod 0750 debian/myapt/var/log/myapt" in rules_txt
    assert (
        Path("config/config.toml").read_text(encoding="utf-8") == render_default_toml()
    )


def test_infra_mutmut_gate_counts_all_unkilled_statuses(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """mutmut_gates.py buckets all unrecognized 3.x statuses into unverified and reports stderr."""
    mg = _load_mutmut_gates()
    sample = "\n".join(
        [
            "Header line without separator",
            "m.a: killed",
            "m.b: killed",
            "m.c: killed",
            "m.d: survived",
            "m.e: no tests",
            "m.f: suspicious",
            "m.g: segfault",
            "m.h: not checked",
            "m.i: timeout",
            "m.j: skipped",
            "m.k: interrupted",
            "m.l: check was interrupted by user",
            "m.m: typecheck failed",
        ]
    )
    counts = mg._parse_results(sample)
    assert counts == mg.MutationCounts(killed=3, survived=1, timed_out=1, unverified=8)
    assert counts.total == 13
    assert counts.msi < 50.0
    assert mg._gate_failed(0, 0, counts) != ""
    assert mg._gate_failed(1, 0, mg.MutationCounts(10, 0, 0)) != ""
    assert mg._gate_failed(0, 1, mg.MutationCounts(10, 0, 0)) != ""
    assert mg._gate_failed(0, 0, mg.MutationCounts(0, 0, 0)) != ""
    assert mg._gate_failed(0, 0, mg.MutationCounts(9, 1, 0)) == ""
    assert mg._gate_failed(2, 0, mg.MutationCounts(9, 1, 0)) == ""
    assert mg._gate_failed(2, 0, mg.MutationCounts(8, 2, 0)) != ""
    assert mg._gate_failed(0, 0, mg.MutationCounts(90, 0, 1)) != ""

    monkeypatch.setattr(
        mg,
        "_run_mutmut",
        lambda _b: (0, 0, "m.1: killed\nm.2: killed\n", ""),
    )
    assert mg.main() == 0

    monkeypatch.setattr(
        mg,
        "_run_mutmut",
        lambda _b: (2, 0, "m.1: killed\n" * 9 + "m.10: survived\n", ""),
    )
    assert mg.main() == 0

    monkeypatch.setattr(
        mg,
        "_run_mutmut",
        lambda _b: (0, 0, "m.1: killed\nm.2: typecheck failed\n", ""),
    )
    assert mg.main() == 1

    rlimit_calls: list[tuple[int, tuple[int, int]]] = []
    monkeypatch.setattr(
        mg.resource, "setrlimit", lambda res, lim: rlimit_calls.append((res, lim))
    )
    mg._disable_core_dumps()
    assert rlimit_calls == [(mg.resource.RLIMIT_CORE, (0, 0))]

    capsys.readouterr()
    monkeypatch.setattr(
        mg,
        "_run_mutmut",
        lambda _b: (0, 1, "", "mutmut cache read error\n"),
    )
    assert mg.main() == 1
    assert "mutmut cache read error" in capsys.readouterr().err

    # Verify git tracked scripts have executable permissions
    for sh in Path("scripts").glob("*.sh"):
        assert sh.stat().st_mode & 0o111, f"Script not executable: {sh}"
    assert re.search(
        r"export LC_ALL=C", Path("scripts/verificar-secretos.sh").read_text()
    )
    _ = subprocess  # keep import for explicit check parity
