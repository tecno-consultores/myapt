# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Real infrastructure, packaging, manpage, compose, and mutmut gate contract tests."""

from __future__ import annotations

import argparse
import ast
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
from myapt._catalog import GLOBAL_FLAGS, SUBCOMMANDS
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
        for tool in (
            "apt-get",
            "apt-cache",
            "apt-mark",
            "dpkg",
            "dpkg-deb",
            "dpkg-query",
            "gpg",
            "openssl",
        ):
            assert shutil.which(tool) is not None, f"Missing required QA binary: {tool}"
        with pytest.raises(OSError, match=r"Network is unreachable|Errno"):
            socket.create_connection(("1.1.1.1", 80), timeout=1)


def _assert_no_banned_tokens(paths: list[Path], banned: tuple[str, ...]) -> None:
    for path in paths:
        text = path.read_text(encoding="utf-8")
        for tok in banned:
            assert tok not in text, f"Banned Linux packaging token {tok!r} in {path}"


def test_infra_makefile_never_silently_skips_integration_or_scripts() -> None:
    """Makefile enforces fail-closed Rule Zero and Launchpad-exclusive .deb policy (zero local/CI .deb builds)."""
    mk = Path("Makefile").read_text(encoding="utf-8")
    assert "SKIPPED: no tests/integration" not in mk
    assert "tests/integration/*.int.py suites are required" in mk
    assert "tests/scripts/*.bats suites are required" in mk
    assert "qa-static-infra:" in mk
    assert "qa-static-infra" in mk.split("qa-ci:", 1)[1].splitlines()[0]
    assert "qa-lab:" in mk

    banned_pkg_tokens = (
        "dpkg-buildpackage",
        "debuild",
        "nfpm",
        "rpmbuild",
        "Dockerfile.packager",
    )
    assert "qa-deb:" not in mk
    assert "QA_DEB_IMAGE" not in mk
    assert not list(Path(".").glob("Dockerfile.packager*"))
    _assert_no_banned_tokens([Path("Makefile")], banned_pkg_tokens)
    _assert_no_banned_tokens(
        sorted(Path(".github/workflows").glob("*.yml")),
        (*banned_pkg_tokens, "qa-deb-packaging:"),
    )
    _assert_no_banned_tokens(
        sorted(Path("scripts").glob("*.sh")), (*banned_pkg_tokens, "dpkg-deb")
    )

    wf = Path(".github/workflows/qa-11x-pr.yml").read_text(encoding="utf-8")
    assert "concurrency:" in wf
    assert "ubuntu-24.04" in wf
    assert "qa-trivy-audit:" in wf

    auditar = Path("scripts/auditar-infra.sh").read_text(encoding="utf-8")
    assert "--tmpfs '/tmp:size=64M," not in auditar
    assert "--tmpfs '/tmp:size=512M," in auditar
    assert "--memory=2g" in auditar

    sbom_sh = Path("scripts/generar-sbom-cyclonedx.sh").read_text(encoding="utf-8")
    assert "--network none" in sbom_sh
    assert "--memory=2g" in sbom_sh
    assert "--tmpfs /tmp:size=512M," in sbom_sh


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
        "hold",
        "unhold",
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


def test_infra_mutmut_scope_and_also_copy_parity() -> None:
    """[tool.mutmut].only_mutate (14 modules) agrees with CALM, TESTING.md, spec 05, and Makefile."""
    pyproj = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
    mutmut_cfg = pyproj["tool"]["mutmut"]
    only_mutate: list[str] = mutmut_cfg["only_mutate"]
    also_copy: list[str] = mutmut_cfg["also_copy"]

    assert len(only_mutate) == 14
    assert "src/myapt/_hold.py" in only_mutate
    assert ".agents" not in also_copy
    assert "omit" not in pyproj["tool"]["coverage"]["run"]

    calm = json.loads(Path("architecture/myapt.calm.json").read_text(encoding="utf-8"))
    rule_zero = calm["controls"]["rule-zero-ephemeral-docker"]["description"]
    assert f"{len(only_mutate)} modules" in rule_zero

    testing_md = Path("TESTING.md").read_text(encoding="utf-8")
    spec_05 = Path("specs/05-qa-11x-test-pyramid-and-lab.md").read_text(
        encoding="utf-8"
    )
    assert f"`{len(only_mutate)}` security-core modules" in testing_md
    assert f"`{len(only_mutate)}` módulos núcleo de seguridad" in spec_05
    for mod_path in only_mutate:
        mod_name = Path(mod_path).name
        assert Path(mod_path).is_file(), f"Missing mutated module: {mod_path}"
        assert mod_name in testing_md, f"{mod_name} missing from TESTING.md"
        assert mod_name in spec_05, f"{mod_name} missing from spec 05"

    mk = Path("Makefile").read_text(encoding="utf-8")
    qa_mut_section = mk.split("qa-mutation:", 1)[1].split("qa-lab:", 1)[0]
    assert not re.search(r"/app/\.agents(?:\s|$)", qa_mut_section)
    for entry in also_copy:
        assert f"/app/{entry}" in qa_mut_section, (
            f"also_copy entry '{entry}' missing from Makefile qa-mutation cp list"
        )


def test_infra_mutmut_run_strips_pythonpath_and_disables_core_dumps(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_run_mutmut strips PYTHONPATH, invokes exact mutmut args, and sets RLIMIT_CORE=(0, 0)."""
    mg = _load_mutmut_gates()
    monkeypatch.setenv("PYTHONPATH", "/var/empty/leaked-pythonpath")
    rlimit_calls: list[tuple[int, tuple[int, int]]] = []
    monkeypatch.setattr(
        mg.resource, "setrlimit", lambda res, lim: rlimit_calls.append((res, lim))
    )
    recorded: list[tuple[list[str], dict[str, Any]]] = []

    def _fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        recorded.append((cmd, kwargs))
        stdout = "m.1: killed\n" if "results" in cmd else ""
        return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")

    monkeypatch.setattr(mg.subprocess, "run", _fake_run)
    run_rc, res_rc, out, err = mg._run_mutmut("/usr/local/bin/mutmut")
    assert run_rc == 0
    assert res_rc == 0
    assert out == "m.1: killed\n"
    assert err == ""
    assert rlimit_calls == [(mg.resource.RLIMIT_CORE, (0, 0))]
    assert [cmd for cmd, _ in recorded] == [
        ["/usr/local/bin/mutmut", "run", "--max-children", "2"],
        ["/usr/local/bin/mutmut", "results", "--all", "true"],
    ]
    for _cmd, kwargs in recorded:
        assert "PYTHONPATH" not in kwargs["env"]
        assert kwargs["check"] is False


def _extract_subparser_choices(
    parser: argparse.ArgumentParser,
) -> dict[str, argparse.ArgumentParser]:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return dict(action.choices)
    return {}


def _parser_option_strings(parser: argparse.ArgumentParser) -> set[str]:
    return {opt for action in parser._actions for opt in action.option_strings}


def _resolve_catalog_parser(
    root_choices: dict[str, argparse.ArgumentParser],
    entry_name: str,
) -> argparse.ArgumentParser:
    parts = entry_name.split()
    cmd_parser = root_choices[parts[0]]
    if len(parts) == 2 and not parts[1].startswith("-"):
        return _extract_subparser_choices(cmd_parser)[parts[1]]
    return cmd_parser


def _collect_parser_command_names(
    root_choices: dict[str, argparse.ArgumentParser],
) -> set[str]:
    names: set[str] = set()
    for root_name, root_parser in root_choices.items():
        nested = _extract_subparser_choices(root_parser)
        if nested:
            names.update(f"{root_name} {sub_name}" for sub_name in nested)
        else:
            names.add(root_name)
    return names


def _assert_catalog_entry_flags(
    entry: dict[str, Any],
    root_choices: dict[str, argparse.ArgumentParser],
    global_set: set[str],
) -> None:
    name = str(entry["name"])
    cmd_parser = _resolve_catalog_parser(root_choices, name)
    parser_local = _parser_option_strings(cmd_parser) - global_set
    catalog_flags = set(entry["flags"])
    missing = catalog_flags - _parser_option_strings(cmd_parser)
    assert not missing, f"Missing parser flags for '{name}': {sorted(missing)}"
    if not name.startswith("agent-init"):
        extra = parser_local - catalog_flags
        assert not extra, f"Undocumented parser flags for '{name}': {sorted(extra)}"


def test_infra_catalog_subcommands_match_cli_parser() -> None:
    """Bidirectional parity between _catalog, build_parser(), nested subcommands, and MUTATING_COMMANDS."""
    from myapt.safety import MUTATING_COMMANDS

    parser = build_parser()
    root_choices = _extract_subparser_choices(parser)
    global_set = set(GLOBAL_FLAGS) | {"-h", "--help"}
    assert set(GLOBAL_FLAGS) <= _parser_option_strings(parser)

    for entry in SUBCOMMANDS:
        _assert_catalog_entry_flags(entry, root_choices, global_set)
    catalog_names = {str(entry["name"]) for entry in SUBCOMMANDS}
    catalog_mutating = {
        str(entry["name"]) for entry in SUBCOMMANDS if entry["mutating"]
    }
    assert _collect_parser_command_names(root_choices) <= catalog_names
    assert catalog_mutating == set(MUTATING_COMMANDS)


def _resolve_import_from(node: ast.ImportFrom) -> set[str]:
    base = (
        f"myapt.{node.module}"
        if node.level > 0 and node.module
        else ("myapt" if node.level > 0 else (node.module or ""))
    )
    if not base:
        return set()
    mods = {base}
    mods.update(f"{base}.{alias.name}" for alias in node.names if alias.name != "*")
    return mods


def _imported_module_names(src: Path) -> set[str]:
    tree = ast.parse(src.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.update(_resolve_import_from(node))
    return imported


def _forbidden_targets(entries: list[str]) -> set[str]:
    targets: set[str] = set()
    for entry in entries:
        if entry.startswith("src/myapt/"):
            targets.add("myapt." + Path(entry).stem)
        else:
            targets.add(entry.strip("/").replace("/", "."))
    return targets


def _expand_rule_sources(source: str) -> list[Path]:
    src_path = Path(source)
    if src_path.is_file():
        return [src_path]
    return sorted(src_path.glob("*.py")) if src_path.is_dir() else []


def test_infra_ast_boundaries_json_zero_violations() -> None:
    """Verify every import (absolute, from-import, relative, and directory rules) complies with .agents/boundaries.json."""
    cfg = json.loads(Path(".agents/boundaries.json").read_text(encoding="utf-8"))
    rules = next(rs["rules"] for rs in cfg["rules_sets"] if rs["kind"] == "forbidden")
    for rule in rules:
        forbidden = _forbidden_targets(rule["forbidden"])
        for src in _expand_rule_sources(rule["source"]):
            imported = _imported_module_names(src)
            hits = {
                mod
                for mod in imported
                if mod in forbidden or any(mod.startswith(f"{f}.") for f in forbidden)
            }
            assert not hits, f"Boundary violation in {src}: {sorted(hits)}"
