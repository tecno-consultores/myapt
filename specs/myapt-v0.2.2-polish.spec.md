<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Feature Spec: `myapt` v0.2.2 — Edge-Case Hardening, Anti-SSRF Polish & CLI Resilience

- **Spec-ID:** SPEC-MYAPT-V022-POLISH
- **Status:** APPROVED
- **Origin:** FORWARD
- **Scope:** `src/myapt/{agent_init,config,_net_policy,net_guard,apt_runner,_queries,_sources,_sysinfo,ops,repos,views,cli,__init__}.py`, `debian/{changelog,myapt.1}`, `docs/adr/0002-pure-stdlib-architecture.md`, `tests/unit/test_v022_polish.unit.py`, `CHANGELOG.md`, `pyproject.toml`, `architecture/myapt.calm.json`
- **Updated:** 2026-12-31

> **Status:** `APPROVED` by explicit user authorization on `2026-12-31` (A1 *"todo lo pendiente"* including `myapt v0.2.2` polish release).

---

## 1. Requirements (EARS)

- **REQ-029** `[MUST]` (`Unwanted`): WHEN `agent_init` updates marker-delimited sections OR `write_default_config` writes a default configuration file, THE SYSTEM SHALL reject inverted markers (`end < start`), reject empty `--write` paths and directory targets, and use atomic `os.lstat` in `_path_present` so dangling symlinks are detected fail-closed.
- **REQ-030** `[MUST]` (`Unwanted`): WHEN validating URLs, HTTP redirects, or `myapt doctor` proxy endpoints (`_net_policy.py`, `net_guard.py`, `views.py`), THE SYSTEM SHALL reject explicit port `:0`, track HTTP redirect hops per `urllib.request.Request` via `weakref.WeakKeyDictionary` in `SafeRedirectHandler` (preventing cross-request hop bleed), and validate active proxy URLs against the anti-SSRF policy.
- **REQ-031** `[MUST]` (`Event-Driven`): WHEN executing APT/dpkg diagnostics, queries, source parsing, or dry-run operations (`apt_runner.py`, `_queries.py`, `_sources.py`, `_sysinfo.py`, `ops.py`, `repos.py`, `cli.py`), THE SYSTEM SHALL forward `extra_dpkg_args` to `dpkg --audit`, parse 7-space `apt-cache policy` indentation, ignore indented comments in `/etc/os-release`, check `dpkg-deb --help` returncode before assuming zstd support, skip dotfiles in `sources.list.d`, match PPA conflicts case-insensitively, enrich `remove`/`autoremove` dry-run `disk_delta_bytes` cleanly, and preserve the real exit code on `BrokenPipeError`.
- **REQ-032** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL maintain `>= 95%` branch coverage (`288/288` unit tests, `97.34%` branch coverage), `radon cc` Grade A (`<= 5`), `mypy --strict`, Ruff/Bandit/ShellCheck `0` errors, targeted `mutmut MSI >= 85%` (`85.10%` across `config`, `_net_policy`, `net_guard`), `35/35` `myapt-lab` Ground-Truth PASS, refreshed Graphify AST, and full `0.2.2` / `0.2.2-1` manifest & Launchpad parity.

---

## 2. Out of Scope (Anti-YAGNI)

- Adding external runtime dependencies (`dependencies = []` remains pure Python `3.11+` stdlib).
- Building `.deb` packages outside Launchpad.net `ppa:sinfallas/stuff`.

---

## 3. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-029 | MUST | PASS | `src/myapt/agent_init.py:1`, `src/myapt/config.py:1` | `tests/unit/test_v022_polish.unit.py:1` | Marker ordering, empty/dir `--write` guard, atomic `os.lstat` |
| REQ-030 | MUST | PASS | `src/myapt/_net_policy.py:1`, `src/myapt/net_guard.py:1`, `src/myapt/views.py:1` | `tests/unit/test_v022_polish.unit.py:1` | Port `:0` reject, `WeakKeyDictionary` redirect counter, doctor proxy SSRF |
| REQ-031 | MUST | PASS | `src/myapt/apt_runner.py:1`, `src/myapt/_queries.py:1`, `src/myapt/_sources.py:1`, `src/myapt/_sysinfo.py:1`, `src/myapt/ops.py:1`, `src/myapt/repos.py:1`, `src/myapt/cli.py:1` | `tests/unit/test_v022_polish.unit.py:1` | `extra_dpkg_args`, 7-space policy, os-release, zstd rc, dotfiles, PPA case, BrokenPipe |
| REQ-032 | MUST | PASS | `pyproject.toml:1`, `debian/changelog:1`, `architecture/myapt.calm.json:1`, `CHANGELOG.md:1` | `tests/unit/test_v022_polish.unit.py:3` | `288/288` (`97.34%` branch), `85.10%` targeted mutmut, `35/35` `myapt-lab` PASS |
