<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Feature Spec: `myapt` v0.2.0 — Package Hold/Unhold & Debian 13 / Ubuntu 26.04 Matrix

- **Spec-ID:** SPEC-MYAPT-V02-HOLD
- **Status:** APPROVED
- **Origin:** FORWARD
- **Scope:** `src/myapt/{_cli_parser,_catalog,_hold,_queries,models,reporting,safety,ops,views,cli,repos}.py`, `debian/myapt.1`, `tests/unit/`, `tests/integration/`
- **Updated:** 2026-12-30

> **Status:** `APPROVED` by human authorization on `2026-12-28` (`qa-11x-spec-driven`).

---

## 1. Requirements (EARS)

- **REQ-023** `[MUST]` (`Event-driven`): WHEN a user invokes `myapt list --held [--limit N] [--json]`, THE SYSTEM SHALL query installed package hold selections read-only via `dpkg-query` (zero external dependencies beyond `dpkg`), return sorted held package items (`name`, `version`, `arch`) capped to `--limit` (default `50`) and `--max-bytes` (default `4096`), and succeed under `MYAPT_READ_ONLY=1` and HostGrid enrollment with `0` filesystem writes.
- **REQ-024** `[MUST]` (`Event-driven`): WHEN an authorized root user invokes `myapt hold <pkg...>` or `myapt unhold <pkg...>` (supporting `[--dry-run]`, `[--quiet-ok]`, `[--allow-managed-host]`, `[--json]`), THE SYSTEM SHALL validate every package specifier against `REQ-005`, inspect current hold status via `dpkg-query`, apply changes non-interactively via `apt-mark hold|unhold` (unless `--dry-run`), and emit a structured envelope containing `changed`, `already_in_state`, `held_count`, `dry_run`, and `log_path` (preserving `--quiet-ok <= 512 B`).
- **REQ-025** `[MUST]` (`Unwanted`): IF `myapt hold` or `myapt unhold` is invoked while `MYAPT_READ_ONLY=1` or `[safety].read_only = true` is active, OR with `euid != 0`, OR on a HostGrid-enrolled host (`/etc/hostgrid/agent.json` detected fail-closed via `os.stat()`) without `--allow-managed-host`, THEN THE SYSTEM SHALL abort prior to executing `apt-mark` with exit code `6` (`ExitCode.GUARDRAIL_BLOCKED`) and `0` state mutations.
- **REQ-026** `[MUST]` (`Unwanted`): IF any package passed to `myapt hold <pkg...>` or `myapt unhold <pkg...>` fails `REQ-005` validation OR is not currently installed in `dpkg` (`install ok installed`), THEN THE SYSTEM SHALL fail closed with exit code `2` (`ExitCode.USAGE_ERROR`), report the exact missing/invalid package names in `data["missing"]` / `errors[]`, and mutate `0` package selections.
- **REQ-027** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL expose `"held_count": <int>` in `myapt context --json` (preserving the `<= 4096 B` payload budget), expose `hold`, `unhold`, and `list --held` in `myapt capabilities --json` and `debian/myapt.1`, and retain `0` runtime external dependencies (`dependencies = []`).
- **REQ-028** `[SHOULD]` (`Event-driven`): WHEN running on or targeting Debian `13` (`trixie`) or Ubuntu `26.04` (`resolute`), THE SYSTEM SHALL accurately detect `ID`/`VERSION_CODENAME`/`UBUNTU_CODENAME`, enforce `zstd` compatibility checks, resolve PPA fallback suites deterministically, and pass automated unit and offline unmocked APT integration tests covering both `trixie` and `resolute` fixtures.

---

## 2. Out of Scope (Anti-YAGNI)

- Authoring, editing, or deleting `/etc/apt/preferences.d/*` APT pin-priority files (deferred to a future `v0.3.0` spec if ever requested).
- Reading, writing, or mutating HostGrid server/agent patch plans (`HostGrid` remains strictly decoupled via `/etc/hostgrid/agent.json` and CLI exit code `6`).
- Adding any runtime dependency outside Python `3.11+` stdlib + standard Debian `apt`/`dpkg` binaries (`apt-mark` is part of the core `apt` package).
- Building `.deb` packages on GitHub Actions (`.deb` construction remains exclusive to Launchpad.net `ppa:sinfallas/stuff`).

---

## 3. Contracts & Behavioral Invariants

- **CLI Surface:**
  - Read-only: `myapt list --held [--limit 50]` (added to the mutually exclusive flag group of `myapt list`).
  - Mutating: `myapt hold <pkg...> [--allow-managed-host]` and `myapt unhold <pkg...> [--allow-managed-host]`.
- **HostGrid Day-2 Governance (`OPS-DEPLOY-GATE-01`):** `hold` and `unhold` alter package upgrade eligibility on managed hosts and are therefore added to `HOSTGRID_DAY2_BLOCKED` (`exit 6` unless `--allow-managed-host`).
- **Non-TTY Safety:** Unlike `remove`/`autoremove`, `hold` and `unhold` do not remove packages and do not require `--yes`, while still enforcing `MYAPT_READ_ONLY=1`, `[safety].read_only`, `euid == 0`, and HostGrid Day-2 guards.
- **Real-World Behavioral Proof:** Must include an unmocked offline integration test in `tests/integration/test_real_world_e2e.int.py` installing a real `.deb`, running `myapt hold`, proving `myapt list --held` and `myapt context` report the hold AND real `apt-get -s upgrade` keeps the held package back, then running `myapt unhold` and proving real `myapt upgrade` upgrades it.

---

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-023 | MUST | PASS | `src/myapt/_queries.py:L447` | `tests/unit/test_hold.unit.py` | Read-only `list --held` via `dpkg-query` + Multi-Arch sorting + `--limit`/`MYAPT_READ_ONLY=1` + unmocked E2E |
| REQ-024 | MUST | PASS | `src/myapt/_hold.py:L90` | `tests/integration/test_real_world_e2e.int.py` | Non-interactive `apt-mark hold`/`unhold` (`DPkg::Lock::Timeout`), `--dry-run`, idempotent `already_in_state`, `--quiet-ok <= 512 B`, real upgrade `kept_back` E2E |
| REQ-025 | MUST | PASS | `src/myapt/safety.py:L196` | `tests/unit/test_hold.unit.py` | Fail-closed exit `6` under `MYAPT_READ_ONLY=1`, `[safety].read_only`, non-root, and HostGrid Day-2 without `--allow-managed-host` |
| REQ-026 | MUST | PASS | `src/myapt/_hold.py:L79` | `tests/unit/test_hold.unit.py` | Fail-closed exit `2` with `data["missing"]` and `0` mutations on uninstalled/invalid/empty package specs |
| REQ-027 | MUST | PASS | `src/myapt/views.py:L153` | `tests/unit/test_hold.unit.py` | `context.held_count` (`<= 4096 B`), `capabilities` (`hold`/`unhold`/`list --held`), `debian/myapt.1`, `dependencies = []` |
| REQ-028 | SHOULD | PASS | `src/myapt/repos.py:L107` | `tests/integration/test_real_world_e2e.int.py` | Automated unit + unmocked offline E2E matrix for Debian `13` (`trixie`) and Ubuntu `26.04` (`resolute`) `os-release`/`zstd`/PPA probe |
