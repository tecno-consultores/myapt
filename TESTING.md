# 🛡️ Testing Strategy & Scoreboard (`TESTING.md`) — `myapt`

- **QA-11X Tier:** `enterprise`
- **Stacks:** `python` (pure Python `3.11+` stdlib, `dependencies = []`, `.deb`-only via `ppa:sinfallas/stuff`)
- **Specs Directory:** `specs/` (`SPEC-MYAPT-V1-CORE` ratified via `/grill-me`, `REQ-001`..`REQ-022`, `requireFeatureSpecs: true`)
- **Rule Zero:** All linters, unit tests, real offline APT integration tests, mutation gates, Trivy scans, CALM validations, and `myapt-lab` runs execute strictly inside serialized non-root ephemeral Docker containers (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --network none`).

## Current Wave Status (Wave 0 — Approved Specs & Governance Baseline)

- `validate_calm_architecture(architecture/myapt.calm.json)` — verified `PASS`.
- `certify_11x_gate` (`DOCS_ONLY` baseline) — verified `PASS`.
- Code & Docker QA harness (`Makefile`, `docker-compose.qa.yml`, `pyproject.toml`, `tests/`) activate in Wave 1 alongside flipping `SPEC-MYAPT-V1-CORE` to `Status: APPROVED`.

## Planned Verification Gates (Waves 1–4)

- **Static & SAST:** `ruff` (`C901 <= 5`, `PLR0913 <= 4`, `PLR0911 <= 4`), `mypy --strict`, `bandit`, `trivy fs/config` (`0 HIGH/CRITICAL`).
- **Unit (`tests/unit/*.unit.py`):** `pytest --cov=src/myapt --cov-branch --cov-fail-under=95` with literal `REQ-NNN` traceability tokens (`REQ-001`..`REQ-022`).
- **Mutation (`mutmut_gates.py`):** `>= 85%` mutation score on `safety.py`, `openpgp.py`, `net_guard.py`, `downloader.py`, `planner.py`, and `config.py`.
- **Integration (`tests/integration/*.int.py`):** Unmocked offline local `.deb` repository + `apt-get --print-uris` + parallel stdlib download + same-FS staging + `dpkg` install inside isolated container (`--network none`).
- **Ground-Truth Lab (`myapt-lab`):** `QA-LAB-11X-STD` `32/32` scenarios PASS (`--network none --read-only --cap-drop=ALL`, `--json <= 2 KB`, `0` ANSI, Zero-Footprint SHA-256).
