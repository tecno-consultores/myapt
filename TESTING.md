# 🛡️ Testing Strategy & Scoreboard (`TESTING.md`) — `myapt`

- **QA-11X Tier:** `enterprise`
- **Stacks:** `python` (pure Python `3.11+` stdlib, `dependencies = []`, `.deb`-only via `ppa:sinfallas/stuff`)
- **Specs Directory:** `specs/` (`SPEC-MYAPT-V1-CORE` ratified via `/grill-me`, `REQ-001`..`REQ-022`, `requireFeatureSpecs: true`)
- **Rule Zero:** All linters, unit tests, real offline APT integration tests, mutation gates, Trivy scans, CALM validations, and `myapt-lab` runs execute strictly inside serialized non-root ephemeral Docker containers (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --network none`).

## Current Wave Status (Wave 3 — Full Lifecycle, Real Offline APT Integration & 22/22 Certified)

- `SPEC-MYAPT-V1-CORE` (`Status: APPROVED`): **`22/22` requirements `PASS`** (`REQ-001`..`REQ-022` traced to exact `file:L<line>` and verified tests; `0` pending).
- `qa-lint` (`verificar-secretos.sh`, `ruff check`, `ruff format --check`, `mypy --strict`, `radon cc/mi` Grade A, `bandit`) — verified `PASS` in non-root offline Docker.
- `qa-unit` (`pytest --cov=src/myapt --cov-branch --cov-fail-under=95`) — verified `PASS` (`126` passed, **`97.00%` branch coverage**, `0` warnings).
- `qa-integration` (`tests/integration/test_offline_apt.int.py`) — verified `PASS` (`2/2` real unmocked offline `.deb` repo + `apt-get -o Acquire::ForceHash=sha256 --print-uris` + parallel stdlib staging + `dpkg` install/purge + SHA-256 tamper abort under `--network none`).
- `qa-mutation` (`mutmut_gates.py`) — verified `PASS` (`MSI = 86.36%`, `0` timeouts, threshold `>= 85.0%`).
- `certify_11x_gate` (`gate_passed: true`), `validate_calm_architecture`, `audit_security_stig_owasp`, and Graphify AST refresh — verified `PASS`.

## Planned Verification Gates (Waves 1–4)

- **Static & SAST:** `ruff` (`C901 <= 5`, `PLR0913 <= 4`, `PLR0911 <= 4`), `mypy --strict`, `bandit`, `trivy fs/config` (`0 HIGH/CRITICAL`).
- **Unit (`tests/unit/*.unit.py`):** `pytest --cov=src/myapt --cov-branch --cov-fail-under=95` with literal `REQ-NNN` traceability tokens (`REQ-001`..`REQ-022`).
- **Mutation (`mutmut_gates.py`):** `>= 85%` mutation score on `safety.py`, `openpgp.py`, `net_guard.py`, `downloader.py`, `planner.py`, and `config.py`.
- **Integration (`tests/integration/*.int.py`):** Unmocked offline local `.deb` repository + `apt-get --print-uris` + parallel stdlib download + same-FS staging + `dpkg` install inside isolated container (`--network none`).
- **Ground-Truth Lab (`myapt-lab`):** `QA-LAB-11X-STD` `32/32` scenarios PASS (`--network none --read-only --cap-drop=ALL`, `--json <= 2 KB`, `0` ANSI, Zero-Footprint SHA-256).
