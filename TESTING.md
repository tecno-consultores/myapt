# 🛡️ Testing Strategy & Scoreboard (`TESTING.md`) — `myapt`

- **QA-11X Tier:** `enterprise`
- **Stacks:** `python` (pure Python `3.11+` stdlib, `dependencies = []`, `.deb`-only via `ppa:sinfallas/stuff`)
- **Specs Directory:** `specs/` (`SPEC-MYAPT-V1-CORE` ratified via `/grill-me`, `REQ-001`..`REQ-022`, `requireFeatureSpecs: true`)
- **Rule Zero:** All linters, unit tests, real offline APT integration tests, mutation gates, `.deb`/`lintian` builds, Trivy scans, CALM validations, and `myapt-lab` runs execute strictly inside serialized non-root ephemeral Docker containers (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --network none`).

## Release Certification Scoreboard (`v0.1.0` — Waves 0–4 Certified)

| Gate | Command / Harness (Docker Rule Zero) | Result | Key Metrics |
| :--- | :--- | :---: | :--- |
| **SDD Conformance** | `specs/myapt-v1-core.spec.md` + `certify_11x_gate` | ✅ PASS | **`22/22` `REQ-NNN` `PASS`** (`0` pending, exact `file:L<line>` traced) |
| **Static, Typing & SAST** | `qa-lint` (`verificar-secretos`, `ruff`, `mypy --strict`, `radon cc/mi`, `bandit`, `shellcheck`/`shfmt`) | ✅ PASS | `0` lint/type/SAST errors; `100%` Radon Grade A (`CC<=5`, `MI>=A`) |
| **Unit & Branch Cov** | `qa-unit` (`pytest --cov=src/myapt --cov-branch --cov-fail-under=95`) | ✅ PASS | **`126` passed**, **`97.00%` branch coverage**, `0` warnings |
| **Offline APT Integration** | `qa-integration` (`tests/integration/test_offline_apt.int.py`, `--network none`) | ✅ PASS | **`2/2` real unmocked** local `.deb` repo + parallel staging + `dpkg` install/purge + tamper abort |
| **Mutation Testing** | `qa-mutation` (`mutmut_gates.py`, threshold `>= 85%`) | ✅ PASS | **`MSI = 86.36%`** (`2033/2354` killed, `0` timeouts) |
| **Debian `.deb` & Lintian** | Offline Ubuntu `24.04` (`noble`) `dpkg-buildpackage -us -uc -b` + `lintian --fail-on error` | ✅ PASS | `myapt_0.1.0-1_all.deb` (`Architecture: all`, **`0` Lintian errors**, Guard `G5`, `0` debconf/aria2/gnupg) |
| **Ground-Truth Lab** | `../myapt-lab/harness/run-lab.sh --json all` (`QA-LAB-11X-STD`, `--read-only --cap-drop=ALL --network none`) | ✅ PASS | **`32/32` scenarios `PASS`** (`16s`, `363 B` minified JSON, `0` ANSI, Zero-Footprint SHA-256 verified) |
| **Architecture & STIG** | `validate_calm_architecture` + `audit_security_stig_owasp` + `auditar-infra.sh --static-only` | ✅ PASS | CALM `7` nodes / `9` rels / `3` controls; `0` STIG/OWASP findings; `0` HIGH/CRITICAL Trivy IaC |
| **GitHub Actions CI** | `.github/workflows/qa-11x-pr.yml` | ✅ PASS | Green on `main` (run `5146422...`, `4m34s`) |
