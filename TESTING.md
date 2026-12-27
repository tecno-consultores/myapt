# 🛡️ Testing Strategy & Scoreboard (`TESTING.md`) — `myapt`

- **QA-11X Tier:** `enterprise`
- **Stacks:** `python` (pure Python `3.11+` stdlib, `dependencies = []`, `.deb`-only via `ppa:sinfallas/stuff`)
- **Specs Directory:** `specs/` (`SPEC-MYAPT-V1-CORE` ratified via `/grill-me`, `REQ-001`..`REQ-022`, `requireFeatureSpecs: true`)
- **Rule Zero:** All linters, unit tests, real offline APT/TLS/CLI/`.deb` integration tests, BATS script tests, mutation gates, `.deb`/`lintian` builds, static IaC guardrails, CALM validations, and `myapt-lab` runs execute strictly inside serialized non-root ephemeral Docker containers (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --network none`, `docker-compose.qa.yml` mounted `.:/app:ro`).

## Release Certification Scoreboard (`0.1.0` + Post-Audit Security & Real-World E2E Hardening)

| Gate | Command / Harness (Docker Rule Zero) | Result | Key Metrics |
| :--- | :--- | :---: | :--- |
| **SDD Conformance** | `specs/myapt-v1-core.spec.md` + `certify_11x_gate` | ✅ PASS | **`22/22` `REQ-NNN` `PASS`** (`0` pending, exact `file:L<line>` anchors verified) |
| **Static, Typing & SAST** | `qa-lint` (`verificar-secretos`, `ruff check/format`, `mypy --strict`, `radon cc/mi`, `bandit`, `shellcheck`/`shfmt`) | ✅ PASS | `0` secrets (`54` files), `0` lint/type/SAST errors (`27` source files); `100%` Radon Grade A (`CC<=5`, `MI>=A`) |
| **Unit & Infra Contracts** | `qa-unit` (`pytest --cov=src/myapt --cov-branch --cov-fail-under=95`) | ✅ PASS | **`141` passed**, **`95.92%` branch coverage**, `0` warnings (includes `test_infra_contracts.unit.py` for compose/Makefile/manpage/version/`mutmut_gates`) |
| **QA Scripts (BATS)** | `qa-scripts-test` (`tests/scripts/scripts.bats` in `sinfallas/base-bash-qa`) | ✅ PASS | **`4/4` PASS** (`verificar-secretos.sh`, `auditar-infra.sh --static-only`, `limpieza.sh` sibling isolation) |
| **Offline Real E2E Integration** | `qa-integration` (`tests/integration/*.int.py`, `--network none`) | ✅ PASS | **`9/9` real unmocked PASS** (GPG-signed APT repo + tampered `InRelease` fail-closed + `Range >= 2 MiB` + `plan` + `upgrade`/`autoremove`/`fix`; real HTTPS/TLS/SNI/CA; real `fcntl` `/proc/locks`; real loopback proxy; `python3 -m myapt` subprocess; `.deb` `dpkg --root`/`--purge`; real slow-socket timeout + 429/502 exhaustion) |
| **Mutation Testing** | `qa-mutation` (`mutmut_gates.py`, `9` modules, threshold `>= 85%`) | ✅ PASS | **`MSI = 85.93%`** (`2547/2964` killed, `0` timeouts, `0` not checked, `0` other unkilled) |
| **Debian `.deb` Packaging** | `tests/integration/test_real_world_e2e.int.py` + `make qa-deb` (`dpkg-buildpackage`/`lintian` offline Ubuntu `24.04`) | ✅ PASS | Real `dpkg-deb` + `dpkg --root` install/`postinst`/conffile/entrypoint/`dpkg --purge` verified in `qa-integration`; `0` Lintian errors on `myapt_0.1.0-1_all.deb` (`Architecture: all`, Guard `G5`) |
| **Ground-Truth Lab** | `make qa-lab` (`../myapt-lab/harness/run-lab.sh --json all`, `--read-only --cap-drop=ALL --network none`) | ✅ PASS | **`32/32` scenarios `PASS`** (`17s`, `zero_footprint: true`, `0` ANSI, upstream SHA-256 verified) |
| **Architecture & STIG/IaC** | `validate_calm_architecture` + `audit_security_stig_owasp` + `auditar-infra.sh --static-only` | ✅ PASS | CALM `7` nodes / `9` rels / `3` controls; `0` STIG/OWASP findings (`59` files); static IaC guardrails PASS (offline `--static-only`; full Trivy DB scan requires network) |
| **GitHub Actions CI** | `.github/workflows/qa-11x-pr.yml` | ✅ PASS | Green on `origin/main` (`v0.1.0`); workflow extended with `qa-scripts-test`, `auditar-infra.sh --static-only`, and dedicated `qa-11x-mutation` job |
