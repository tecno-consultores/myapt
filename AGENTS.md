<!-- SPDX-License-Identifier: MIT -->
<!-- QA-11X Standard Governance -->

# 🤖 AI Agent Directives & Technical Governance — `myapt`

<!-- QA_11X_MCP_CONNECTOR_START -->
## 🤖 QA 11X Thin-Repo Connector (`@sinfallas/mcp-qa-11x`)

Project `myapt` enforces **Standard QA-11X** (stacks: `python`, tier: `enterprise`). Do NOT duplicate global skills/rules locally in `.agents/`.

- **Language Policy:** Interact in the user's prompt language; keep CLI help/output/JSON keys, code, commits, and root governance docs strictly in **English** (feature specs under `specs/` follow `specs/myapt-v1-core.spec.md`).
- **Tier & Routing (`qa-11x-architect` + MCP `qa-11x`):** Announce `[QA-11X | Tier: enterprise | Path: <DOCS_ONLY|MICRO_CHANGE|FULL_11X>]` (`.qa-11x.json` v3; `specsDir: "specs"`; `requireFeatureSpecs: true`; sync `CHANGELOG.md`/`TESTING.md`/`ROADMAP.md` pre-commit). Paths: `DOCS_ONLY` (`0` Docker), `MICRO_CHANGE` (`<=3` files), `FULL_11X` (`/plan` + `qa-11x-spec-driven` + `session_flight_recorder`).
- **Gates:** (1) **Rule Zero** — tests/linters/mutation/packaging in non-root ephemeral Docker (`run_ephemeral_qa`/`make`, serialized 1 container at a time; `--rm --restart=no --network none` offline); (2) **AST-First & Objective Critique** — `inspect_ast_blast_radius` before edits, skip praise, verify premises; (3) **`QA-TEST-SYNC-01`** — co-evolve unit (`>=95%` branch), integration (real offline APT), mutation (`>=85%`), and `myapt-lab` (`35/35`); (4) **`QA-GIT-GATE-01`** — `certify_11x_gate`, `clean_workspace_11x` (caches; keep reports/images), local `git commit` only (NEVER auto-`git push`).
<!-- QA_11X_MCP_CONNECTOR_END -->

## Project-Specific Invariants (`myapt`)

- **Specs First (`SPEC-MYAPT-V1-CORE` + `SPEC-MYAPT-V02-HOLD`):** Canonical EARS specs live at `specs/myapt-v1-core.spec.md` (`REQ-001`..`REQ-022`, `Status: APPROVED`, ratified via `/grill-me`) and `specs/myapt-v0.2-hold.spec.md` (`REQ-023`..`REQ-028`, `Status: APPROVED`). Anchor the active `spec_path` in `session_flight_recorder` during `FULL_11X` tasks.
- **Zero External Runtime Dependencies:** Pure Python `3.11+` stdlib only (`dependencies = []`); zero runtime or suggested dependencies on `aria2`, `software-properties-common`, or `gnupg`.
- **Distribution Channel (`.deb`-Only on Launchpad.net):** Build and distribute `.deb` packages exclusively on Launchpad PPA `ppa:sinfallas/stuff` (`bzr/myapt`, `Architecture: all`, Ubuntu `24.04` `setuptools>=61.0` Guard `G5`); **never add `.deb` build targets or jobs (`dpkg-buildpackage`, `qa-deb`) to `Makefile` or GitHub Actions**, no PyPI package, and no standalone `.pyz` zipapp.
- **License & Ecosystem Boundary (`MIT`):** Clean-room implementation (zero code copied from `apt-fast`). Never import code from `HostGrid` (`GPL-3.0-only`) or `mygit` (`GPL-2.0-only`); coordinate strictly via DEB822 files (`Signed-By: /etc/apt/keyrings/myapt-*.asc`) and CLI/JSON contracts.
- **HostGrid Day-2 Respect (`OPS-DEPLOY-GATE-01`):** Preserve detection of `/etc/hostgrid/agent.json` blocking ungoverned `upgrade`/`remove`/`autoremove`/`fix`/`hold`/`unhold` with exit code `6` unless `--allow-managed-host` is explicitly supplied, while permitting `install` and read-only commands.
