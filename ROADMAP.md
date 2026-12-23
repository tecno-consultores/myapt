# 🗺️ Living Roadmap — `myapt`

> **Pattern A Policy (Living Roadmap):** Track only active and planned milestones here. Once a milestone reaches `100%`, summarize user-facing changes under `## [Unreleased]` in [`CHANGELOG.md`](CHANGELOG.md) and graduate it out of this file.

| Milestone | Scope | Priority | Status | Progress |
| :--- | :--- | :---: | :---: | :---: |
| **Wave 0** | Approved Specifications (`SPEC-MYAPT-V1-CORE`), QA-11X Enterprise Governance & Launchpad Skeleton | High | 🚧 In Progress | `90%` |
| **Wave 1** | Core CLI, Config, Reporting, Safety Guardrails, Planner & Read-Only Views | High | ⏳ Pending | `0%` |
| **Wave 2** | Pure-Stdlib Parallel/Range Downloader + Anti-SSRF + OpenPGP v4 / Release Probe / DEB822 | High | ⏳ Pending | `0%` |
| **Wave 3** | Non-Interactive APT/dpkg Runner, Lifecycle Ops (`install --update --clean`) & `agent-init` | High | ⏳ Pending | `0%` |
| **Wave 4** | Launchpad PPA Release (`bzr/myapt`, `G5`), `myapt-lab` (`32/32`) & `docs-11x` Proposal | Medium | ⏳ Pending | `0%` |

## 🚧 Wave 0: Approved Specs, Governance & Launchpad Skeleton
- [x] Create `tecno-consultores/myapt` repository (`MIT`, public) and local clone.
- [x] Author and ratify `SPEC-MYAPT-V1-CORE` (`REQ-001`..`REQ-022`) after `/grill-me`.
- [x] Configure QA-11X `enterprise` governance (`.qa-11x.json`, `AGENTS.md`, FINOS CALM, boundaries, ADR-0001, `CODEOWNERS`).
- [x] Initialize Launchpad Git packaging repository (`~sinfallas/+git/myapt` / `bzr/myapt`).
- [ ] Hydrate Python Rule Zero Docker QA harness (`Makefile`, `docker-compose.qa.yml`, `pyproject.toml`, `lefthook.yml`) at Wave 1 start.

## ⏳ Wave 1: Core CLI, Guardrails & Read-Only Views
- [ ] Implement `errors`, `models`, `config`, `reporting`, `safety`, `locks`, `planner`, `views` (`REQ-001`..`005`, `REQ-013`, `REQ-015`..`019`) with `>= 95%` branch coverage.

## ⏳ Wave 2: Pure-Stdlib Parallel Downloader, Anti-SSRF & OpenPGP v4 / DEB822
- [ ] Implement `net_guard`, `downloader`, `openpgp`, `repos` (`REQ-006`..`012`, `REQ-022`) and pass `mutmut >= 85%` on critical security/integrity modules.

## ⏳ Wave 3: Non-Interactive Lifecycle (`install --update --clean`) & `agent-init`
- [ ] Implement `apt_runner`, `ops`, `agent_init` (`REQ-014`, `REQ-020`) and offline real-APT integration suite.

## ⏳ Wave 4: Packaging (`ppa:sinfallas/stuff`), `myapt-lab` & Ecosystem Closure
- [ ] Sync `bzr/myapt` (`Architecture: all`, `G5`), certify `myapt-lab` (`32/32`), register in `ops-11x-ecosystem`, and submit proposal to `docs-11x/propuestas/`.
