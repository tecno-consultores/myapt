# 🗺️ Living Roadmap — `myapt`

> **Pattern A Policy (Living Roadmap):** Track only active and planned milestones here. Once a milestone reaches `100%`, summarize user-facing changes under `## [Unreleased]` in [`CHANGELOG.md`](CHANGELOG.md) and graduate it out of this file.

| Milestone | Scope | Priority | Status | Progress |
| :--- | :--- | :---: | :---: | :---: |
| **Wave 0** | Specifications (`SPEC-MYAPT-V1-CORE`) & QA-11X Enterprise Governance | High | 🚧 In Progress | `80%` |
| **Wave 1** | Core CLI, Config, Reporting, Safety Guardrails, Planner & Read-Only Views | High | ⏳ Pending | `0%` |
| **Wave 2** | Pure-Stdlib Parallel/Range Downloader + OpenPGP v4 / DEB822 Repo Engine | High | ⏳ Pending | `0%` |
| **Wave 3** | Non-Interactive APT/dpkg Runner, Lifecycle Ops, `bootstrap` & `agent-init` | High | ⏳ Pending | `0%` |
| **Wave 4** | Launchpad PPA `debian/` (`G5`), Zipapp `.pyz`, `myapt-lab` (`32/32`) & `docs-11x` Proposal | Medium | ⏳ Pending | `0%` |

## 🚧 Wave 0: Specifications & QA-11X Enterprise Governance
- [x] Create `tecno-consultores/myapt` repository (`MIT`, public) and local clone.
- [x] Author complete specification suite under `specs/` (`SPEC-MYAPT-V1-CORE` `REQ-001`..`REQ-024`).
- [x] Configure QA-11X `enterprise` governance (`.qa-11x.json`, `AGENTS.md`, FINOS CALM, boundaries, ADR-0001, `CODEOWNERS`).
- [ ] Obtain human approval promoting `specs/myapt-v1-core.spec.md` from `DRAFT` to `APPROVED` and hydrate Python Rule Zero Docker QA harness (`Makefile`, `docker-compose.qa.yml`, `pyproject.toml`).

## ⏳ Wave 1: Core CLI, Guardrails & Read-Only Views
- [ ] Implement `errors`, `models`, `config`, `reporting`, `safety`, `locks`, `planner`, `views` (`REQ-001`..`005`, `REQ-013`, `REQ-016`..`020`) with `>= 95%` branch coverage.

## ⏳ Wave 2: Pure-Stdlib Parallel Downloader & OpenPGP v4 / DEB822
- [ ] Implement `downloader`, `openpgp`, `repos` (`REQ-006`..`012`, `REQ-023`) and pass `mutmut >= 85%` on critical security/integrity modules.

## ⏳ Wave 3: Non-Interactive Lifecycle, `bootstrap` & `agent-init`
- [ ] Implement `apt_runner`, `ops`, `agent_init`, optional `downloader_aria2` (`REQ-014`, `REQ-015`, `REQ-021`, `REQ-024`) and offline real-APT integration suite.

## ⏳ Wave 4: Packaging (`ppa:sinfallas/stuff`), `myapt-lab` & Ecosystem Closure
- [ ] Build `Architecture: all` `.deb` (`G5`) + `myapt.pyz`, certify `myapt-lab` (`32/32`), register in `ops-11x-ecosystem`, and submit proposal to `docs-11x/propuestas/`.
