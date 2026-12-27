# 🗺️ Living Roadmap — `myapt`

> **Pattern A Policy (Living Roadmap):** Track only active and planned milestones here. Waves 0–4 (`v0.1.0`, `SPEC-MYAPT-V1-CORE` `22/22` `PASS`, `myapt-lab` `32/32` `PASS`, offline `.deb` + `lintian` `0` errors) have graduated to [`CHANGELOG.md`](CHANGELOG.md).

| Milestone | Scope | Priority | Status | Progress |
| :--- | :--- | :---: | :---: | :---: |
| **v0.1.x Release & PPA Publish** | Human-authorized push of post-audit hardening commits to `origin/main`, Launchpad PPA `ppa:sinfallas/stuff` upload (`bzr/myapt`), and `docs-11x` proposal publication | High | 🚧 In Progress | `50%` |
| **v0.2.0 Enhancements** | Optional APT pinning/hold inspection (`myapt hold/unhold`) and Debian 13 (`trixie`) / Ubuntu `26.04` (`resolute`) matrix verification | Low | ⏳ Planned | `0%` |

## ⏳ Release & Distribution Checklist (Awaiting Explicit Human Authorization)
- [x] Initial `v0.1.0` commit (`fe66f35`) and GitHub Actions CI (`qa-11x-pr.yml`) verified green on `origin/main` + tag `v0.1.0`.
- [ ] Push certified post-audit security hardening and real-world E2E/BATS/infra-contract commits to `origin/main` (and tag next patch release when authorized).
- [ ] Sync and push `bzr/myapt` repository to Launchpad PPA `ppa:sinfallas/stuff` and verify remote recipe build on Ubuntu `24.04` (`noble`) and `26.04` (`resolute`).
- [ ] Apply bilingual documentation proposal in `docs-11x` (`propuestas/2026-12-23-myapt-v0-1-0-initial-release.md`) via the dedicated `docs-11x` agent.
