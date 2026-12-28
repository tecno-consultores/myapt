# 🗺️ Living Roadmap — `myapt`

> **Pattern A Policy (Living Roadmap):** Track only active and planned milestones here. Waves 0–4 (`v0.1.0`, `SPEC-MYAPT-V1-CORE` `22/22` `PASS`, `myapt-lab` `32/32` `PASS`, offline `.deb` + `lintian` `0` errors) and post-audit `0.1.0-2` security hardening have graduated to [`CHANGELOG.md`](CHANGELOG.md).

| Milestone | Scope | Priority | Status | Progress |
| :--- | :--- | :---: | :---: | :---: |
| **v0.1.1 Release & PPA Publish** | Human-authorized `0.1.1` upstream version cut (`3.0 (quilt)` `myapt_0.1.1.orig.tar.*` + `debian/changelog` `0.1.1-1`), push of certified convergence hardening to `origin/main`, and Launchpad PPA `ppa:sinfallas/stuff` upload (`bzr/myapt`) | High | 🚧 In Progress | `75%` |
| **v0.2.0 Enhancements** | Optional APT pinning/hold inspection (`myapt hold/unhold`) and Debian 13 (`trixie`) / Ubuntu `26.04` (`resolute`) matrix verification | Low | ⏳ Planned | `0%` |

## ⏳ Release & Distribution Checklist (Awaiting Explicit Human Authorization)
- [x] Initial `v0.1.0` commit (`fe66f35`) and GitHub Actions CI (`qa-11x-pr.yml`) verified green on `origin/main` + tag `v0.1.0`.
- [x] Post-audit security hardening and real-world E2E/BATS/infra-contract commits (`3a1783c`, `058394c`) pushed to `origin/main`.
- [x] Synchronized `bzr/myapt` through Debian revision `0.1.0-2` (`7b125b2`) for Launchpad PPA `ppa:sinfallas/stuff`.
- [x] Published bilingual documentation in `docs-11x` (`website/docs/myapt/{index,commands}.md`).
- [ ] **Debian `3.0 (quilt)` Upstream Release Prerequisite (`0.1.1-1`, Curia `D-03`):** Because `debian/source/format` is `3.0 (quilt)` and `0.1.0` (`myapt_0.1.0.orig.tar.*`) is already packaged at `0.1.0-2`, cutting the next Launchpad PPA release after upstream code changes requires a human-authorized bump to upstream `0.1.1` (`pyproject.toml`, `src/myapt/__init__.py`, `debian/myapt.1`, `architecture/myapt.calm.json`), a fresh `myapt_0.1.1.orig.tar.*`, and `debian/changelog` entry `0.1.1-1`.
- [ ] Push certified convergence hardening commits to `origin/main`, tag `v0.1.1`, sync `bzr/myapt` (`0.1.1-1`) to Launchpad PPA `ppa:sinfallas/stuff`, and verify remote recipe builds on Ubuntu `24.04` (`noble`) and `26.04` (`resolute`).
