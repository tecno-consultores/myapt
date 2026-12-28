# 🗺️ Living Roadmap — `myapt`

> **Pattern A Policy (Living Roadmap):** Track only active and planned milestones here. Waves 0–4 (`v0.1.0`, `SPEC-MYAPT-V1-CORE` `22/22` `PASS`, `myapt-lab` `32/32` `PASS`), post-audit `0.1.0-2`, and convergence hardening release `v0.1.1` (`0.1.1-1`) have graduated to [`CHANGELOG.md`](CHANGELOG.md).

| Milestone | Scope | Priority | Status | Progress |
| :--- | :--- | :---: | :---: | :---: |
| **v0.1.2 Low-Severity Polish** | Optional bounded pass over the `13` deferred `LOW` convergence findings (empty `--config ""`, bare `--max-bytes`, `agent_init` marker order, `errors.py` regex boundaries, read-only `write_log=False`, unused `AptRunOutcome.timed_out`, `.trivy.yaml`/Trove polish) | Low | ⏳ Planned | `0%` |
| **v0.2.0 Enhancements** | Optional APT pinning/hold inspection (`myapt hold/unhold`) and Debian 13 (`trixie`) / Ubuntu `26.04` (`resolute`) matrix verification | Low | ⏳ Planned | `0%` |

## ⏳ Post-Release Follow-Up
- [x] Certified `v0.1.1` (`0.1.1-1`) release cut on `origin/main` + tag `v0.1.1` and Launchpad PPA `ppa:sinfallas/stuff` (`bzr/myapt`).
- [ ] Verify remote Launchpad PPA `ppa:sinfallas/stuff` recipe builds for `0.1.1-1` on Ubuntu `24.04` (`noble`) and `26.04` (`resolute`).
- [ ] File `SEC-06` update proposals in `docs-11x/propuestas/` and `ops-11x-website/propuestas/` for `v0.1.1` highlights and `D-01` proxy scoping.
