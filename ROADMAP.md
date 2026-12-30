# 🗺️ Living Roadmap — `myapt`

> **Pattern A Policy (Living Roadmap):** Track only active and planned milestones here. Waves 0–4 (`v0.1.0`), convergence hardening (`v0.1.1`), and `SPEC-MYAPT-V02-HOLD` (`v0.2.0` / Debian `0.2.0-1`: `hold`/`unhold`/`list --held` + `trixie`/`resolute` matrix) have graduated to [`CHANGELOG.md`](CHANGELOG.md).

| Milestone | Scope | Priority | Status | Progress |
| :--- | :--- | :---: | :---: | :---: |
| **v0.2.1 Low-Severity Polish** | Optional bounded pass over the `13` deferred `LOW` convergence findings (empty `--config ""`, bare `--max-bytes`, `agent_init` marker order, `errors.py` regex boundaries, read-only `write_log=False`, unused `AptRunOutcome.timed_out`, `.trivy.yaml`/Trove polish) | Low | ⏳ Planned | `0%` |

## ⏳ Post-Release Follow-Up
- [x] Certified `v0.2.0` (`0.2.0-1`) release cut on `origin/main` + tag `v0.2.0` and Launchpad PPA `ppa:sinfallas/stuff` (`bzr/myapt`).
- [x] Updated sibling `myapt-lab` (`../myapt-lab@4edacf2`) to dynamic `myapt.__version__` detection and added `hold`/`unhold` + `trixie`/`resolute` scenarios (`35/35`).
- [ ] Verify remote Launchpad PPA `ppa:sinfallas/stuff` recipe builds for `0.2.0-1` on Ubuntu `24.04` (`noble`) and `26.04` (`resolute`).
- [x] Updated `docs-11x` (`website/docs/myapt/{index,commands}.md`) and `ops-11x-website` (`updatesCatalog.ts`) for `v0.2.0` (`hold`/`unhold`/`list --held`).
