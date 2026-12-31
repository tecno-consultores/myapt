# 🗺️ Living Roadmap — `myapt`

> **Pattern A Policy (Living Roadmap):** Track only active and planned milestones here. Waves 0–4 (`v0.1.0`), convergence hardening (`v0.1.1`), and `SPEC-MYAPT-V02-HOLD` (`v0.2.0` / Debian `0.2.0-1`: `hold`/`unhold`/`list --held` + `trixie`/`resolute` matrix) have graduated to [`CHANGELOG.md`](CHANGELOG.md).

| Milestone | Scope | Priority | Status | Progress |
| :--- | :--- | :---: | :---: | :---: |
| **v0.2.1 Low-Severity Polish** | Bounded single pass over remaining `LOW` convergence findings (`agent_init` marker order, `_queries` 7-space pin regex, `op_remove`/`op_autoremove` dry-run enrichment, `_net_policy` port `:0`, `config._path_present` `os.lstat`, per-request redirect hops, `_proxy_check` SSRF validation, `BrokenPipeError` exit code, `ADR-0002`, CI/manpage/scripts polish) | Low | 🚧 In Progress | `0%` |

## ⏳ Post-Release Follow-Up
- [x] Certified `v0.2.0` (`0.2.0-1`) release cut on `origin/main` + tag `v0.2.0` and Launchpad PPA `ppa:sinfallas/stuff` (`bzr/myapt`).
- [x] Updated sibling `myapt-lab` (`../myapt-lab@4edacf2`) to dynamic `myapt.__version__` detection and added `hold`/`unhold` + `trixie`/`resolute` scenarios (`35/35`).
- [ ] Verify remote Launchpad PPA `ppa:sinfallas/stuff` recipe builds for `0.2.0-1` on Ubuntu `24.04` (`noble`) and `26.04` (`resolute`).
- [x] Updated `docs-11x` (`website/docs/myapt/{index,commands}.md`) and `ops-11x-website` (`updatesCatalog.ts`) for `v0.2.0` (`hold`/`unhold`/`list --held`).
