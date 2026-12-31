# 🗺️ Living Roadmap — `myapt`

> **Pattern A Policy (Living Roadmap):** Track only active and planned milestones here. Waves 0–4 (`v0.1.0`), convergence hardening (`v0.1.1`), `SPEC-MYAPT-V02-HOLD` (`v0.2.0` / Debian `0.2.0-1`), and QA-11X security hardening (`v0.2.1` / Debian `0.2.1-1`) have graduated to [`CHANGELOG.md`](CHANGELOG.md).

| Milestone | Scope | Priority | Status | Progress |
| :--- | :--- | :---: | :---: | :---: |
| **v0.2.2 Low-Severity Polish** | Bounded single pass over remaining `LOW` convergence findings (`agent_init` marker order, `_queries` 7-space pin regex, `op_remove`/`op_autoremove` dry-run enrichment, `_net_policy` port `:0`, `config._path_present` `os.lstat`, per-request redirect hops, `_proxy_check` SSRF validation, `BrokenPipeError` exit code, `ADR-0002`, CI/manpage/scripts polish) | Low | ⏳ Pending | `0%` |

## ⏳ Post-Release Follow-Up
- [x] Certified `v0.2.1` (`0.2.1-1`) release cut on `origin/main` + tag `v0.2.1` and synced to Launchpad PPA `ppa:sinfallas/stuff` (`bzr/myapt`).
- [x] Updated sibling `myapt-lab` (`v0.2.1`) and verified `35/35` offline scenarios (`zero_footprint: true`) + `8/8` BATS self-tests against `myapt` `v0.2.1`.
- [ ] Verify remote Launchpad PPA `ppa:sinfallas/stuff` recipe builds for `0.2.1-1` on Ubuntu `24.04` (`noble`) and `26.04` (`resolute`).
- [ ] Submit `v0.2.1` documentation/update proposals to `docs-11x/propuestas/` and `ops-11x-website/propuestas/` if desired.
