# 0001. Record Architecture Decisions, Clean-Room MIT Baseline & QA-11X Enterprise Governance

- **Date:** 2026-12-23
- **Status:** Accepted

## Context
`myapt` (`tecno-consultores/myapt`, stack: `python` 3.11+ pure stdlib) is designed as the Day-0/Day-1 token-efficient parallel APT CLI for AI coding agents and Proxmox LXC provisioning inside the Ops-11X ecosystem, eliminating runtime and suggested dependencies on `aria2`, `software-properties-common`, and `gnupg`, while complementing `HostGrid` (Day-2 governed fleet patching).

## Decision
1. Implement `myapt` 100% clean-room under the `MIT` license (zero code copied from GPLv3 `apt-fast`) to stay aligned with the `ops-11x` license zone in `ops-11x-ecosystem/CONTRACTS.md`.
2. Distribute exclusively as an `Architecture: all` `.deb` package via Launchpad PPA `ppa:sinfallas/stuff` (`bzr/myapt`, Guard `G5`), omitting PyPI (`myapt-cli`), standalone `.pyz` zipapps, and `aria2` backends.
3. Enforce Standard QA-11X at tier `enterprise` (`.qa-11x.json` v3 with `specsDir: "specs"`, `requireFeatureSpecs: true`, Rule Zero non-root Docker, FINOS CALM `architecture/myapt.calm.json`, and Living Roadmap Policy).
4. Coordinate with `HostGrid` (`GPL-3.0-only`) strictly via decoupled filesystem/DEB822 contracts (`Signed-By: /etc/apt/keyrings/myapt-*.asc` and read-only detection of `/etc/hostgrid/agent.json` blocking `upgrade`/`remove`/`autoremove`/`fix` while permitting `install` and reads).
5. Record subsequent irreversible architectural decisions as numbered ADRs under `docs/adr/`.

## Consequences
- Persistent, auditable architectural context for both human maintainers and AI agents.
- Strict separation between Day-0/1 LXC provisioning (`myapt`) and Day-2 governed fleet patching (`HostGrid` / `OPS-DEPLOY-GATE-01`).
- Minimal maintenance surface: single `.deb` distribution channel, zero external runtime dependencies, and mechanical `REQ-001`..`REQ-022` traceability in Wave 1–4.
