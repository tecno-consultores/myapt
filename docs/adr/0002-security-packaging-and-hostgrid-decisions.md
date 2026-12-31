<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# ADR-0002: Direct Global Repo Onboarding (`D-01 OPT-B`), Launchpad-Only `.deb` Packaging & HostGrid Day-2 `hold`/`unhold` Boundary

- **Status:** Accepted
- **Date:** 2026-12-31
- **Context:** During QA-11X Enterprise convergence (`v0.1.1`–`v0.2.1`) and `SPEC-MYAPT-V02-HOLD` (`v0.2.0`), three architectural boundaries required durable recording:
  1. **Proxy isolation on repository onboarding (`D-01 OPT-B`):** `myapt ppa add` and `myapt repo add` fetch OpenPGP v4 signing keys and Launchpad metadata over public HTTPS (`GLOBAL_HTTPS_POLICY`) and MUST NOT inherit private RFC1918/loopback `[download].proxy` settings, whereas package `.deb` downloads (`downloader.py` and `apt-get`) support explicit LAN/loopback proxies.
  2. **Exclusive Launchpad.net Linux Packaging:** Debian `.deb` packages for `myapt` are built and published strictly via Launchpad.net (`ppa:sinfallas/stuff`, mirrored via `/home/sinfallas/bzr/myapt`). Local `.deb`/`.rpm` builders (`qa-deb`, `dpkg-deb`, `fpm`, `nfpm`) and GitHub Actions `.deb` build jobs are permanently forbidden and guarded by unit regression tests.
  3. **HostGrid Day-2 Governance Boundary (`OPS-DEPLOY-GATE-01`):** Alongside `upgrade`, `remove`, `autoremove`, and `fix`, mutating package hold states (`myapt hold` / `myapt unhold`) is blocked fail-closed (exit `6`) on HostGrid-enrolled hosts unless explicitly overridden via `--allow-managed-host`, while `myapt list --held` and `myapt context` (`held_count`) remain strictly read-only.

## Decision

Keep all three invariants enforced fail-closed in `src/myapt/{repos,safety,_hold}.py`, verified by unit tests, unmocked offline APT/dpkg integration tests, and sibling `myapt-lab` Ground-Truth scenarios (`35/35`).

## Consequences

- Zero split-brain between Launchpad PPA builds and local CI scripts.
- Zero SSRF proxy pivot path during key/repo onboarding.
- Consistent Day-2 package lifecycle governance on HostGrid-managed fleets.
