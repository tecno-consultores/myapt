<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# `myapt`

**Token-efficient, parallel, zero-dependency APT CLI for AI coding agents and Ops-11X LXC/server provisioning.**

Part of the **Tecno Consultores Ops-11X Family** (`MIT` license zone) — the APT sibling of [`mygit`](https://docs-11x.tecnoconsultores.net/mygit/) and the Day-0/Day-1 provisioning complement to [`HostGrid`](https://docs-11x.tecnoconsultores.net/hostgrid/) (Day-2 governed fleet patching).

## Why `myapt`?

- **Pure Python 3.11+ stdlib (`dependencies = []`):** eliminates `aria2`, `software-properties-common`, and `gnupg` on Debian/Ubuntu/Proxmox LXC containers.
- **Parallel stdlib downloads + same-FS atomic staging + SHA-256:** resolves URIs via `apt-get --print-uris`, downloads concurrently with DNS-pinned HTTP(S) anti-SSRF (optional HTTP `Range` chunking for `.deb >= 2 MiB`, conservative per-host caps for Launchpad PPAs, RFC1918/ULA/loopback proxy & `apt-cacher-ng` support from `config.toml` or `/etc/apt/apt.conf(.d)` with proxy-side target DNS resolution and `split=1`, plus automatic `apt-native` fallback for `auth.conf(.d)` or missing SHA-256).
- **Native DEB822 PPA & Repo Manager:** probes `dists/<suite>/Release` (`UBUNTU_CODENAME` on Ubuntu/derivatives; `focal -> jammy -> noble` on Debian/Proxmox), checks local `dpkg` `zstd` support, validates single-block/single-key RFC 4880 CRC24 + OpenPGP v4 primary-key SHA-1 fingerprint in pure stdlib, and writes HostGrid-compatible DEB822 `.sources` + `/etc/apt/keyrings/*.asc` (`0644`).
- **Dual-UX Agent-First Contract (`Pass-Quiet / Fail-Verbose`):** ultra-compact human output by default (never dumps raw `dpkg` noise on success), minified `--json` / `MYAPT_JSON=1` envelopes (`schema_version: "1.0"`), `--quiet-ok` (`<= 512 bytes`), `install --update --clean` single-call provisioning, semantic exit codes (`0, 1, 2, 4, 5, 6`), and strict LXC-safe non-interactive execution.
- **Safety Guardrails & HostGrid Respect:** `MYAPT_READ_ONLY=1`, non-root fail-fast, unexpected-removal & protected-package blocks, native `hold`/`unhold` + `list --held`, and `OPS-DEPLOY-GATE-01` respect on HostGrid-enrolled nodes (blocking `upgrade`/`remove`/`autoremove`/`fix`/`hold`/`unhold` while allowing `install` and reads).

## Distribution

Distributed exclusively as an `Architecture: all` Debian `.deb` package via Launchpad PPA `ppa:sinfallas/stuff` (`bzr/myapt`).

## Specifications (`specs/`)

- [specs/myapt-v1-core.spec.md](specs/myapt-v1-core.spec.md) — Ratified SDD/EARS specification (`SPEC-MYAPT-V1-CORE`, `REQ-001`..`REQ-022`, `Status: APPROVED`, `22/22` Conformance Matrix `PASS`).
- [specs/myapt-v0.2-hold.spec.md](specs/myapt-v0.2-hold.spec.md) — v0.2.0 EARS specification (`SPEC-MYAPT-V02-HOLD`, `REQ-023`..`REQ-028`, `Status: APPROVED`, `6/6` Conformance Matrix `PASS`).
- [specs/02-architecture-and-modules.md](specs/02-architecture-and-modules.md) — Module architecture, pure-stdlib parallel/Range downloader, OpenPGP v4 verifier, `config.toml`, and layer boundaries.
- [specs/03-cli-and-json-contracts.md](specs/03-cli-and-json-contracts.md) — Complete CLI catalog, Dual-UX/JSON envelopes, semantic exit codes, and AI Agent Playbook.
- [specs/04-security-hostgrid-and-packaging.md](specs/04-security-hostgrid-and-packaging.md) — STIG/OWASP threat model, anti-SSRF policy, HostGrid Day-2 contract, and Launchpad PPA Guard `G5`.
- [specs/05-qa-11x-test-pyramid-and-lab.md](specs/05-qa-11x-test-pyramid-and-lab.md) — QA-11X Rule Zero test pyramid, `myapt-lab` (`35/35` offline scenarios), and Waves 0–4 roadmap.

## Governance & License

- **QA-11X Tier:** `enterprise` (Rule Zero ephemeral non-root Docker, FINOS CALM, SDD/EARS conformance).
- **License:** [MIT](LICENSE).
