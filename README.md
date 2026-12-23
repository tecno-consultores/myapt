<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# `myapt`

**Token-efficient, parallel, zero-dependency APT CLI for AI coding agents and Ops-11X LXC/server provisioning.**

Part of the **Tecno Consultores Ops-11X Family** (`MIT` license zone) — the APT sibling of [`mygit`](https://docs-11x.tecnoconsultores.net/mygit/) and the Day-0/Day-1 provisioning complement to [`HostGrid`](https://docs-11x.tecnoconsultores.net/hostgrid/) (Day-2 governed fleet patching).

## Why `myapt`?

- **Pure Python 3.11+ stdlib (`dependencies = []`):** eliminates `aria2`, `software-properties-common`, and `gnupg` on fresh Debian/Ubuntu LXC containers.
- **Parallel stdlib downloads + SHA-256 verification:** resolves URIs via `apt-get --print-uris`, downloads concurrently (with optional HTTP `Range` chunking for large `.deb` files and conservative per-host caps for Launchpad PPAs), verifies exact byte size + `SHA-256` before atomic cache placement.
- **Native DEB822 PPA & Repo Manager:** fetches Launchpad `signing_key_fingerprint`, validates RFC 4880 CRC24 + OpenPGP v4 SHA-1 fingerprint in pure stdlib, and writes HostGrid-compatible DEB822 `.sources` + `/etc/apt/keyrings/*.asc` (`0644`).
- **Agent-First JSON Contract (`Pass-Quiet / Fail-Verbose`):** minified `--json` envelopes (`schema_version: "1.0"`), `--quiet-ok` (`<= 512 bytes` on success vs 15–80 KB raw `apt`/`dpkg` noise), `--max-bytes`, semantic exit codes (`0, 1, 2, 4, 5, 6`), and strict LXC-safe non-interactive execution.
- **Safety Guardrails & HostGrid Respect:** `MYAPT_READ_ONLY=1`, non-root fail-fast, unexpected-removal & protected-package blocks, and `OPS-DEPLOY-GATE-01` respect on HostGrid-enrolled nodes.

## Specifications (`specs/`)

This repository is currently in **Wave 0 (Specification & QA-11X Enterprise Governance)** prior to production code implementation:

- [specs/myapt-v1-core.spec.md](specs/myapt-v1-core.spec.md) — Canonical SDD/EARS specification (`SPEC-MYAPT-V1-CORE`, `REQ-001`..`REQ-024`, Conformance Matrix).
- [specs/02-architecture-and-modules.md](specs/02-architecture-and-modules.md) — Module architecture, pure-stdlib parallel/Range downloader, OpenPGP v4 verifier, `config.toml`, layer boundaries, and FINOS CALM controls.
- [specs/03-cli-and-json-contracts.md](specs/03-cli-and-json-contracts.md) — Complete CLI catalog, JSON envelopes, semantic exit codes, token-budget comparison, and AI Agent Playbook.
- [specs/04-security-hostgrid-and-packaging.md](specs/04-security-hostgrid-and-packaging.md) — STIG/OWASP threat model, HostGrid Day-2 contract, Launchpad PPA (`ppa:sinfallas/stuff`) Guard `G5`, and Proxmox LXC Day-0 patterns.
- [specs/05-qa-11x-test-pyramid-and-lab.md](specs/05-qa-11x-test-pyramid-and-lab.md) — QA-11X Rule Zero test pyramid, `myapt-lab` (`32/32` offline scenarios), and Waves 0–4 roadmap.

## Governance & License

- **QA-11X Tier:** `enterprise` (Rule Zero ephemeral non-root Docker, FINOS CALM, SDD/EARS conformance).
- **License:** [MIT](LICENSE).
