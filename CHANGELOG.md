# Changelog

All notable changes to **myapt** are documented in this file (Keep a Changelog / SemVer).

## [Unreleased]

### Added
- Initial Wave 0 specification suite under `specs/` (`SPEC-MYAPT-V1-CORE` `REQ-001`..`REQ-022`, architecture/modules, Dual-UX CLI/JSON contracts, STIG/anti-SSRF/HostGrid/Launchpad PPA packaging, and QA-11X pyramid + `myapt-lab` design).
- QA-11X `enterprise` governance baseline (`.qa-11x.json` with `specsDir: "specs"`, `AGENTS.md` Thin-Repo connector, FINOS CALM `architecture/myapt.calm.json`, `.agents/boundaries.json`, `ROADMAP.md`, `TESTING.md`, `SECURITY.md`, `docs/adr/0001-record-architecture-decisions.md`, `.github/CODEOWNERS`, and `MIT` license).
- Wave 0 Rule Zero Docker QA harness (`pyproject.toml` with Guard `G5` `setuptools>=61.0` and `license = { text = "MIT" }`, `docker-compose.qa.yml` pinned non-root offline container, `Makefile`, `lefthook.yml`, `.trivy.yaml`, `mutmut_gates.py` with `MSI >= 85%`, `.github/workflows/qa-11x-pr.yml`, `config/config.toml`, `debian/` aligned with `bzr/myapt`, and executable `scripts/*` in mode `100755`).

### Changed
- Refined and ratified `SPEC-MYAPT-V1-CORE` (`REQ-001`..`REQ-022`) after `/grill-me` design review: `.deb`-only distribution on `ppa:sinfallas/stuff` (removed PyPI, zipapp `.pyz`, and `aria2`), replaced `bootstrap` with `install --update --clean`, added same-filesystem staging (`EXDEV`-safe), `apt-native` fallback, differentiated anti-SSRF (metadata blocked; RFC1918 allowed for LAN mirrors/proxies), PPA `dists/<suite>/Release` probe + Debian `focal->jammy->noble` order + `dpkg` `zstd` check, and ultra-compact human default output with `MYAPT_JSON=1`.
