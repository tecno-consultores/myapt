# 🔒 Security Policy — `myapt`

## Supported Versions

| Version | Status |
| :--- | :--- |
| `0.1.0-dev` (Wave 0 Specs & Governance) | ✅ Active development |

## Security Architecture & Active Controls (QA-11X / DISA STIG V6R5 / OWASP ASVS 5.0)

- **Zero Shell Execution & Strict Input Validation:** All `apt-get`/`dpkg` calls use `subprocess.run(..., shell=False)` with strict Debian package regex validation (`REQ-005`) to prevent argument/flag injection from AI prompts.
- **Cryptographic Artifact & OpenPGP v4 Verification:** Every downloaded `.deb` is verified in isolated `0700` staging against exact byte size and `SHA-256` before atomic move (`REQ-008`); Launchpad PPA keys are verified in pure stdlib via RFC 4880 CRC24 and OpenPGP v4 SHA-1 fingerprint against Launchpad API (`REQ-010`, `REQ-011`) with zero `Trusted: yes` directives.
- **AI Agent Guardrails & HostGrid Day-2 Respect (`OPS-DEPLOY-GATE-01`):** `MYAPT_READ_ONLY=1`, fail-fast non-root checks, unexpected-removal and protected-package blocks (`REQ-017`, `REQ-018`), and automatic respect for `/etc/hostgrid/agent.json` (`REQ-019`).
- **Secret Redaction & Zero Committed Secrets (`SEC-10`):** Proxy/HTTP credentials are redacted from `stdout`, `stderr`, JSON envelopes, and `0640` rotating logs (`REQ-023`).
- **Rule Zero & Sovereign Publishing (`QA-GIT-GATE-01`):** Non-root ephemeral offline Docker verification and manual GPG-signed Launchpad PPA publication (`ppa:sinfallas/stuff`).

## Reporting a Vulnerability

Please report security vulnerabilities privately to `@tecno-consultores` (`soporte@tecnoconsultores.net`) before opening public issues.
