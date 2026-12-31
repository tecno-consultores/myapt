# 🔒 Security Policy — `myapt`

## Supported Versions

| Version | Status |
| :--- | :--- |
| `0.2.1` (Certified Security Hardening Release) | ✅ Supported |
| `0.2.0` | ⚠️ Upgrade to `0.2.1` |

## Security Architecture & Active Controls (QA-11X / DISA STIG V6R5 / OWASP ASVS 5.0)

- **Zero Shell Execution & Strict Input Validation:** All `apt-get`/`dpkg` calls use `subprocess.Popen(..., shell=False)` with `stdin=subprocess.DEVNULL` and `start_new_session=True`, strict Debian package regex validation (`REQ-005`), `SUITE_RE` anti-traversal, and strict single-line DEB822 field sanitization (rejecting `\r`, `\n`, control characters, whitespace, and embedded credentials in `--uri`) to prevent argument or stanza injection from AI prompts.
- **Differentiated Anti-SSRF & DNS Rebinding Protection:** Always blocks link-local and cloud metadata (`169.254.0.0/16`, `fe80::/10`, IPv4-mapped IPv6, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`, Teredo unwrapped addresses, reserved IPv6, RFC 2765 SIIT `::ffff:0:0:0/96`, deprecated `::/96`, and non-canonical IPv4 literals), enforces `_StrictProxyHandler` (blocking `no_proxy` bypass, double-proxy wrapping, and redirected `Proxy-Authorization`), strips cross-origin `Authorization` headers on redirects, pins TCP connections to the validated IP while preserving TLS SNI (`_PinnedHTTPConnection`/`_PinnedHTTPSConnection`), enforces direct global-only HTTPS connections in `ppa add`/`repo add` (never inheriting `[download].proxy`), and explicitly allows RFC1918/ULA/CGNAT LAN mirrors and local loopback/LAN `apt-cacher-ng` proxies strictly in `downloader.py` and `apt-get` (`REQ-009`).
- **Cryptographic Artifact & OpenPGP v4 Verification:** Every downloaded `.deb` is verified in same-FS `0700` staging against exact byte size and `SHA-256`/`SHA-512` (with bounded streaming read caps) before atomic `os.replace()` (`REQ-008`); Launchpad PPA and custom repo keys are verified in pure stdlib requiring a single ASCII-armor block, valid RFC 4880 CRC24, and strictly one primary Tag 6 public-key packet matching the expected OpenPGP v4 SHA-1 fingerprint plus `Release`/`zstd` checks (`REQ-010`, `REQ-011`) with zero `Trusted: yes` directives.
- **Hardened Configuration & AI Agent Guardrails (`OPS-DEPLOY-GATE-01`):** Config files are loaded via `O_NOFOLLOW | O_NONBLOCK` with 1 MiB read caps and regular-file checks, rejecting world-writable files and (when invoked as `root`) non-root-owned or group-writable configs (`REQ-002`). Enforces `MYAPT_READ_ONLY=1` and `[safety].read_only = true`, fail-fast non-root checks, unexpected-removal and Multi-Arch-aware protected-package blocks (`REQ-016`, `REQ-017`), and automatic fail-closed respect for `/etc/hostgrid/agent.json` blocking `upgrade`/`remove`/`autoremove`/`fix`/`hold`/`unhold` (`REQ-018`, `REQ-025`).
- **Secret Redaction & Own-Log Scoped Rotation (`SEC-10`):** Proxy/URL credentials (all URI schemes including `socks5h://`, `@` in passwords), `Authorization`/`Cookie`/`Set-Cookie` headers, and query secrets are redacted from `stdout`, `stderr`, JSON envelopes, and `0640` rotating logs (pruning strictly `myapt`-owned timestamped log filenames) (`REQ-022`).
- **Rule Zero & Sovereign `.deb` Publishing (`QA-GIT-GATE-01`):** Non-root ephemeral offline Docker verification (`docker-compose.qa.yml` mounted `:ro`) and manual Launchpad PPA publication (`ppa:sinfallas/stuff` via `bzr/myapt`).

## Reporting a Vulnerability

Please report security vulnerabilities privately to `@sinfallas` (`soporte@tecnoconsultores.net`) before opening public issues.
