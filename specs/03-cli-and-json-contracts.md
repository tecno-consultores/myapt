<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Spec 03: Contratos CLI, Sobres JSON y Playbook para Agentes IA (`myapt`)

- **Relacionado con:** [myapt-v1-core.spec.md](myapt-v1-core.spec.md) · [myapt-v0.2-hold.spec.md](myapt-v0.2-hold.spec.md)
- **Paridad de contrato:** Alineado 1:1 con el sobre JSON y códigos semánticos de `mygit` (`schema_version: "1.0"`).

---

## 1. Flags Globales, Variable `MYAPT_JSON=1` y Agrupación de `--help`

- **Common options:** `--config PATH`, `--version` (válido antes o después del subcomando), `--help`, `--no-color` (la salida humana es texto plano sin códigos ANSI por defecto; aceptado junto con `NO_COLOR`).
- **AI / Automation options:** `--json` (también activable globalmente vía `MYAPT_JSON=1`; `myapt --json` sin subcomando devuelve ayuda en JSON), `--pretty`, `--quiet-ok` (emite resumen JSON `<= 512 bytes` en éxito incluso sin `--json` o con `--pretty`), `--max-bytes N` (default `4096`, acota `data`, `errors[]` y `hints[]`), `--dry-run` (sin escrituras ni logs en `/var/log/myapt`).
- **Salida humana por defecto:** ultracompacta (3–6 líneas resumen, capturando todo el output crudo de `dpkg` en `/var/log/myapt/`), ahorrando ~95% de tokens incluso si un agente olvida pasar `--json`.

---

## 2. Catálogo Completo de Subcomandos

### 2.1 Comandos de Solo Lectura (`0` mutaciones — permitidos bajo `MYAPT_READ_ONLY=1`)

| Subcomando | Flags principales | Propósito y Límite de Bytes |
| :--- | :--- | :--- |
| `myapt capabilities` | `[--command PREFIX]` | Descubrimiento máquina de subcomandos, flags, exit codes y políticas `[safety]`/`[ppa]`/`[hostgrid]`. |
| `myapt context` | `[--max-bytes 4096]` | Fotografía única del nodo (`distro`, `codename`, `arch`, `dpkg_healthy`, `dpkg_zstd_supported`, `active_locks`, `repos_count`, `held_count`, `upgradable_count`, `security_upgradable_count`, `reboot_required`, `hostgrid_enrolled`, `hostgrid_governance_enforced`, `disk_free_mb`, y `degraded: true` si falla la sonda de simulación). |
| `myapt doctor` | — | Diagnóstico de salud (`apt-get`, `dpkg --audit`, soporte `zstd`, locks, keyrings, repos sin firma `Trusted: yes` o sin `Signed-By`, disco `>= 256 MiB`, HostGrid, proxy en config o `apt.conf(.d)`) con `PASS`/`WARN`/`FAIL`/`SKIPPED`. |
| `myapt plan <op> [pkgs...]` | `<install\|upgrade\|remove\|purge>`, `[--security-only]`, `[--full]`, `[--no-recommends]` | Simulación `apt-get -s` estructurada con enriquecimiento `--print-uris` (`to_install`, `to_upgrade`, `to_remove`, `kept_back`, `download_bytes`, `disk_delta_bytes`, `guarded_removals`, `conflicts`). |
| `myapt search <query>` | `[--limit 20]`, `[--installed-only]` | Búsqueda compacta de paquetes (`name`, `version`, `installed`, `summary`). |
| `myapt policy <pkg...>` | `[--limit 50]` | Versiones `installed` vs `candidate`, origen/repositorio y lista `missing` de paquetes inexistentes. |
| `myapt list` | `[--upgradable\|--installed\|--manual\|--security\|--held]`, `[--limit 50]` | Listado filtrado (incluye paquetes en estado `hold` vía `dpkg-query`) y acotado a `--max-bytes`. |
| `myapt ppa list` | — | Lista PPAs DEB822 configurados (`owner/ppa`, `suite`, `key_file`, `managed_by_myapt`, `enabled`). |
| `myapt repo list` | — | Lista fuentes APT (`.sources` + `.list`) con URI, suite, estado de firma y `signed_by`. |
| `myapt agent-init` / `myapt agent-init --check` | `[--format agents-md\|claude\|cursor]`, `[--check]`, `[--check --write PATH]` | Emite en `stdout` o verifica (sin modificar archivos) el bloque compacto de instrucciones para agentes IA (`<= 2048 bytes`; `--check` devuelve `0` presente o `5` ausente). |

### 2.2 Comandos Mutantes (bloqueados bajo `MYAPT_READ_ONLY=1` con código `6`)

| Subcomando | Flags principales | Propósito |
| :--- | :--- | :--- |
| `myapt update` | `[--quiet-ok]` | Actualiza índices APT en modo no interactivo silencioso, reportando `upgradable` y `security_upgradable`. |
| `myapt install <pkgs...>` | `[--update]`, `[--clean]`, `[--no-recommends]`, `[--download-only]`, `[--allow-removals]`, `[--allow-protected]`, `[--quiet-ok]` | Planifica → verifica guardrails → descarga paralela stdlib + SHA-256 → instala sin ruido (con `--update` y `--clean` opt-in para provisión en 1 llamada). |
| `myapt upgrade` | `[--full]`, `[--security-only]`, `[--allow-removals]`, `[--allow-protected]`, `[--allow-managed-host]`, `[--quiet-ok]` | Actualiza paquetes (bloqueado con `exit 6` si `hostgrid_enrolled: true` salvo `--allow-managed-host`). |
| `myapt remove <pkgs...>` | `[--purge]`, `[--autoremove]`, `[--yes]`, `[--allow-protected]`, `[--allow-managed-host]`, `[--quiet-ok]` | Desinstala paquetes protegiendo críticos y exigiendo `--yes` en non-TTY. |
| `myapt autoremove` | `[--purge]`, `[--yes]`, `[--allow-protected]`, `[--allow-managed-host]`, `[--quiet-ok]` | Limpia dependencias huérfanas bajo los mismos guardrails. |
| `myapt clean` | `[--autoclean]`, `[--quiet-ok]` | Libera `/var/cache/apt/archives/` reportando `freed_bytes`. |
| `myapt fix` | `[--allow-removals]`, `[--allow-protected]`, `[--allow-managed-host]`, `[--quiet-ok]` | Recupera estado interrumpido (`dpkg --configure -a` + simulación `apt-get -s -f install` con guardrails + `apt-get -f install`) con diagnóstico acotado (bloqueado en hosts HostGrid salvo `--allow-managed-host`). |
| `myapt hold <pkgs...>` | `[--allow-managed-host]`, `[--quiet-ok]` | Marca paquetes instalados en estado `hold` vía `apt-mark hold` con validación `REQ-005`, chequeo fail-closed de instalados (`exit 2`, `data.missing`) y bloqueo HostGrid Día 2 (`exit 6` salvo `--allow-managed-host`). |
| `myapt unhold <pkgs...>` | `[--allow-managed-host]`, `[--quiet-ok]` | Libera paquetes instalados del estado `hold` vía `apt-mark unhold` bajo las mismas garantías idempotentes y guardrails HostGrid Día 2. |
| `myapt ppa add <owner/ppa>` | `[--suite CODENAME]`, `[--no-update]`, `[--quiet-ok]` | Añade PPAs terceros (PHP, Python, etc.) en DEB822 + keyring `/etc/apt/keyrings/*.asc` con sonda `Release`, chequeo `zstd` y verificación OpenPGP v4. |
| `myapt ppa remove <owner/ppa>` | `[--keep-key]`, `[--quiet-ok]` | Elimina `.sources` (y `.asc`) gestionados por `myapt`. |
| `myapt repo add <name>` | `--uri`, `--suite`, `--components`, `--key-url` + `--key-fingerprint` (o `--key-file` con `--key-fingerprint` opcional), `[--arch]`, `[--no-update]`, `[--quiet-ok]` | Añade repositorios terceros firmados (Docker, Postgres, NodeSource) en DEB822. |
| `myapt repo remove <name>` | `[--keep-key]`, `[--quiet-ok]` | Elimina repositorio personalizado gestionado por `myapt`. |
| `myapt init` | `[--force]` | Genera `/etc/myapt/config.toml` (`0644`) sin sobrescribir salvo `--force`. |
| `myapt agent-init --write PATH` | `[--format agents-md\|claude\|cursor]`, `--write PATH` | Inserta o actualiza idempotentemente el bloque delimitado de instrucciones para agentes IA (`<= 2048 bytes`) preservando permisos del archivo destino. |

---

## 3. Códigos de Salida Semánticos (`ExitCode`)

| Código | Significado | Acción esperada del agente IA |
| :---: | :--- | :--- |
| `0` | Éxito | Continuar al siguiente paso. |
| `1` | Error genérico, fallo de `apt-get`/`dpkg`, o timeout de lock | Leer `errors[]`, `hints[]` y (solo si es necesario) `log_path`; no reintentar a ciegas. |
| `2` | Uso inválido, nombre de paquete/PPA inválido, `config.toml` inseguro, suite `404` o incompatibilidad `zstd` | Corregir argumentos, permisos o suite (`--suite focal`); consultar `myapt capabilities --json`. |
| `4` | Error de red, TLS, anti-SSRF, Launchpad API, keyserver, timeout HTTP, `SHA-256` o huella OpenPGP v4 incompatible | **Abortar sin instalar**; reportar error sanitizado y `hints[]` al operador. |
| `5` | Fallo parcial o marcador ausente (`agent-init --check`) | Inspeccionar `data` para resolver el elemento puntual. |
| `6` | Bloqueado por guardrail (`MYAPT_READ_ONLY=1`, no-root, remoción inesperada, paquete protegido, host enrolado en HostGrid, o falta `--yes` en non-TTY) | **Detenerse y preguntar al usuario.** Nunca pasar `--allow-removals`, `--allow-protected`, `--allow-managed-host` ni `--yes` sin autorización explícita. |

---

## 4. Ejemplos de Sobres JSON

### 4.1 `myapt context --json` (1 llamada, ~380 bytes)
```json
{"schema_version":"1.0","command":"context","ok":true,"exit_code":0,"data":{"distro":"ubuntu","codename":"noble","arch":"amd64","dpkg_healthy":true,"dpkg_zstd_supported":true,"active_locks":[],"repos_count":4,"held_count":0,"upgradable_count":3,"security_upgradable_count":1,"reboot_required":false,"hostgrid_enrolled":false,"hostgrid_governance_enforced":false,"disk_free_mb":{"root":14820,"apt_cache":14820}}}
```

### 4.2 `myapt install --update --clean nginx ops-11x-target-host --quiet-ok --json` (Pass-Quiet, ~260 bytes)
```json
{"schema_version":"1.0","command":"install","ok":true,"exit_code":0,"data":{"installed":14,"upgraded":0,"removed":0,"download_bytes":6842110,"cached_bytes":0,"freed_bytes":6842110,"download_engine":"stdlib","proxy_used":false,"duration_ms":3420,"reboot_required":false,"services_to_restart":[]}}
```

### 4.3 `myapt ppa add ondrej/php --quiet-ok --json` (en Debian 12 con sonda automática `focal` → `jammy` → `noble`)
```json
{"schema_version":"1.0","command":"ppa add","ok":true,"exit_code":0,"data":{"ppa":"ondrej/php","suite":"focal","suite_source":"non_ubuntu_probe","sources_file":"/etc/apt/sources.list.d/myapt-ppa-ondrej-php.sources","keyring_file":"/etc/apt/keyrings/myapt-ppa-ondrej-php.asc","fingerprint_verified":true}}
```

### 4.4 Bloqueo por Guardrail — HostGrid Día 2 (`exit_code: 6`)
```json
{"schema_version":"1.0","command":"upgrade","ok":false,"exit_code":6,"data":{"guardrail":"hostgrid_managed_host","agent_config":"/etc/hostgrid/agent.json"},"errors":["Host is enrolled in HostGrid Day-2 governance; direct live upgrades and removals are blocked by OPS-DEPLOY-GATE-01."],"hints":["Create a governed PatchPlan via hostgrid-mcp (propose_patch_plan), or re-run with --allow-managed-host after explicit human authorization."]}
```

### 4.5 Bloqueo por Remoción Inesperada (`exit_code: 6`)
```json
{"schema_version":"1.0","command":"install","ok":false,"exit_code":6,"data":{"guardrail":"unexpected_removals","to_remove":["gitlab-runner"]},"errors":["Operation would remove 1 unrequested package(s): gitlab-runner"],"hints":["Inspect conflicts with 'myapt plan ... --json', or pass --allow-removals if intended."]}
```

### 4.6 Fallo de `dpkg` — *Fail-Verbose* acotado (`exit_code: 1`)
```json
{"schema_version":"1.0","command":"install","ok":false,"exit_code":1,"data":{"stage":"dpkg","log_path":"/var/log/myapt/20261223T185501Z-install-412-1.log","truncated":false,"errors_extra":["E: Sub-process /usr/bin/dpkg returned an error code (1)"]},"errors":["dpkg: error processing package nginx (--configure): installed nginx package post-installation script subprocess returned error exit status 1"],"hints":["Inspect /var/log/myapt/20261223T185501Z-install-412-1.log or run 'myapt fix --json' after resolving port 80 conflict."]}
```

---

## 5. Impacto Estimado en Tokens (Agente IA Provisionando LXC)

| Operación típica en LXC Debian/Ubuntu | `apt` / `apt-fast` crudo | `myapt --quiet-ok --json` | Reducción aprox. |
| :--- | :---: | :---: | :---: |
| Instalar `software-properties-common` + `add-apt-repository` (PPAs terceros) | ~65 KB (~16,000 tokens) | **~220 B (~55 tokens)** (`myapt ppa add`) | **~99.6%** |
| `apt update` | ~6 KB (~1,500 tokens) | **~160 B (~45 tokens)** | **~97.0%** |
| `apt install` de 15–25 paquetes (ej. Nginx + tools + PPA) | ~35–80 KB (~9,000–20,000 tokens) | **~260 B (~65 tokens)** (`install --update --clean`) | **~99.3%** |

---

## 6. Bloque de Referencia para Agentes (`myapt agent-init --format agents-md`)

```markdown
<!-- MYAPT_AGENT_GUIDE_START -->
## APT Operations (Token-Efficient CLI via `myapt`)
- Prefer `myapt` over raw `apt`/`apt-get`/`add-apt-repository` (or export `MYAPT_JSON=1`):
  - Node orientation (`<= 4 KB`): `myapt context --json`
  - Health, zstd & lock check: `myapt doctor --json`
  - Read-only simulation: `myapt plan install <pkgs...> --json`
  - Single-call quiet install: `myapt install --update --clean <pkgs...> --quiet-ok --json`
  - Native DEB822 PPA (no `software-properties-common`): `myapt ppa add <owner/ppa> --quiet-ok --json`
  - Signed HTTPS repo: `myapt repo add <name> --uri ... --suite ... --components ... --key-url ... --key-fingerprint ... --quiet-ok --json`
- Export `MYAPT_READ_ONLY=1` in read-only subagents (mutations fail fast with exit `6`).
- Never pass `--allow-removals`, `--allow-protected`, `--allow-managed-host`, or `--yes` without explicit user authorization.
<!-- MYAPT_AGENT_GUIDE_END -->
```
