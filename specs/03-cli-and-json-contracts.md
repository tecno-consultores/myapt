<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Spec 03: Contratos CLI, Sobres JSON y Playbook para Agentes IA (`myapt`)

- **Relacionado con:** [myapt-v1-core.spec.md](myapt-v1-core.spec.md)
- **Paridad de contrato:** Alineado 1:1 con el sobre JSON y códigos semánticos de `mygit` (`schema_version: "1.0"`).

---

## 1. Flags Globales y Agrupación de `--help`

Igual que `mygit` (`REQ-039`), `--help` agrupa las opciones en dos bloques claros:
- **Common options:** `--config PATH`, `--version`, `--help`, `--no-color`.
- **AI / Automation options:** `--json`, `--pretty`, `--quiet-ok`, `--max-bytes N` (default `4096`), `--dry-run`.

---

## 2. Catálogo Completo de Subcomandos

### 2.1 Comandos de Solo Lectura (`0` mutaciones — permitidos bajo `MYAPT_READ_ONLY=1`)

| Subcomando | Flags principales | Propósito y Límite de Bytes |
| :--- | :--- | :--- |
| `myapt capabilities` | `[--command PREFIX]` | Descubrimiento máquina de subcomandos, flags, exit codes y políticas `[safety]`/`[hostgrid]`. |
| `myapt context` | `[--max-bytes 4096]` | Fotografía única del nodo (`distro`, `codename`, `arch`, `dpkg_healthy`, `active_locks`, `repos_count`, `upgradable`, `security_upgradable`, `reboot_required`, `hostgrid_enrolled`, `disk_free_mb`). |
| `myapt doctor` | — | Diagnóstico de salud (`apt-get`, `dpkg --audit`, locks, keyrings, `Trusted: yes`, disco `>= 256 MiB`, HostGrid, proxy) con `PASS`/`WARN`/`FAIL`/`SKIPPED`. |
| `myapt plan <op> [pkgs...]` | `<install\|upgrade\|remove\|purge>`, `[--security-only]` | Simulación `apt-get -s` estructurada (`to_install`, `to_upgrade`, `to_remove`, `download_bytes`, `disk_delta_bytes`, `guarded_removals`). |
| `myapt search <query>` | `[--limit 20]`, `[--installed-only]` | Búsqueda compacta de paquetes sin prosa larga (`name`, `version`, `installed`, `summary`). |
| `myapt policy <pkg...>` | — | Versiones `installed` vs `candidate` y origen/repositorio de cada paquete. |
| `myapt list` | `[--upgradable\|--installed\|--manual\|--security]`, `[--limit 50]` | Listado filtrado y acotado a `--max-bytes`. |
| `myapt ppa list` | — | Lista PPAs DEB822 configurados (`owner/ppa`, `suite`, `key_file`, `managed_by_myapt`, `enabled`). |
| `myapt repo list` | — | Lista fuentes APT (`.sources` + `.list`) con URI, suite, estado de firma y `signed_by`. |

### 2.2 Comandos Mutantes (bloqueados bajo `MYAPT_READ_ONLY=1` con código `6`)

| Subcomando | Flags principales | Propósito |
| :--- | :--- | :--- |
| `myapt update` | `[--quiet-ok]` | Actualiza índices APT en modo no interactivo silencioso, reportando `upgradable` y `security_upgradable`. |
| `myapt install <pkgs...>` | `[--no-recommends]`, `[--no-update]`, `[--download-only]`, `[--allow-removals]`, `[--allow-protected]`, `[--allow-managed-host]`, `[--download-engine stdlib\|aria2]`, `[--quiet-ok]` | Planifica → verifica guardrails → descarga paralela + SHA-256 → instala sin ruido. |
| `myapt upgrade` | `[--full]`, `[--security-only]`, `[--allow-removals]`, `[--allow-protected]`, `[--allow-managed-host]`, `[--quiet-ok]` | Actualiza paquetes (bloqueado por defecto si `hostgrid_enrolled: true` salvo `--allow-managed-host`). |
| `myapt remove <pkgs...>` | `[--purge]`, `[--autoremove]`, `[--yes]`, `[--allow-protected]`, `[--allow-managed-host]`, `[--quiet-ok]` | Desinstala paquetes protegiendo críticos y exigiendo `--yes` en non-TTY. |
| `myapt autoremove` | `[--purge]`, `[--yes]`, `[--allow-protected]`, `[--allow-managed-host]`, `[--quiet-ok]` | Limpia dependencias huérfanas bajo los mismos guardrails. |
| `myapt clean` | `[--autoclean]`, `[--quiet-ok]` | Libera `/var/cache/apt/archives/` reportando `freed_bytes`. |
| `myapt fix` | `[--quiet-ok]` | Recupera estado interrumpido (`dpkg --configure -a` + `apt-get -f install`) con diagnóstico acotado. |
| `myapt ppa add <owner/ppa>` | `[--suite CODENAME]`, `[--no-update]`, `[--quiet-ok]` | Añade PPA Launchpad en DEB822 + keyring `/etc/apt/keyrings/*.asc` con verificación OpenPGP v4. |
| `myapt ppa remove <owner/ppa>` | `[--keep-key]`, `[--quiet-ok]` | Elimina `.sources` (y `.asc`) gestionados por `myapt`. |
| `myapt repo add <name>` | `--uri`, `--suite`, `--components`, `--key-url` + `--key-fingerprint` (o `--key-file`), `[--arch]`, `[--no-update]`, `[--quiet-ok]` | Añade repositorio HTTPS firmado en DEB822. |
| `myapt repo remove <name>` | `[--keep-key]`, `[--quiet-ok]` | Elimina repositorio personalizado gestionado por `myapt`. |
| `myapt bootstrap` | `[--ppa ...]`, `[--packages ...]`, `[--profile PATH]`, `[--clean]`, `[--no-recommends]`, `[--quiet-ok]` | Aprovisionamiento Día 0/1 completo e idempotente en 1 sola invocación. |
| `myapt init` | `[--force]` | Genera `/etc/myapt/config.toml` (`0644`) sin sobrescribir salvo `--force`. |
| `myapt agent-init` | `[--format agents-md\|claude\|cursor]`, `[--check]`, `[--write PATH]` | Genera o verifica bloque compacto de instrucciones para agentes IA (`<= 2048 bytes`). |

---

## 3. Códigos de Salida Semánticos (`ExitCode`)

| Código | Significado | Acción esperada del agente IA |
| :---: | :--- | :--- |
| `0` | Éxito | Continuar al siguiente paso. |
| `1` | Error genérico, fallo de `apt-get`/`dpkg`, o timeout de lock | Leer `errors[]`, `hints[]` y (solo si es necesario) las líneas relevantes de `log_path`; no reintentar a ciegas. |
| `2` | Uso inválido, flag desconocido, nombre de paquete/PPA inválido, o `config.toml` inseguro/inválido | Corregir argumentos o permisos; consultar `myapt capabilities --json`. |
| `4` | Error de red, TLS, Launchpad API, keyserver, timeout HTTP, `SHA-256` o huella OpenPGP v4 incompatible | **Abortar sin instalar**; reportar error sanitizado y `hints[]` al operador. |
| `5` | Fallo parcial de lote (`bootstrap`) o marcador ausente (`agent-init --check`) | Inspeccionar `data.steps` / `data.entries` para resolver solo el elemento fallido. |
| `6` | Bloqueado por guardrail (`MYAPT_READ_ONLY=1`, no-root, remoción inesperada, paquete protegido, host enrolado en HostGrid, o falta `--yes` en non-TTY) | **Detenerse y preguntar al usuario.** Nunca pasar `--allow-removals`, `--allow-protected`, `--allow-managed-host` ni `--yes` sin autorización explícita. |

---

## 4. Ejemplos de Sobres JSON

### 4.1 `myapt context --json` (1 llamada, ~320 bytes)
```json
{"schema_version":"1.0","command":"context","ok":true,"exit_code":0,"data":{"distro":"ubuntu","codename":"noble","arch":"amd64","dpkg_healthy":true,"active_locks":[],"repos_count":4,"upgradable_count":3,"security_upgradable_count":1,"reboot_required":false,"hostgrid_enrolled":false,"disk_free_mb":{"root":14820,"apt_cache":14820}}}
```

### 4.2 `myapt install nginx ops-11x-target-host --quiet-ok --json` (Pass-Quiet, ~230 bytes vs ~45 KB de `apt`)
```json
{"schema_version":"1.0","command":"install","ok":true,"exit_code":0,"data":{"installed":14,"upgraded":0,"removed":0,"download_bytes":6842110,"cached_bytes":0,"download_engine":"stdlib","proxy_used":false,"duration_ms":3420,"reboot_required":false,"services_to_restart":[]}}
```

### 4.3 `myapt bootstrap --ppa sinfallas/stuff --packages mygit,ops-11x-target-host --clean --quiet-ok --json`
```json
{"schema_version":"1.0","command":"bootstrap","ok":true,"exit_code":0,"data":{"ppas_added":["sinfallas/stuff"],"ppas_skipped":[],"installed":9,"skipped_packages":0,"download_bytes":312400,"freed_bytes":312400,"duration_ms":4180,"reboot_required":false}}
```

### 4.4 Bloqueo por Guardrail — HostGrid Día 2 (`exit_code: 6`)
```json
{"schema_version":"1.0","command":"upgrade","ok":false,"exit_code":6,"data":{"guardrail":"hostgrid_managed_host","agent_config":"/etc/hostgrid/agent.json"},"errors":["Host is enrolled in HostGrid Day-2 governance; direct live upgrades are blocked by OPS-DEPLOY-GATE-01."],"hints":["Create a governed PatchPlan via hostgrid-mcp (propose_patch_plan), or re-run with --allow-managed-host after explicit human authorization."]}
```

### 4.5 Bloqueo por Remoción Inesperada (`exit_code: 6`, ej. conflicto `ops-11x-target-host` vs `gitlab-runner`)
```json
{"schema_version":"1.0","command":"install","ok":false,"exit_code":6,"data":{"guardrail":"unexpected_removals","to_remove":["gitlab-runner"]},"errors":["Installation would remove 1 unrequested package: gitlab-runner"],"hints":["Inspect conflicts with 'myapt plan install ops-11x-target-host --json', or pass --allow-removals if intended."]}
```

### 4.6 Fallo de `dpkg` — *Fail-Verbose* acotado (`exit_code: 1`)
```json
{"schema_version":"1.0","command":"install","ok":false,"exit_code":1,"data":{"stage":"dpkg","log_path":"/var/log/myapt/20261223T185501Z-install-412.log","truncated":false},"errors":["dpkg: error processing package nginx (--configure): installed nginx package post-installation script subprocess returned error exit status 1","E: Sub-process /usr/bin/dpkg returned an error code (1)"],"hints":["Inspect /var/log/myapt/20261223T185501Z-install-412.log or run 'myapt fix --json' after resolving port 80 conflict."]}
```

---

## 5. Impacto Estimado en Tokens (Agente IA Provisionando LXC)

| Operación típica en LXC Ubuntu 24.04 | `apt` / `apt-fast` crudo | `myapt --quiet-ok --json` | Reducción aprox. |
| :--- | :---: | :---: | :---: |
| Instalar `software-properties-common` + `add-apt-repository` | ~65 KB (~16,000 tokens) | **~210 B (~55 tokens)** (`myapt ppa add`) | **~99.6%** |
| `apt update` | ~6 KB (~1,500 tokens) | **~160 B (~45 tokens)** | **~97.0%** |
| `apt install` de 15–25 paquetes (ej. Nginx + tools + PPA) | ~35–80 KB (~9,000–20,000 tokens) | **~240 B (~65 tokens)** | **~99.3%** |
| Flujo completo Día 0 (`ppa` + `update` + `install` + `clean`) | ~110 KB (~27,500 tokens, 4 turnos) | **~280 B (~75 tokens, 1 turno `bootstrap`)** | **~99.7%** |

---

## 6. Bloque de Referencia para Agentes (`myapt agent-init --format agents-md`)

```markdown
## APT Operations (Token-Efficient CLI via `myapt`)
- When `myapt` is installed on Debian/Ubuntu nodes, prefer it over raw `apt`/`apt-get`/`add-apt-repository` with `--json`:
  - Node orientation (`<= 4 KB`): `myapt context --json`
  - Health & lock check: `myapt doctor --json`
  - Dry-run before mutating: `myapt plan install <pkgs...> --json`
  - Day-0/1 PPA + install in 1 call: `myapt bootstrap --ppa sinfallas/stuff --packages <p1,p2> --clean --quiet-ok --json`
  - Parallel quiet installs: `myapt install <pkgs...> --quiet-ok --json`
  - Add Launchpad PPA (no `software-properties-common`): `myapt ppa add <owner/ppa> --quiet-ok --json`
- Export `MYAPT_READ_ONLY=1` in read-only subagents so any mutating command fails fast with exit code `6`.
- Never pass `--allow-removals`, `--allow-protected`, `--allow-managed-host`, or `--yes` without explicit user authorization.
```
