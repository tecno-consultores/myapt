<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Feature Spec: `myapt` v1 — CLI APT Agent-First, Paralelo y Zero-Deps para Ops-11X

- **Spec-ID:** `SPEC-MYAPT-V1-CORE`
- **Status:** `DRAFT`
- **Origin:** `FORWARD`
- **Scope:** `src/myapt/`, `pyproject.toml`, `debian/`
- **Updated:** `2026-12-23`
- **Repository:** `tecno-consultores/myapt` (`MIT`, público)
- **Ecosystem Alignment:** `ops-11x` (`MIT` license zone; hermano CLI de `mygit`; complementario Día 0/1 de `HostGrid` Día 2)

> [!IMPORTANT]
> **Puerta de aprobación humana (`qa-11x-spec-driven`):** Este documento nace en estado `DRAFT`. Antes de escribir código de producción en Ola 1, revisa los requisitos `REQ-001`..`REQ-024` (incluyendo si mantener `REQ-024` opt-in de `aria2`) y la sección `Out of Scope`. Al aprobarlo, promueve `Status: DRAFT` → `Status: APPROVED` y registra `spec_path: "specs/myapt-v1-core.spec.md"` en `session_flight_recorder`.

---

## 1. Requirements (EARS)

### 1.1 Empaquetado Base, Runtime y Configuración

- **REQ-001** `[MUST]` (`Ubiquitous`): EL SISTEMA DEBE empaquetarse como paquete Python `3.11+` exclusivamente con biblioteca estándar (`pyproject.toml` con `src/myapt`, script `myapt = "myapt.cli:main"`, `dependencies = []`), sin requerir `aria2`, `software-properties-common` ni `gnupg` en tiempo de ejecución, emitiendo toda la ayuda, salida CLI y errores estrictamente en inglés, respetando `NO_COLOR`, e imprimiendo `--help` con código de salida `0` en `<= 2s`.
- **REQ-002** `[MUST]` (`Ubiquitous`): EL SISTEMA DEBE cargar la configuración desde `/etc/myapt/config.toml` (o ruta explícita vía `--config` / `MYAPT_CONFIG`, con fallback de solo lectura a `~/.config/myapt/config.toml` cuando no se ejecuta como `root`), validando estrictamente tipos y rangos TOML. SI el archivo tiene sintaxis TOML inválida, claves desconocidas, es un enlace simbólico (`O_NOFOLLOW`) o posee permiso de escritura para `others` (`mode & 0o002 != 0`), ENTONCES EL SISTEMA DEBE abortar con código de salida `2` antes de ejecutar cualquier operación de red o APT.

### 1.2 Contrato JSON Agent-First y Ejecución No Interactiva LXC-Safe

- **REQ-003** `[MUST]` (`Ubiquitous`): EL SISTEMA DEBE aceptar `--json` en cada subcomando emitiendo un único objeto JSON válido en `stdout` (`schema_version: "1.0"`, `command`, `ok`, `exit_code`, `data`, omitiendo `errors` y `hints` cuando estén vacíos salvo que se pase `--pretty`), serializado minificado (`separators=(",", ":")`, `>= 25%` menor que `--pretty`), usando códigos de salida semánticos (`0` éxito, `1` error genérico/APT/dpkg, `2` uso/configuración/argumento inválido, `4` red/TLS/API/hash/huella GPG, `5` fallo parcial de lote o check ausente, `6` bloqueado por guardrail o falta de privilegios/confirmación). CUANDO `--quiet-ok` se pase a comandos mutantes y `exit_code == 0`, EL SISTEMA DEBE emitir un resumen JSON `<= 512 bytes` preservando el diagnóstico acotado completo en caso de fallo (*Pass-Quiet / Fail-Verbose*).
- **REQ-004** `[MUST]` (`Ubiquitous`): EL SISTEMA DEBE invocar `apt-get` y `dpkg` exclusivamente mediante listas de argumentos (`subprocess.run(..., shell=False)`), inyectando siempre `DEBIAN_FRONTEND=noninteractive`, `APT_LISTCHANGES_FRONTEND=none`, `NEEDRESTART_MODE=l`, `UCF_FORCE_CONFFOLD=1`, `-o Dpkg::Options::=--force-confdef`, `-o Dpkg::Options::=--force-confold`, `-o DPkg::Lock::Timeout=<lock_timeout_sec>` (`60` por defecto), `-o Dpkg::Progress-Fancy=0` y `-o Acquire::Retries=3`, con timeout acotado (`<= 120s` para `update`/`plan`, `<= 600s` por defecto para `install`/`upgrade`/`remove`/`fix`).
- **REQ-005** `[MUST]` (`Unwanted`): SI cualquier especificador de paquete pasado por el usuario o un agente comienza con `-`, contiene espacios o caracteres de control, o no cumple la expresión regular estricta de Debian `^[a-z0-9][a-z0-9+.-]+(:[a-z0-9-]+)?(=[a-zA-Z0-9.+:~-]+|/[a-zA-Z0-9._-]+)?$`, ENTONCES EL SISTEMA DEBE rechazar la ejecución con código de salida `2` antes de invocar `apt-get` o `dpkg`.

### 1.3 Motor de Descarga Paralela Puro en Stdlib (Sin `aria2`)

- **REQ-006** `[MUST]` (`Event-driven`): CUANDO `install`, `upgrade` o `bootstrap` requiera descargar paquetes `.deb` remotos, EL SISTEMA DEBE ejecutar `apt-get --print-uris` para resolver `(url, filename, size, sha256)`, omitir los archivos ya presentes y válidos por tamaño+SHA-256 en `/var/cache/apt/archives/`, y descargar los `.deb` faltantes de forma paralela en Python stdlib (`workers = 6` por defecto, rango configurable `1..16`, límite por host `<= 2` conexiones concurrentes para `ppa.launchpadcontent.net` y `<= 4` para mirrors generales), con timeout HTTP `<= 30s` por solicitud y hasta `3` reintentos con backoff exponencial acotado (`<= 10s`) ante códigos `429`, `502`, `503` o `504`.
- **REQ-007** `[SHOULD]` (`Optional`): DONDE un `.deb` a descargar tenga `size >= 2097152` bytes (`2 MiB`), no exista proxy APT LAN activo, el host no pertenezca a la lista conservadora (`ppa.launchpadcontent.net`) y una sonda `HEAD` confirme `Accept-Ranges: bytes`, EL SISTEMA DEBE dividir la descarga en hasta `4` segmentos concurrentes HTTP `Range` en directorio temporal antes de ensamblar y validar integridad; SI el servidor responde `200 OK` ignorando `Range`, ENTONCES EL SISTEMA DEBE degradar de forma transparente a descarga paralela de flujo único sin fallar.
- **REQ-008** `[MUST]` (`Unwanted`): EL SISTEMA DEBE escribir cada `.deb` descargado en un directorio temporal aislado (`0700`) y verificar tanto el tamaño exacto en bytes como el digest `SHA-256` declarado por `apt-get --print-uris` antes de moverlo atómicamente (`os.replace`) a `/var/cache/apt/archives/`. SI el hash o el tamaño no coinciden, el esquema de URL no es `http://`/`https://` (o `https://` cuando `require_https = true`), o el nombre de archivo contiene `/` o `..`, ENTONCES EL SISTEMA DEBE eliminar el archivo temporal de inmediato y abortar con código de salida `4` sin invocar `dpkg`.
- **REQ-009** `[SHOULD]` (`Optional`): DONDE `[download].proxy` esté configurado o exista `Acquire::http::Proxy` en la configuración activa de APT, EL SISTEMA DEBE enrutar las descargas stdlib a través del proxy, forzar `split = 1` (sin segmentación `Range` contra cachés LAN como `apt-cacher-ng`) y reportar `proxy_used: true` en el JSON sin exponer credenciales.

### 1.4 Gestión Nativa de PPAs y Repositorios DEB822 (Sin `software-properties-common` ni `gnupg`)

- **REQ-010** `[MUST]` (`Event-driven`): CUANDO se ejecute `myapt ppa add <owner/ppa> [--suite CODENAME] [--no-update] [--dry-run] [--quiet-ok] [--json]`, EL SISTEMA DEBE consultar vía HTTPS (`timeout <= 15s`) `https://api.launchpad.net/1.0/~<owner>/+archive/ubuntu/<ppa>` para obtener `signing_key_fingerprint` (`40` caracteres hexadecimales), descargar la clave pública ASCII-armored vía HTTPS desde `https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x<FPR>&exact=on`, verificar en Python stdlib el CRC24 del bloque RFC 4880 y calcular la huella OpenPGP v4 de la clave primaria (`SHA-1(0x99 || len || body)`) exigiendo coincidencia exacta con `signing_key_fingerprint`, escribir `/etc/apt/keyrings/myapt-ppa-<owner>-<ppa>.asc` (`0644`) y escribir el archivo DEB822 `/etc/apt/sources.list.d/myapt-ppa-<owner>-<ppa>.sources` (`0644`) con directiva en una sola línea `Signed-By: /etc/apt/keyrings/myapt-ppa-<owner>-<ppa>.asc` y cero directivas `Trusted: yes`.
- **REQ-011** `[MUST]` (`Unwanted`): SI el identificador `<owner/ppa>` no cumple `^[a-z0-9][a-z0-9+.-]*/[a-z0-9][a-z0-9+.-]*$`, la API de Launchpad responde error/timeout, falla la validación TLS, falla el CRC24 RFC 4880, o la huella OpenPGP v4 calculada difiere de `signing_key_fingerprint`, ENTONCES EL SISTEMA DEBE dejar `0` archivos escritos o modificados en `/etc/apt/` y abortar con código `2` (slug inválido) o `4` (red/API/integridad criptográfica).
- **REQ-012** `[MUST]` (`Event-driven`): CUANDO se ejecute `myapt repo add <name> --uri <https-url> --suite <suite> --components <c1,c2> (--key-url <https-url> --key-fingerprint <40-hex> | --key-file <path>) [--arch <arch>] [--no-update] [--dry-run] [--quiet-ok] [--json]`, EL SISTEMA DEBE validar el nombre (`^[a-z0-9][a-z0-9._-]{0,62}$`), exigir `https://` en `--key-url`, verificar la huella OpenPGP v4 en stdlib cuando se provea `--key-fingerprint`, instalar la clave en `/etc/apt/keyrings/myapt-repo-<name>.asc` (`0644`) y escribir `/etc/apt/sources.list.d/myapt-repo-<name>.sources` (`0644`) en formato DEB822. `myapt ppa remove` y `myapt repo remove` DEBEN eliminar de forma atómica únicamente archivos gestionados con prefijo `myapt-` (conservando la clave si se pasa `--keep-key`).

### 1.5 Ciclo de Vida de Paquetes, Planificación y Bootstrap Día 0/1

- **REQ-013** `[MUST]` (`Event-driven`): CUANDO se ejecute `myapt plan <install|upgrade|remove|purge> [pkgs...] [--security-only] [--max-bytes 4096] [--json]`, EL SISTEMA DEBE realizar una simulación estrictamente de solo lectura (`apt-get -s`) devolviendo `to_install`, `to_upgrade`, `to_remove`, `kept_back`, `download_bytes`, `disk_delta_bytes`, `guarded_removals` y `conflicts` acotado a `<= max_bytes` con `0` escrituras en `/var/lib/dpkg` o `/var/cache/apt`.
- **REQ-014** `[MUST]` (`Event-driven`): CUANDO se ejecute `update`, `install`, `upgrade`, `remove`, `autoremove`, `clean` o `fix`, EL SISTEMA DEBE capturar toda la salida de `apt-get`/`dpkg` en un log rotado (`/var/log/myapt/<run_id>.log`, modo `0640`), reportar métricas estructuradas (`installed`, `upgraded`, `removed`, `download_bytes`, `cached_bytes`, `download_engine`, `duration_ms`, `reboot_required`, `services_to_restart`), respetar `--dry-run`, `--download-only`, `--no-recommends`, `--no-update`, `--security-only` y `--quiet-ok`; SI el comando falla, ENTONCES EL SISTEMA DEBE extraer únicamente las líneas diagnósticas relevantes (`E:`, `dpkg: error`, fallos de `postinst`, dependencias rotas) acotadas a `<= max_bytes` (`4096` por defecto) junto con `log_path` y `hints[]` accionables.
- **REQ-015** `[MUST]` (`Event-driven`): CUANDO se ejecute `myapt bootstrap [--ppa owner/ppa ...] [--packages p1,p2 ...] [--profile PATH] [--clean] [--no-recommends] [--dry-run] [--quiet-ok] [--json]`, EL SISTEMA DEBE ejecutar de manera idempotente la secuencia `ppa add` → `update` → `install` → `clean` (opcional), omitiendo PPAs y paquetes ya presentes (`skipped`), devolviendo un único JSON resumen (`<= 2048 bytes` con `--quiet-ok`) y saliendo con código `5` ante fallos parciales no fatales o `1`/`4`/`6` ante fallos bloqueantes.

### 1.6 Vistas de Solo Lectura Acotadas en Tokens

- **REQ-016** `[MUST]` (`Event-driven`): CUANDO se ejecuten subcomandos de solo lectura (`context`, `capabilities`, `doctor`, `search`, `policy`, `list`, `ppa list`, `repo list`), EL SISTEMA DEBE garantizar `0` mutaciones en el sistema:
  - `myapt context --json` DEBE emitir `<= 4096 bytes` con `distro`, `codename`, `arch`, `dpkg_healthy`, `active_locks`, `repos_count`, `upgradable_count`, `security_upgradable_count`, `reboot_required`, `hostgrid_enrolled` y `disk_free_mb`.
  - `myapt capabilities [--command PREFIX] --json` DEBE devolver versión, subcomandos, flags globales, códigos de salida y políticas activas `[safety]` y `[hostgrid]`.
  - `myapt doctor --json` DEBE diagnosticar `apt-get`, `dpkg --audit`, locks activos, keyrings, directivas sin firma (`Trusted: yes`), espacio libre (`>= 256 MiB` mínimo recomendado), `hostgrid_enrolled` y proxy configurado, devolviendo `PASS`, `WARN`, `FAIL` o `SKIPPED` por componente.
  - `myapt search`, `myapt policy` y `myapt list` DEBEN respetar `--limit` (`20`/`50` por defecto) y acotar la salida JSON a `<= max_bytes` (`4096` por defecto, estableciendo `truncated: true` si se recorta).

### 1.7 Guardrails de Seguridad, Locks y Gobernanza HostGrid (`OPS-DEPLOY-GATE-01`)

- **REQ-017** `[MUST]` (`Unwanted`): MIENTRAS `MYAPT_READ_ONLY=1` o `[safety].read_only = true` esté activo, TODOS los comandos mutantes (`update`, `install`, `upgrade`, `remove`, `autoremove`, `clean`, `fix`, `ppa add/remove`, `repo add/remove`, `bootstrap`, `init`, `agent-init --write`) DEBEN abortar en `<= 1s` con código de salida `6` y `0` escrituras en disco. SI un comando mutante sobre APT/dpkg se invoca con `os.geteuid() != 0` (salvo `--dry-run`), ENTONCES EL SISTEMA DEBE abortar inmediatamente con código de salida `6` y hint `"Run as root or via sudo"` sin solicitar contraseñas interactivas.
- **REQ-018** `[MUST]` (`Unwanted`): SI la simulación previa de `install` o `upgrade` detecta `len(to_remove) > 0` sin `--allow-removals`, ENTONCES EL SISTEMA DEBE abortar antes de descargar o mutar con código de salida `6` listando los paquetes en `data.to_remove`. SI cualquier operación intentara remover paquetes listados en `[safety].protected_packages` (por defecto: `openssh-server`, `systemd`, `systemd-sysv`, `init`, `libc6`, `apt`, `dpkg`, `ca-certificates`, `sudo`, `ufw`, `nftables`, `hostgrid-agent`) sin `--allow-protected`, ENTONCES EL SISTEMA DEBE abortar con código `6`. SI `remove` o `autoremove` se ejecuta sin TTY y sin `--yes`, ENTONCES EL SISTEMA DEBE abortar en `<= 1s` con código `6`.
- **REQ-019** `[MUST]` (`State-driven`): MIENTRAS exista `/etc/hostgrid/agent.json` (ruta configurable en `[hostgrid].agent_config_path`) Y `[hostgrid].respect_governance = true` (activo por defecto), EL SISTEMA DEBE reportar `"hostgrid_enrolled": true` en `context` y `doctor`, y DEBE abortar los comandos de parcheo/remoción Día 2 (`upgrade`, `remove`, `autoremove`) con código de salida `6` emitiendo un `hint` que redirija al flujo gobernado de HostGrid (`hostgrid-mcp` → `propose_patch_plan`), salvo que se pase explícitamente `--allow-managed-host`.
- **REQ-020** `[MUST]` (`Unwanted`): SI `/var/lib/dpkg/lock-frontend`, `/var/lib/dpkg/lock` o `/var/lib/apt/lists/lock` permanece bloqueado más allá de `lock_timeout_sec` (`60s` por defecto), ENTONCES EL SISTEMA DEBE inspeccionar `/proc` en modo solo lectura para reportar PID y nombre del proceso poseedor (sin terminarlo ni borrar locks automáticamente) y salir con código `1` más hint accionable.

### 1.8 Integración de Agentes, Empaquetado Launchpad, Higiene de Logs y Motor Opcional

- **REQ-021** `[SHOULD]` (`Event-driven`): CUANDO se ejecute `myapt agent-init [--format agents-md|claude|cursor] [--check] [--write PATH] [--json]`, EL SISTEMA DEBE emitir un bloque de instrucciones acotado (`<= 2048 bytes`), verificar presencia de marcadores con `--check` (`0` presente, `5` ausente), o insertar/actualizar idempotentemente el bloque delimitado en `--write PATH`, respetando `MYAPT_READ_ONLY=1` (`exit 6`).
- **REQ-022** `[MUST]` (`Ubiquitous`): EL SISTEMA DEBE distribuirse como paquete Debian `Architecture: all` (`debian/control`, `debian/rules` con `PYBUILD_DISABLE=test`, `pyproject.toml` compatible con `setuptools>=61.0` de Ubuntu 24.04 según Guard `G5`) para `ppa:sinfallas/stuff` (`noble`, `resolute`) y Debian 12/13, más PyPI (`myapt-cli`), con `0` diálogos interactivos `debconf` durante la instalación y `0` dependencias sobre `aria2`, `software-properties-common` o `gnupg`.
- **REQ-023** `[MUST]` (`Ubiquitous`): EL SISTEMA DEBE redactar cualquier credencial presente en URLs de proxy (`http://user:pass@host`) o cabeceras HTTP de `stdout`, `stderr`, sobres JSON y logs en `/var/log/myapt/*.log`, aplicando permisos `0640` y rotación automática reteniendo un máximo de `50` logs (`<= 5 MiB` cada uno).
- **REQ-024** `[SHOULD]` (`Optional`): DONDE el operador configure explícitamente `[download].engine = "aria2"` o `--download-engine aria2` y el binario `aria2c` exista en `PATH`, EL SISTEMA DEBE delegar la descarga a `aria2c -i` con opciones por entrada (`checksum=sha-256=...`, `split`, `max-connection-per-server`) y flags silenciosos (`--summary-interval=0 --console-log-level=error --download-result=hide`), degradando automáticamente a `stdlib` si `aria2c` no está instalado.

---

## 2. Out of Scope (Anti-YAGNI)

- **Gestión de flota multi-host, inventario CVE/EOL, Maker-Checker MFA, canary waves, rollback offline de producción o auditoría WORM** (responsabilidad exclusiva de `HostGrid`).
- **Soporte para otros gestores de paquetes** (`dnf`, `yum`, `zypper`, `apk`, `pacman`, `snap`, `flatpak`) — alcance estrictamente `apt`/`dpkg` (Debian/Ubuntu).
- **Servidor MCP embebido, daemon residente o timers systemd propios** (CLI invocable directamente por agentes, scripts, Ansible o Proxmox `pct exec`).
- **Fork o reutilización de código de `ilikenwf/apt-fast`** (implementación 100% *clean-room* bajo licencia `MIT`).
- **Borrado automático de archivos `.lock` de `dpkg`/`apt` o envío de `SIGKILL` a procesos bloqueantes** (riesgo de corrupción de `/var/lib/dpkg/status`; únicamente diagnóstico y `myapt fix` explícito).
- **Publicación automatizada de `.deb` a Launchpad desde CI/GitHub Actions** (`QA-GIT-GATE-01` / Soberanía Local: la firma GPG y subida a `ppa:sinfallas/stuff` siempre es manual vía `bzr/myapt`).
- **Instalación o manipulación de `apt-key` legado o escritura en `/etc/apt/trusted.gpg.d/`**.

---

## 3. Contracts & Behavioral Invariants

- **Inputs / Outputs:** Sobre JSON minificado idéntico al estándar `mygit` (`schema_version: "1.0"`, `command`, `ok`, `exit_code`, `data`, opcionales `errors[]`/`hints[]`); códigos de salida deterministas `0, 1, 2, 4, 5, 6`; `stdout` estrictamente reservado al JSON cuando `--json` está activo (`0` líneas ANSI o de `dpkg` escapadas).
- **Security & Isolation:** Cero invocación de shell (`shell=False`), validación regex de paquetes, verificación SHA-256 + tamaño antes de tocar `/var/cache/apt/archives/`, verificación OpenPGP v4 de claves PPA en stdlib, archivos DEB822 `0644` con `Signed-By: /etc/apt/keyrings/...asc` compatibles con `HostGrid`, `MYAPT_READ_ONLY=1`, bloqueo anti-remociones, paquetes protegidos y respeto a `OPS-DEPLOY-GATE-01` en hosts enrolados en HostGrid.
- **License Isolation (`CONTRACTS.md`):** Proyecto `MIT` dentro de la zona `ops-11x`; interacción con `HostGrid` (`GPL-3.0-only`) y `mygit` (`GPL-2.0-only`) estrictamente mediante contratos de archivos/CLI (`0` imports compartidos).

---

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-001 | MUST | PENDING | `TBD` | `TBD` | Pure stdlib Python 3.11+, zero external deps, English CLI, help `<= 2s` |
| REQ-002 | MUST | PENDING | `TBD` | `TBD` | Config TOML, `O_NOFOLLOW`, permissions check, exit `2` |
| REQ-003 | MUST | PENDING | `TBD` | `TBD` | Minified JSON envelope, `--quiet-ok <= 512B`, semantic exit codes |
| REQ-004 | MUST | PENDING | `TBD` | `TBD` | Non-interactive LXC-safe env + `dpkg` options + `shell=False` |
| REQ-005 | MUST | PENDING | `TBD` | `TBD` | Strict Debian package specifier regex (anti flag-injection) |
| REQ-006 | MUST | PENDING | `TBD` | `TBD` | Parallel stdlib downloader (`--print-uris`, per-host caps, retries) |
| REQ-007 | SHOULD | PENDING | `TBD` | `TBD` | Pure stdlib HTTP `Range` chunking `>= 2 MiB` with fallback |
| REQ-008 | MUST | PENDING | `TBD` | `TBD` | Staged `0700` download + SHA-256/size verification + atomic move |
| REQ-009 | SHOULD | PENDING | `TBD` | `TBD` | Proxy / `apt-cacher-ng` detection, `split=1`, `proxy_used` |
| REQ-010 | MUST | PENDING | `TBD` | `TBD` | Native `ppa add` via Launchpad API + OpenPGP v4 stdlib + DEB822 |
| REQ-011 | MUST | PENDING | `TBD` | `TBD` | Fail-closed PPA validation (`0` files written on mismatch) |
| REQ-012 | MUST | PENDING | `TBD` | `TBD` | Custom signed DEB822 `repo add/remove` (`myapt-` scoped) |
| REQ-013 | MUST | PENDING | `TBD` | `TBD` | Read-only `plan` simulation (`0` writes, bounded JSON) |
| REQ-014 | MUST | PENDING | `TBD` | `TBD` | Package lifecycle commands + log capture + Fail-Verbose extractor |
| REQ-015 | MUST | PENDING | `TBD` | `TBD` | Single-call idempotent Day-0/1 `bootstrap` pipeline |
| REQ-016 | MUST | PENDING | `TBD` | `TBD` | Read-only views (`context <= 4KB`, `capabilities`, `doctor`, `search`, `policy`, `list`) |
| REQ-017 | MUST | PENDING | `TBD` | `TBD` | `MYAPT_READ_ONLY=1` (`exit 6`) & non-root fail-fast (`exit 6`) |
| REQ-018 | MUST | PENDING | `TBD` | `TBD` | Unexpected removals, protected packages & non-TTY `--yes` guards |
| REQ-019 | MUST | PENDING | `TBD` | `TBD` | HostGrid enrollment detection & `OPS-DEPLOY-GATE-01` Day-2 guard |
| REQ-020 | MUST | PENDING | `TBD` | `TBD` | Read-only `/proc` lock holder diagnostics without killing processes |
| REQ-021 | SHOULD | PENDING | `TBD` | `TBD` | `agent-init` (`agents-md`/`claude`/`cursor`), `--check`, `--write` |
| REQ-022 | MUST | PENDING | `TBD` | `TBD` | Launchpad PPA `Architecture: all` (`G5`), PyPI, `0` debconf prompts |
| REQ-023 | MUST | PENDING | `TBD` | `TBD` | Proxy credential redaction + `0640` log rotation (`<= 50` files) |
| REQ-024 | SHOULD | PENDING | `TBD` | `TBD` | Optional `--download-engine aria2` silent backend with stdlib fallback |
