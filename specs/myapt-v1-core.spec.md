<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Feature Spec: `myapt` v1 — CLI APT Agent-First, Paralelo y Zero-Deps para Ops-11X

- **Spec-ID:** `SPEC-MYAPT-V1-CORE`
- **Status:** `APPROVED`
- **Design-Review:** `RATIFIED_VIA_GRILL_ME` (`2026-12-23` — promoted `Status: DRAFT` → `APPROVED` at Wave 1 start)
- **Origin:** `FORWARD`
- **Scope:** `src/myapt/`, `pyproject.toml`, `debian/`
- **Updated:** `2026-12-23`
- **Repository:** `tecno-consultores/myapt` (`MIT`, público)
- **Distribution Channel:** Exclusivamente `.deb` (`Architecture: all`) en `ppa:sinfallas/stuff` (`bzr/myapt`) — sin PyPI ni zipapp `.pyz`
- **Ecosystem Alignment:** `ops-11x` (`MIT` license zone; hermano CLI de `mygit`; complementario Día 0/1 de `HostGrid` Día 2)

> [!NOTE]
> **Diseño ratificado tras `/grill-me` (`2026-12-23`):** Alcance, motor stdlib puro, sonda inteligente de suites PPA + `zstd`, política anti-SSRF con soporte RFC1918 LAN, frontera HostGrid Día 2 y canal exclusivo `.deb` acordados con el operador. El encabezado `Status: DRAFT` se mantiene durante Ola 0 (sin código fuente aún) para cumplir `certify_11x_gate` y pasará a `APPROVED` al comenzar la implementación en Ola 1.

---

## 1. Requirements (EARS)

### 1.1 Empaquetado Base, Runtime y Configuración

- **REQ-001** `[MUST]` (`Ubiquitous`): EL SISTEMA DEBE empaquetarse como paquete Python `3.11+` exclusivamente con biblioteca estándar (`pyproject.toml` con `src/myapt`, script `myapt = "myapt.cli:main"`, `dependencies = []`), sin requerir `aria2`, `software-properties-common` ni `gnupg` en tiempo de ejecución, emitiendo toda la ayuda, salida CLI y errores estrictamente en inglés, respetando `NO_COLOR`, e imprimiendo `--help` con código de salida `0` en `<= 2s`.
- **REQ-002** `[MUST]` (`Ubiquitous`): EL SISTEMA DEBE cargar la configuración desde `/etc/myapt/config.toml` (o ruta explícita vía `--config` / `MYAPT_CONFIG`, con fallback de solo lectura a `~/.config/myapt/config.toml` cuando no se ejecuta como `root`), validando estrictamente tipos y rangos TOML. SI el archivo tiene sintaxis TOML inválida, claves desconocidas, es un enlace simbólico (`O_NOFOLLOW`) o posee permiso de escritura para `others` (`mode & 0o002 != 0`), ENTONCES EL SISTEMA DEBE abortar con código de salida `2` antes de ejecutar cualquier operación de red o APT.

### 1.2 Contrato Dual-UX, JSON Agent-First y Ejecución No Interactiva LXC-Safe

- **REQ-003** `[MUST]` (`Ubiquitous`): EL SISTEMA DEBE emitir una salida humana ultracompacta por defecto (sin volcar salida cruda de `dpkg` en éxito) y aceptar `--json` o `MYAPT_JSON=1` en cada subcomando emitiendo un único objeto JSON válido en `stdout` (`schema_version: "1.0"`, `command`, `ok`, `exit_code`, `data`, omitiendo `errors` y `hints` cuando estén vacíos salvo que se pase `--pretty`), serializado minificado (`separators=(",", ":")`, `>= 25%` menor que `--pretty`), usando códigos de salida semánticos (`0` éxito, `1` error genérico/APT/dpkg, `2` uso/configuración/argumento/suite incompatible, `4` red/TLS/API/hash/huella GPG, `5` fallo parcial o check ausente, `6` bloqueado por guardrail o falta de privilegios/confirmación). CUANDO `--quiet-ok` se pase a comandos mutantes y `exit_code == 0`, EL SISTEMA DEBE emitir un resumen JSON `<= 512 bytes` preservando el diagnóstico acotado completo en caso de fallo (*Pass-Quiet / Fail-Verbose*).
- **REQ-004** `[MUST]` (`Ubiquitous`): EL SISTEMA DEBE invocar `apt-get` y `dpkg` exclusivamente mediante listas de argumentos (`subprocess.run(..., shell=False)`), inyectando siempre `DEBIAN_FRONTEND=noninteractive`, `APT_LISTCHANGES_FRONTEND=none`, `NEEDRESTART_MODE=l`, `UCF_FORCE_CONFFOLD=1`, `-o Dpkg::Options::=--force-confdef`, `-o Dpkg::Options::=--force-confold`, `-o DPkg::Lock::Timeout=<lock_timeout_sec>` (`60` por defecto), `-o Dpkg::Progress-Fancy=0` y `-o Acquire::Retries=3`, con timeout acotado (`<= 120s` para `update`/`plan`, `<= 600s` por defecto para `install`/`upgrade`/`remove`/`fix`).
- **REQ-005** `[MUST]` (`Unwanted`): SI cualquier especificador de paquete pasado por el usuario o un agente comienza con `-`, contiene espacios o caracteres de control, o no cumple la expresión regular estricta de Debian `^[a-z0-9][a-z0-9+.-]+(:[a-z0-9-]+)?(=[a-zA-Z0-9.+:~-]+|/[a-zA-Z0-9._-]+)?$`, ENTONCES EL SISTEMA DEBE rechazar la ejecución con código de salida `2` antes de invocar `apt-get` o `dpkg`.

### 1.3 Motor de Descarga Paralela Puro en Stdlib, Staging Atómico y Política de Red

- **REQ-006** `[MUST]` (`Event-driven`): CUANDO `install` o `upgrade` requiera descargar paquetes `.deb` remotos, EL SISTEMA DEBE ejecutar `apt-get --print-uris` para resolver `(url, filename, size, checksum)`, omitir los archivos ya presentes y válidos por tamaño+digest en `/var/cache/apt/archives/`, y descargar los `.deb` faltantes de forma paralela en Python stdlib (`workers = 6` por defecto, rango configurable `1..16`, límite por host `<= 2` conexiones concurrentes para `ppa.launchpadcontent.net` y `<= 4` para mirrors generales), con timeout HTTP `<= 30s` por solicitud y hasta `3` reintentos con backoff exponencial acotado (`<= 10s`) ante códigos `429`, `502`, `503` o `504`. SI algún ítem utiliza un esquema distinto de `http://`/`https://`, carece de digest `SHA256`/`SHA512`, o coincide con credenciales en `/etc/apt/auth.conf.d/*`, ENTONCES EL SISTEMA DEBE delegar la descarga de ese lote al transporte nativo de `apt-get` (manteniendo captura silenciosa) reportando `"download_engine": "apt-native"`.
- **REQ-007** `[SHOULD]` (`Optional`): DONDE un `.deb` a descargar tenga `size >= 2097152` bytes (`2 MiB`), no exista proxy APT LAN activo, el host no pertenezca a la lista conservadora (`ppa.launchpadcontent.net`) y una sonda `HEAD` confirme `Accept-Ranges: bytes`, EL SISTEMA DEBE dividir la descarga en hasta `4` segmentos concurrentes HTTP `Range` en directorio temporal antes de ensamblar y validar integridad; SI el servidor responde `200 OK` ignorando `Range`, ENTONCES EL SISTEMA DEBE degradar de forma transparente a descarga paralela de flujo único sin fallar.
- **REQ-008** `[MUST]` (`Unwanted`): EL SISTEMA DEBE escribir cada `.deb` descargado en un directorio staging aislado en el mismo filesystem (`/var/cache/apt/archives/.myapt-staging-<pid>/`, modo `0700`, nunca dentro de `partial/` para evitar errores `EXDEV` y conflictos con `_apt`), verificar tanto el tamaño exacto en bytes como el digest `SHA-256` (o `SHA-512`) declarado por `apt-get --print-uris`, aplicar `chmod 0644` antes de moverlo atómicamente (`os.replace`) a `/var/cache/apt/archives/`, y eliminar el directorio staging siempre en `finally`. SI el hash o el tamaño no coinciden, el esquema de URL no es permitido (`require_https = true`), o el nombre de archivo contiene `/` o `..`, ENTONCES EL SISTEMA DEBE eliminar el artefacto temporal de inmediato y abortar con código de salida `4` sin invocar `dpkg`.
- **REQ-009** `[MUST]` (`Ubiquitous`): EL SISTEMA DEBE bloquear siempre direcciones link-local y de metadata cloud (`169.254.0.0/16`, `fe80::/10`) en todas las peticiones HTTP(S), exigir exclusivamente IPs globales sin redirecciones a hosts privados en `ppa add` y `repo add`, y permitir explícitamente direcciones RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) en `downloader.py` para mirrors internos y proxies APT LAN (`[download].proxy` o `Acquire::http::Proxy`), forzando `split = 1` y reportando `"proxy_used": true` cuando exista proxy activo.

### 1.4 Gestión Nativa de PPAs y Repositorios DEB822 (Sin `software-properties-common` ni `gnupg`)

- **REQ-010** `[MUST]` (`Event-driven`): CUANDO se ejecute `myapt ppa add <owner/ppa> [--suite CODENAME] [--no-update] [--dry-run] [--quiet-ok] [--json]`, EL SISTEMA DEBE:
  1. Resolver la suite objetivo: en Ubuntu autodetectar `VERSION_CODENAME` (o usar `--suite`), y en Debian/Proxmox u otras distribuciones probar en orden `[ppa].non_ubuntu_suite_order` (por defecto `["focal", "jammy", "noble"]`) verificando siempre vía HTTPS `HEAD https://ppa.launchpadcontent.net/<owner>/<ppa>/ubuntu/dists/<suite>/Release` (`200 OK`); además DEBE verificar si el `dpkg` local soporta compresión `zstd` (`dpkg >= 1.21.18` o `dpkg-deb --help`) y abortar fail-closed con código `2` + hint si la suite seleccionada es posterior a `focal` en un `dpkg` sin soporte `zstd`.
  2. Consultar vía HTTPS (`timeout <= 15s`) `https://api.launchpad.net/1.0/~<owner>/+archive/ubuntu/<ppa>` para obtener `signing_key_fingerprint` (`40` caracteres hexadecimales), descargar la clave pública ASCII-armored vía HTTPS desde `https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x<FPR>&exact=on` (con hasta `3` reintentos), verificar en Python stdlib el CRC24 RFC 4880 y calcular la huella OpenPGP v4 del primer paquete Tag 6 (`SHA-1(0x99 || len || body)`) exigiendo coincidencia exacta con `signing_key_fingerprint`.
  3. Escribir `/etc/apt/keyrings/myapt-ppa-<owner>-<ppa>.asc` (`0644`) y `/etc/apt/sources.list.d/myapt-ppa-<owner>-<ppa>.sources` (`0644`) en formato DEB822 con directiva en una sola línea `Signed-By: /etc/apt/keyrings/myapt-ppa-<owner>-<ppa>.asc` y cero directivas `Trusted: yes`.
- **REQ-011** `[MUST]` (`Unwanted`): SI el identificador `<owner/ppa>` no cumple `^[a-z0-9][a-z0-9+.-]*/[a-z0-9][a-z0-9+.-]*$`, ninguna suite candidata responde `200 OK` en `dists/<suite>/Release`, falla el soporte `zstd` requerido, falla la validación TLS/anti-SSRF, falla el CRC24 RFC 4880, o la huella OpenPGP v4 calculada difiere de `signing_key_fingerprint`, ENTONCES EL SISTEMA DEBE dejar `0` archivos escritos o modificados en `/etc/apt/` y abortar con código `2` (slug o suite incompatible) o `4` (red/API/integridad criptográfica).
- **REQ-012** `[MUST]` (`Event-driven`): CUANDO se ejecute `myapt repo add <name> --uri <https-url> --suite <suite> --components <c1,c2> (--key-url <https-url> --key-fingerprint <40-hex> | --key-file <path>) [--arch <arch>] [--no-update] [--dry-run] [--quiet-ok] [--json]`, EL SISTEMA DEBE validar el nombre (`^[a-z0-9][a-z0-9._-]{0,62}$`), exigir `https://` y resolución anti-SSRF global en `--key-url`, verificar la huella OpenPGP v4 en stdlib cuando se provea `--key-fingerprint`, instalar la clave en `/etc/apt/keyrings/myapt-repo-<name>.asc` (`0644`) y escribir `/etc/apt/sources.list.d/myapt-repo-<name>.sources` (`0644`) en formato DEB822. `myapt ppa remove` y `myapt repo remove` DEBEN eliminar de forma atómica únicamente archivos gestionados con prefijo `myapt-` (conservando la clave si se pasa `--keep-key`).

### 1.5 Simulación, Ciclo de Vida de Paquetes y Vistas de Solo Lectura

- **REQ-013** `[MUST]` (`Event-driven`): CUANDO se ejecute `myapt plan <install|upgrade|remove|purge> [pkgs...] [--security-only] [--max-bytes 4096] [--json]`, EL SISTEMA DEBE realizar una simulación estrictamente de solo lectura (`apt-get -s`) devolviendo `to_install`, `to_upgrade`, `to_remove`, `kept_back`, `download_bytes`, `disk_delta_bytes`, `guarded_removals` y `conflicts` acotado a `<= max_bytes` con `0` escrituras en `/var/lib/dpkg` o `/var/cache/apt`.
- **REQ-014** `[MUST]` (`Event-driven`): CUANDO se ejecute `update`, `install`, `upgrade`, `remove`, `autoremove`, `clean` o `fix`, EL SISTEMA DEBE capturar toda la salida de `apt-get`/`dpkg` en un log rotado (`/var/log/myapt/<run_id>.log`, modo `0640`), reportar métricas estructuradas (`installed`, `upgraded`, `removed`, `download_bytes`, `cached_bytes`, `freed_bytes` cuando aplique `--clean`, `download_engine`, `proxy_used`, `duration_ms`, `reboot_required` desde `/var/run/reboot-required` y `services_to_restart` devolviendo `[]` sin fallar si `needrestart` no está instalado), respetar `--dry-run`, `--download-only`, `--no-recommends`, `--security-only` y `--quiet-ok`. `myapt install` NO DEBE ejecutar `apt update` automáticamente por defecto y DEBE aceptar `--update` (opt-in) y `--clean` (opt-in) para aprovisionamiento en una sola invocación (`myapt install --update --clean <pkgs...>`). SI cualquier operación falla, ENTONCES EL SISTEMA DEBE extraer únicamente las líneas diagnósticas relevantes (`E:`, `dpkg: error`, fallos de `postinst`, dependencias rotas) acotadas a `<= max_bytes` (`4096` por defecto) junto con `log_path` y `hints[]` accionables.
- **REQ-015** `[MUST]` (`Event-driven`): CUANDO se ejecuten subcomandos de solo lectura (`context`, `capabilities`, `doctor`, `search`, `policy`, `list`, `ppa list`, `repo list`), EL SISTEMA DEBE garantizar `0` mutaciones en el sistema:
  - `myapt context --json` DEBE emitir `<= 4096 bytes` con `distro`, `codename`, `arch`, `dpkg_healthy`, `dpkg_zstd_supported`, `active_locks`, `repos_count`, `upgradable_count`, `security_upgradable_count`, `reboot_required`, `hostgrid_enrolled` y `disk_free_mb`.
  - `myapt capabilities [--command PREFIX] --json` DEBE devolver versión, subcomandos, flags globales, códigos de salida y políticas activas `[safety]`, `[ppa]` y `[hostgrid]`.
  - `myapt doctor --json` DEBE diagnosticar `apt-get`, `dpkg --audit`, soporte `zstd`, locks activos, keyrings, directivas sin firma (`Trusted: yes`), espacio libre (`>= 256 MiB` mínimo recomendado), `hostgrid_enrolled` y proxy configurado, devolviendo `PASS`, `WARN`, `FAIL` o `SKIPPED` por componente.
  - `myapt search`, `myapt policy` y `myapt list` DEBEN respetar `--limit` (`20`/`50` por defecto) y acotar la salida JSON a `<= max_bytes` (`4096` por defecto, estableciendo `truncated: true` si se recorta).

### 1.6 Guardrails de Seguridad, Locks y Gobernanza HostGrid (`OPS-DEPLOY-GATE-01`)

- **REQ-016** `[MUST]` (`Unwanted`): MIENTRAS `MYAPT_READ_ONLY=1` o `[safety].read_only = true` esté activo, TODOS los comandos mutantes (`update`, `install`, `upgrade`, `remove`, `autoremove`, `clean`, `fix`, `ppa add/remove`, `repo add/remove`, `init`, `agent-init --write`) DEBEN abortar en `<= 1s` con código de salida `6` y `0` escrituras en disco. SI un comando mutante sobre APT/dpkg se invoca con `os.geteuid() != 0` (salvo `--dry-run`), ENTONCES EL SISTEMA DEBE abortar inmediatamente con código de salida `6` y hint `"Run as root or via sudo"` sin solicitar contraseñas interactivas.
- **REQ-017** `[MUST]` (`Unwanted`): SI la simulación previa de `install` o `upgrade` detecta `len(to_remove) > 0` sin `--allow-removals`, ENTONCES EL SISTEMA DEBE abortar antes de descargar o mutar con código de salida `6` listando los paquetes en `data.to_remove`. SI cualquier operación intentara remover paquetes listados en `[safety].protected_packages` (por defecto: `openssh-server`, `systemd`, `systemd-sysv`, `init`, `libc6`, `apt`, `dpkg`, `ca-certificates`, `sudo`, `ufw`, `nftables`, `hostgrid-agent`) sin `--allow-protected`, ENTONCES EL SISTEMA DEBE abortar con código `6`. SI `remove` o `autoremove` se ejecuta sin TTY y sin `--yes`, ENTONCES EL SISTEMA DEBE abortar en `<= 1s` con código `6`.
- **REQ-018** `[MUST]` (`State-driven`): MIENTRAS exista `/etc/hostgrid/agent.json` (ruta configurable en `[hostgrid].agent_config_path`) Y `[hostgrid].respect_governance = true` (activo por defecto), EL SISTEMA DEBE reportar `"hostgrid_enrolled": true` en `context` y `doctor`, y DEBE abortar los comandos de parcheo/remoción Día 2 (`upgrade`, `remove`, `autoremove`) con código de salida `6` emitiendo un `hint` que redirija al flujo gobernado de HostGrid (`hostgrid-mcp` → `propose_patch_plan`), salvo que se pase explícitamente `--allow-managed-host` (manteniendo permitidos `install` de paquetes nuevos y todos los comandos de solo lectura).
- **REQ-019** `[MUST]` (`Unwanted`): SI `/var/lib/dpkg/lock-frontend`, `/var/lib/dpkg/lock` o `/var/lib/apt/lists/lock` permanece bloqueado más allá de `lock_timeout_sec` (`60s` por defecto), ENTONCES EL SISTEMA DEBE inspeccionar `/proc` en modo solo lectura para reportar PID y nombre del proceso poseedor (sin terminarlo ni borrar locks automáticamente) y salir con código `1` más hint accionable.

### 1.7 Integración de Agentes, Empaquetado Launchpad e Higiene de Logs

- **REQ-020** `[SHOULD]` (`Event-driven`): CUANDO se ejecute `myapt agent-init [--format agents-md|claude|cursor] [--check] [--write PATH] [--json]`, EL SISTEMA DEBE emitir un bloque de instrucciones acotado (`<= 2048 bytes`), verificar presencia de marcadores con `--check` (`0` presente, `5` ausente), o insertar/actualizar idempotentemente el bloque delimitado en `--write PATH`, respetando `MYAPT_READ_ONLY=1` (`exit 6`).
- **REQ-021** `[MUST]` (`Ubiquitous`): EL SISTEMA DEBE distribuirse exclusivamente como paquete Debian `Architecture: all` (`debian/control`, `debian/rules` con `PYBUILD_DISABLE=test`, `pyproject.toml` con `setuptools>=61.0` y `license = { text = "MIT" }` según Guard `G5`) a través de `ppa:sinfallas/stuff` (`bzr/myapt`, series `noble`/`resolute`, compatible con Debian/Proxmox con Python `>= 3.11`), con `0` diálogos interactivos `debconf` durante la instalación y `0` dependencias (`Depends`/`Recommends`/`Suggests`) sobre `aria2`, `software-properties-common` o `gnupg`.
- **REQ-022** `[MUST]` (`Ubiquitous`): EL SISTEMA DEBE redactar cualquier credencial presente en URLs de proxy (`http://user:pass@host`) o cabeceras HTTP de `stdout`, `stderr`, sobres JSON y logs en `/var/log/myapt/*.log`, aplicando permisos `0640` y rotación automática reteniendo un máximo de `50` logs (`<= 5 MiB` cada uno).

---

## 2. Out of Scope (Anti-YAGNI)

- **Publicación en PyPI (`myapt-cli`) y generación de zipapp standalone (`myapt.pyz`):** distribución exclusivamente como `.deb` en `ppa:sinfallas/stuff`.
- **Backend opcional `aria2` (`downloader_aria2.py`, `Suggests: aria2`):** motor 100% Python stdlib puro (más fallback `apt-native` solo para repos con `auth.conf.d` o sin SHA-256).
- **Subcomando `myapt bootstrap` separado y archivos de perfil TOML de roles:** el aprovisionamiento en 1 llamada se realiza con `myapt install --update --clean <pkgs...>`, y la composición de roles vive en `ops-11x` / Ansible / Proxmox.
- **Gestión de flota multi-host, inventario CVE/EOL, Maker-Checker MFA, canary waves, rollback offline de producción o auditoría WORM** (responsabilidad exclusiva de `HostGrid`).
- **Soporte para otros gestores de paquetes** (`dnf`, `yum`, `zypper`, `apk`, `pacman`, `snap`, `flatpak`) — alcance estrictamente `apt`/`dpkg` (Debian/Ubuntu/Proxmox).
- **Servidor MCP embebido, daemon residente o timers systemd propios.**
- **Fork o reutilización de código de `ilikenwf/apt-fast`** (implementación 100% *clean-room* bajo licencia `MIT`).
- **Borrado automático de archivos `.lock` de `dpkg`/`apt` o envío de `SIGKILL` a procesos bloqueantes.**
- **Publicación automatizada de `.deb` a Launchpad desde CI/GitHub Actions** (`QA-GIT-GATE-01` / Soberanía Local vía `bzr/myapt`).
- **Instalación o manipulación de `apt-key` legado o escritura en `/etc/apt/trusted.gpg.d/`.**

---

## 3. Contracts & Behavioral Invariants

- **Inputs / Outputs:** Salida humana ultracompacta por defecto + sobre JSON minificado (`--json` o `MYAPT_JSON=1`, `schema_version: "1.0"`, `command`, `ok`, `exit_code`, `data`, opcionales `errors[]`/`hints[]`); códigos de salida deterministas `0, 1, 2, 4, 5, 6`; `stdout` estrictamente reservado al JSON cuando `--json` o `MYAPT_JSON=1` está activo.
- **Security & Isolation:** Cero invocación de shell (`shell=False`), validación regex de paquetes, anti-SSRF diferenciado (metadata bloqueada siempre; IPs globales en `ppa`/`repo add`; RFC1918 permitido para mirrors/proxies LAN en `downloader.py`), staging en el mismo filesystem `/var/cache/apt/archives/.myapt-staging-<pid>/` con SHA-256 + tamaño + `chmod 0644` + `os.replace()`, verificación OpenPGP v4 de claves PPA en stdlib + sonda `HEAD dists/<suite>/Release` + chequeo `zstd`, DEB822 `0644` con `Signed-By: /etc/apt/keyrings/...asc` compatible con `HostGrid`, `MYAPT_READ_ONLY=1`, bloqueo anti-remociones, paquetes protegidos y respeto a `OPS-DEPLOY-GATE-01` en hosts enrolados en HostGrid.
- **License Isolation (`CONTRACTS.md`):** Proyecto `MIT` dentro de la zona `ops-11x`; interacción con `HostGrid` (`GPL-3.0-only`) y `mygit` (`GPL-2.0-only`) estrictamente mediante contratos de archivos/CLI (`0` imports compartidos).

---

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-001 | MUST | PASS | `src/myapt/cli.py:L268` | `tests/unit/test_cli.unit.py` | Pure stdlib Python 3.11+, zero external deps, English CLI, help `<= 2s` |
| REQ-002 | MUST | PASS | `src/myapt/config.py:L342` | `tests/unit/test_config.unit.py` | Config TOML, `O_NOFOLLOW`, permissions check, exit `2` |
| REQ-003 | MUST | PASS | `src/myapt/reporting.py:L183` | `tests/unit/test_errors_reporting.unit.py` | Ultra-compact human default, `--json`/`MYAPT_JSON=1`, `--quiet-ok <= 512B`, exit codes |
| REQ-004 | MUST | PASS | `src/myapt/apt_runner.py:L77` | `tests/unit/test_planner.unit.py` | Non-interactive LXC-safe env + `dpkg` options + `shell=False` |
| REQ-005 | MUST | PASS | `src/myapt/safety.py:L60` | `tests/unit/test_safety_locks.unit.py` | Strict Debian package specifier regex (anti flag-injection) |
| REQ-006 | MUST | PASS | `src/myapt/downloader.py:L400` | `tests/unit/test_downloader.unit.py` | Parallel stdlib downloader (`--print-uris`, per-host caps, retries, `apt-native` fallback) |
| REQ-007 | SHOULD | PASS | `src/myapt/downloader.py:L265` | `tests/unit/test_downloader.unit.py` | Pure stdlib HTTP `Range` chunking `>= 2 MiB` with fallback |
| REQ-008 | MUST | PASS | `src/myapt/downloader.py:L326` | `tests/unit/test_downloader.unit.py` | Same-FS staging `.myapt-staging-<pid>` (`0700`->`0644`), SHA-256/size, atomic move |
| REQ-009 | MUST | PASS | `src/myapt/net_guard.py:L169` | `tests/unit/test_net_guard.unit.py` | Anti-SSRF (block metadata; global on ppa/repo; RFC1918 LAN mirrors/proxy `split=1`) |
| REQ-010 | MUST | PASS | `src/myapt/repos.py:L254` | `tests/unit/test_repos.unit.py` | Native `ppa add` + Release probe + Debian `focal->jammy->noble` + `zstd` check + OpenPGP v4 |
| REQ-011 | MUST | PASS | `src/myapt/openpgp.py:L227` | `tests/unit/test_openpgp.unit.py` | Fail-closed PPA validation (`0` files written on mismatch/404/zstd incompatibility) |
| REQ-012 | MUST | PASS | `src/myapt/repos.py:L356` | `tests/unit/test_repos.unit.py` | Custom signed DEB822 `repo add/remove` (`myapt-` scoped, global anti-SSRF) |
| REQ-013 | MUST | PASS | `src/myapt/planner.py:L278` | `tests/unit/test_planner.unit.py` | Read-only `plan` simulation (`0` writes, bounded JSON) |
| REQ-014 | MUST | PASS | `src/myapt/ops.py:L241` | `tests/unit/test_ops.unit.py` | Lifecycle ops, `install --update --clean`, log capture, `needrestart`-optional, Fail-Verbose + offline APT integration |
| REQ-015 | MUST | PASS | `src/myapt/views.py:L157` | `tests/unit/test_views.unit.py` | Read-only views (`context <= 4KB`, `capabilities`, `doctor`, `search`, `policy`, `list`) |
| REQ-016 | MUST | PASS | `src/myapt/safety.py:L165` | `tests/unit/test_safety_locks.unit.py` | `MYAPT_READ_ONLY=1` (`exit 6`) & non-root fail-fast (`exit 6`) |
| REQ-017 | MUST | PASS | `src/myapt/safety.py:L232` | `tests/unit/test_safety_locks.unit.py` | Unexpected removals, protected packages & non-TTY `--yes` guards |
| REQ-018 | MUST | PASS | `src/myapt/safety.py:L119` | `tests/unit/test_safety_locks.unit.py` | HostGrid enrollment detection & `OPS-DEPLOY-GATE-01` Day-2 guard (allows `install`) |
| REQ-019 | MUST | PASS | `src/myapt/locks.py:L69` | `tests/unit/test_safety_locks.unit.py` | Read-only `/proc` lock holder diagnostics without killing processes |
| REQ-020 | SHOULD | PASS | `src/myapt/agent_init.py:L122` | `tests/unit/test_agent_init.unit.py` | `agent-init` (`agents-md`/`claude`/`cursor`), `--check`, `--write` |
| REQ-021 | MUST | PASS | `debian/control:L18` | `tests/unit/test_ops.unit.py` | `.deb`-only Launchpad PPA `Architecture: all` (`G5`), `0` debconf prompts, `0` aria2/gnupg |
| REQ-022 | MUST | PASS | `src/myapt/apt_runner.py:L127` | `tests/unit/test_apt_runner.unit.py` | Proxy credential redaction + `0640` log rotation (`<= 50` files, `<= 5 MiB`) |
