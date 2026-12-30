<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Spec 04: Seguridad, Contrato HostGrid, Empaquetado PPA y Arranque LXC (`myapt`)

- **Relacionado con:** [myapt-v1-core.spec.md](myapt-v1-core.spec.md) · [myapt-v0.2-hold.spec.md](myapt-v0.2-hold.spec.md) · [02-architecture-and-modules.md](02-architecture-and-modules.md)

---

## 1. Modelo de Amenazas y Controles DevSecOps (11X)

| Amenaza | Vector típico con agentes IA / wrappers APT | Mitigación obligatoria en `myapt` |
| :--- | :--- | :--- |
| **Inyección de comandos / flags / DEB822** | Un agente pasa `-o APT::Update::Pre-Invoke::=...`, `; rm -rf /`, o `\nTrusted: yes` en `--uri`/`--suite`. | `subprocess.Popen(..., shell=False)` con `stdin=subprocess.DEVNULL` y `start_new_session=True` + regex Debian estricta (`REQ-005`) + sanitización single-line DEB822 y rechazo de espacios/control/userinfo en URLs (`net_guard.py`, `_deb822_io.py`). |
| **SSRF / DNS rebinding / Metadata exfiltration** | Key URL, redirect, IPv6/IPv4 no canónico o DNS rebinding apunta a `169.254.169.254`, NAT64/6to4/Teredo/SIIT o servicios internos. | Bloqueo absoluto de `169.254.0.0/16`, `fe80::/10`, IPv4-mapped, NAT64 (`64:ff9b::/96`), 6to4 (`2002::/16`), Teredo, IPv6 reservado, RFC 2765 SIIT (`::ffff:0:0:0/96`), `::/96` obsoleto e IPv4 no canónico; `_StrictProxyHandler` (sin bypass `no_proxy` ni reenvío de `Proxy-Authorization`), eliminación de `Authorization` cross-origin en redirects y conexión TCP fijada a la IP validada preservando SNI TLS; solo IPs globales en `ppa add`/`repo add`; LAN RFC1918/ULA/CGNAT y proxy loopback permitidos en `downloader.py` (`REQ-009`). |
| **Sustitución o inyección de clave GPG** | Descargar `.asc` desde keyserver sin verificar huella o anexar una segunda clave primaria Tag 6 permite firmar repos falsos. | Consulta de `signing_key_fingerprint` sobre TLS a `api.launchpad.net` + validación de bloque ASCII-armor único, CRC24 y exactamente un paquete Tag 6 v4 en stdlib antes de escribir en `/etc/apt/keyrings/` (`REQ-010`, `REQ-011`). |
| **Error `zstd` / `404` en PPA sobre Debian/Proxmox** | Añadir suite inexistente (`bookworm`) o `noble` (`zstd`) en un `dpkg` antiguo rompe `apt`/`dpkg`. | Sonda previa `HEAD dists/<suite>/Release` (`200 OK`) + orden configurable `["focal", "jammy", "noble"]` + chequeo de soporte `zstd` en `dpkg` (`REQ-010`, `REQ-011`). |
| **`.deb` manipulado o `EXDEV` en descarga paralela** | Staging en `/tmp` (`tmpfs`) falla al mover a `/var/cache/apt/archives/`; escritura en `partial/` choca con `_apt`. | Staging `0700` en `/var/cache/apt/archives/.myapt-staging-<pid>/` (mismo filesystem) + verificación tamaño y `SHA-256` + `chmod 0644` + `os.replace()` atómico (`REQ-008`). |
| **Path traversal en nombres de archivo / config / suite** | Mirror malicioso devuelve `../../etc/cron.d/pwn`, `--suite` incluye `..`, o symlink/FIFO en `/etc/myapt/config.toml`. | Validación `os.path.basename(fn) == fn` sin `/` ni `..` y anti-traversal `SUITE_RE` (`repos.py`); apertura de `config.toml` con `O_NOFOLLOW | O_NONBLOCK`, tope de lectura de `1 MiB`, verificación de archivo regular, propietario `root`/sin escritura de grupo bajo `root` y rechazo si `mode & 0o002 != 0` (`REQ-002`, `REQ-008`, `REQ-011`). |
| **Remoción accidental de servicios críticos** | Resolver dependencias elimina `openssh-server`, `systemd`, `hostgrid-agent` o `gitlab-runner`. | Simulación previa obligatoria + bloqueo `exit 6` ante `len(to_remove) > 0` o coincidencia con `protected_packages` (`REQ-017`). |
| **Bypass de gobernanza Día 2 (`OPS-DEPLOY-GATE-01`)** | Un agente corre `upgrade`/`remove`/`autoremove`/`fix`/`hold`/`unhold` en un servidor enrolado en HostGrid saltándose Maker-Checker + MFA. | Detección fail-closed de `/etc/hostgrid/agent.json` bloqueando `upgrade`/`remove`/`autoremove`/`fix`/`hold`/`unhold` con `exit 6` y hint hacia `propose_patch_plan`, manteniendo permitido `install` (`REQ-018`, `REQ-025`). |
| **Fuga de credenciales de proxy** | `http://user:pass@proxy:3142` aparece en logs o JSON enviado al LLM. | Redacción de credenciales en URLs y cabeceras en `stdout`, `stderr`, JSON y logs `0640` (`REQ-022`). |
| **Bloqueo / Hang en sesión no interactiva** | Prompts de `debconf`, `tzdata`, `needrestart`, `ucf`, `sudo` o locks de `unattended-upgrades`. | `DEBIAN_FRONTEND=noninteractive`, `NEEDRESTART_MODE=l`, `DPkg::Lock::Timeout=60`, chequeo `euid == 0` fail-fast (`REQ-004`, `REQ-016`, `REQ-019`). |

---

## 2. Contrato Complementario con HostGrid (Cero Acoplamiento de Código)

Cumpliendo la frontera de licencias de `ops-11x-ecosystem/CONTRACTS.md` (`MIT` ↔ `GPL-3.0-only` = **0 imports compartidos**):

| Punto de contacto | Qué hace `myapt` (`MIT`, Día 0/1) | Qué hace `HostGrid` (`GPL-3.0-only`, Día 2) |
| :--- | :--- | :--- |
| **Repositorios DEB822** | Escribe `/etc/apt/sources.list.d/myapt-*.sources` con `Signed-By: /etc/apt/keyrings/myapt-*.asc` (`0644`), nunca `Trusted: yes`. | `hostgrid-agent` recolecta `.sources` y valida `deb822SignedByRe` (`HasTrustedKeyring == true`, `HasUnsignedRepoDirective == false`). |
| **Enrolamiento del host** | Puede instalar `hostgrid-agent` con `myapt install --update` antes de existir `/etc/hostgrid/agent.json`. | Al enrolarse crea `/etc/hostgrid/agent.json` (`0600`) y asume gobierno de parches. |
| **Operación post-enrolamiento** | Detecta `/etc/hostgrid/agent.json` (fail-closed) → reporta `"hostgrid_enrolled": true`, bloquea `upgrade`/`remove`/`autoremove`/`fix`/`hold`/`unhold` salvo `--allow-managed-host`, y permite `install` de paquetes nuevos + lecturas. | Ejecuta `REPO_PRECHECK` → `DRY_RUN` + prefetch rollback → aprobación `Maker-Checker` + MFA → canary waves → `Safe Mode` rollback. |

---

## 3. Empaquetado Debian / Launchpad PPA (`ppa:sinfallas/stuff`) — Guard `G5`

Distribución **exclusivamente `.deb`** vía Launchpad (`bzr/myapt` → `git+ssh://sinfallas@git.launchpad.net/~sinfallas/+git/myapt`):

### `debian/control` (canónico)
```debcontrol
Source: myapt
Section: admin
Priority: optional
Maintainer: Jesus Palencia <sinfallas@gmail.com>
Build-Depends:
 debhelper-compat (= 13),
 dh-python,
 pybuild-plugin-pyproject,
 python3-all,
 python3-setuptools,
 python3-wheel,
Standards-Version: 4.7.0
Rules-Requires-Root: no
Homepage: https://github.com/tecno-consultores/myapt
Vcs-Git: https://github.com/tecno-consultores/myapt.git
Vcs-Browser: https://github.com/tecno-consultores/myapt

Package: myapt
Architecture: all
Depends:
 apt,
 ca-certificates,
 dpkg (>= 1.21.0),
 python3 (>= 3.11),
 ${misc:Depends},
 ${python3:Depends},
Description: Token-efficient parallel APT CLI for AI agents and Ops-11X
 Pure Python 3.11+ standard-library CLI wrapper for APT/dpkg featuring
 parallel stdlib downloads with SHA-256 verification, native DEB822 PPA
 management without software-properties-common or gnupg, LXC-safe
 non-interactive execution, HostGrid Day-2 governance awareness, and
 byte-capped minified JSON output for AI coding agents.
```

### Reglas de Compatibilidad Launchpad (`G5`)
1. **`pyproject.toml`:** `requires = ["setuptools>=61.0"]` y `license = { text = "MIT" }` para compilar limpio en **Ubuntu 24.04 (`noble`)** y **Ubuntu 26.04 (`resolute`)** (y ejecutable en Debian 12+/Proxmox 8+ con Python `>= 3.11`).
2. **`debian/rules`:** `export PYBUILD_NAME=myapt`, `export PYBUILD_DISABLE=test` y `execute_after_dh_fixperms:` con `chmod 0750 debian/myapt/var/log/myapt`.
3. **Configuración por defecto:** instala `/etc/myapt/config.toml` como conffile (`0644`), crea `/var/log/myapt` (`0750` vía `execute_after_dh_fixperms` y en `debian/postinst` durante `configure` respetando `${DPKG_ROOT:-}`, rechazando symlinks con `! -L` y respetando `dpkg-statoverride --list /var/log/myapt`), limpia `${DPKG_ROOT:-}/var/log/myapt` en `debian/postrm` durante `purge` (solo si es directorio y `! -L`), **0 templates `debconf`** y **0 dependencias** sobre `aria2`, `software-properties-common` o `gnupg`.

---

## 4. Arranque Día 0 en Proxmox LXC (Sin Huevo y Gallina)

Dado que `myapt` se instala como `.deb` desde `ppa:sinfallas/stuff`:

1. **Template LXC "Golden Base" en Proxmox (Recomendado):** un template base con `ppa:sinfallas/stuff` + `myapt` + `mygit` ya preinstalados; cada LXC clonado por el agente arranca en `< 3s` operando 100% con `myapt install --update --clean ... --quiet-ok --json`.
2. **LXC virgen sin template:** el aprovisionamiento inicial añade el `.sources` + clave de `ppa:sinfallas/stuff` e instala `myapt` con un único `DEBIAN_FRONTEND=noninteractive apt-get -qq update && apt-get -qq install -y myapt`; a partir de ahí, todo el resto de paquetes y repos terceros (Docker, Postgres, PHP, etc.) se gestiona exclusivamente con `myapt`.
