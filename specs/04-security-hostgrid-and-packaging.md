<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Spec 04: Seguridad, Contrato HostGrid, Empaquetado PPA y Arranque LXC (`myapt`)

- **Relacionado con:** [myapt-v1-core.spec.md](myapt-v1-core.spec.md) · [02-architecture-and-modules.md](02-architecture-and-modules.md)

---

## 1. Modelo de Amenazas y Controles DevSecOps (11X)

| Amenaza | Vector típico con agentes IA / wrappers APT | Mitigación obligatoria en `myapt` |
| :--- | :--- | :--- |
| **Inyección de comandos / flags** | Un agente pasa `-o APT::Update::Pre-Invoke::=...` o `; rm -rf /` como nombre de paquete. | `subprocess.run(..., shell=False)` + regex Debian estricta que prohíbe `-` inicial y metacaracteres (`REQ-005`). |
| **Sustitución de clave GPG (MITM en keyserver)** | Descargar `.asc` desde keyserver sin verificar huella permite firmar repos falsos. | Consulta de `signing_key_fingerprint` sobre TLS a `api.launchpad.net` + validación CRC24 y huella OpenPGP v4 SHA-1 en stdlib antes de escribir en `/etc/apt/keyrings/` (`REQ-010`, `REQ-011`). |
| **`.deb` manipulado o truncado en descarga paralela** | Escritura directa a `/var/cache/apt/archives/` corrompe caché o deja artefactos parciales. | Descarga en staging temporal `0700` + verificación exacta de tamaño y `SHA-256` contra `--print-uris` + `os.replace()` atómico + validación final nativa de `apt-get` contra `InRelease` (`REQ-008`). |
| **Path traversal en nombres de archivo / config** | Mirror malicioso devuelve filename `../../etc/cron.d/pwn` o symlink en `/etc/myapt/config.toml`. | Validación `os.path.basename(fn) == fn` sin `/` ni `..`; apertura de `config.toml` con `O_NOFOLLOW` y rechazo si `mode & 0o002 != 0` (`REQ-002`, `REQ-008`). |
| **Remoción accidental de servicios críticos** | Resolver dependencias elimina `openssh-server`, `systemd`, `hostgrid-agent` o `gitlab-runner`. | Simulación previa obligatoria + bloqueo `exit 6` ante `len(to_remove) > 0` o coincidencia con `protected_packages` (`REQ-018`). |
| **Bypass de gobernanza Día 2 (`OPS-DEPLOY-GATE-01`)** | Un agente entra por SSH a un servidor ya enrolado en HostGrid y corre `upgrade` saltándose Maker-Checker + MFA. | Detección de `/etc/hostgrid/agent.json` bloqueando `upgrade`/`remove`/`autoremove` con `exit 6` y hint hacia `propose_patch_plan` (`REQ-019`). |
| **Fuga de credenciales de proxy** | `http://user:pass@proxy:3142` aparece en logs o salida JSON enviada al LLM. | Redacción de credenciales en URLs y cabeceras en `stdout`, `stderr`, JSON y logs `0640` (`REQ-023`). |
| **Bloqueo / Hang en sesión no interactiva** | Prompts de `debconf`, `tzdata`, `needrestart`, `ucf`, `sudo` o locks de `unattended-upgrades`. | `DEBIAN_FRONTEND=noninteractive`, `NEEDRESTART_MODE=l`, `DPkg::Lock::Timeout=60`, chequeo `euid == 0` fail-fast (`REQ-004`, `REQ-017`, `REQ-020`). |

---

## 2. Contrato Complementario con HostGrid (Cero Acoplamiento de Código)

Cumpliendo la frontera de licencias de `ops-11x-ecosystem/CONTRACTS.md` (`MIT` ↔ `GPL-3.0-only` = **0 imports compartidos**):

| Punto de contacto | Qué hace `myapt` (`MIT`, Día 0/1) | Qué hace `HostGrid` (`GPL-3.0-only`, Día 2) |
| :--- | :--- | :--- |
| **Repositorios DEB822** | Escribe `/etc/apt/sources.list.d/myapt-*.sources` con `Signed-By: /etc/apt/keyrings/myapt-*.asc` (`0644`), nunca `Trusted: yes`. | `hostgrid-agent` recolecta `.sources` y valida `deb822SignedByRe` (`HasTrustedKeyring == true`, `HasUnsignedRepoDirective == false`). |
| **Enrolamiento del host** | Puede instalar `hostgrid-agent` durante `myapt bootstrap` antes de existir `/etc/hostgrid/agent.json`. | Al enrolarse crea `/etc/hostgrid/agent.json` (`0600`) y asume gobierno de parches. |
| **Operación post-enrolamiento** | Detecta `/etc/hostgrid/agent.json` → reporta `"hostgrid_enrolled": true` y bloquea `upgrade`/`remove`/`autoremove` salvo `--allow-managed-host`. | Ejecuta `REPO_PRECHECK` → `DRY_RUN` + prefetch rollback → aprobación `Maker-Checker` + MFA → canary waves → `Safe Mode` rollback. |
| **Operaciones de solo lectura** | `myapt context`, `doctor`, `plan`, `search`, `policy`, `list` siguen funcionando libremente en nodos HostGrid (`0` mutaciones). | Sin interferencia alguna. |

---

## 3. Empaquetado Debian / Launchpad PPA (`ppa:sinfallas/stuff`) — Guard `G5`

Alineado 100% con el flujo soberano de `mygit` (`bzr/mygit` + `debian/`) y `ops-11x/packaging/deb-payloads/`:

### `debian/control` (referencia)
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
Standards-Version: 4.7.0
Rules-Requires-Root: no
Homepage: https://docs-11x.tecnoconsultores.net/myapt/
Vcs-Git: https://github.com/tecno-consultores/myapt.git
Vcs-Browser: https://github.com/tecno-consultores/myapt

Package: myapt
Architecture: all
Depends:
 apt,
 ca-certificates,
 dpkg,
 python3 (>= 3.11),
 ${misc:Depends},
 ${python3:Depends},
Suggests:
 aria2,
Description: Token-efficient parallel APT CLI for AI agents and Ops-11X provisioning
 Pure Python 3.11+ standard-library CLI wrapper for APT/dpkg featuring
 parallel stdlib downloads with SHA-256 verification, native DEB822 PPA
 management without software-properties-common or gnupg, LXC-safe
 non-interactive execution, HostGrid Day-2 governance awareness, and
 byte-capped minified JSON output for AI coding agents.
```

### Reglas de Compatibilidad Launchpad (`G5`)
1. **`pyproject.toml`:** `requires = ["setuptools>=61.0"]` para compilar limpio tanto en **Ubuntu 24.04 (`noble`)** como en **Ubuntu 26.04 (`resolute`)** y **Debian 12/13**.
2. **`debian/rules`:** `export PYBUILD_DISABLE=test` (los tests completos corren en Docker Rule Zero antes del release; el buildd de Launchpad no tiene pytest/red).
3. **Configuración por defecto:** instala `/etc/myapt/config.toml` como conffile (`0644`), crea `/var/log/myapt` (`0750`) y **0 templates `debconf`** (instalación silenciosa garantizada).
4. **Canales de distribución:**
   - **Launchpad PPA (`ppa:sinfallas/stuff`):** `myapt` (`Architecture: all`, subida manual GPG vía `bzr/myapt`).
   - **PyPI:** `myapt-cli` (permite también `uvx --from myapt-cli myapt ...` o `pipx`).

---

## 4. Patrones de Bootstrap Día 0 en Proxmox LXC (Resolviendo el "Huevo y la Gallina")

Cuando el agente crea un LXC nuevo desde un template estándar de Ubuntu 24.04/26.04 en Proxmox (`mcp-proxmox-rest`), dispone de **3 opciones ordenadas de menor a mayor automatización**:

### Patrón A (Recomendado): Template LXC "Golden Base" en Proxmox
- Preparas 1 sola vez un template LXC con `ppa:sinfallas/stuff` + `myapt` + `mygit` preinstalados.
- Cada LXC clonado por el agente arranca en `< 3s` con `myapt` listo desde el **comando #1** (`myapt bootstrap --packages ... --quiet-ok --json`).

### Patrón B (LXC virgen sin template previo): Empaquetado *Single-File* Zipapp vía `pct push`
- El build de `myapt` también produce un artefacto `myapt.pyz` (zipapp Python stdlib de `~40 KB`, `0` deps).
- En un LXC recién creado, el flujo empuja `myapt.pyz` a `/tmp/myapt.pyz` y corre en **1 sola llamada**:
  ```bash
  python3 /tmp/myapt.pyz bootstrap --ppa sinfallas/stuff --packages myapt,mygit,ops-11x-target-host --clean --quiet-ok --json
  ```
- Así `myapt` configura el PPA en DEB822 sin `software-properties-common` y **se autoinstala como paquete `.deb` oficial gestionado por APT** en un único JSON de `~280 bytes`.

### Patrón C (Manual / Cloud-Init sin `pct push`): Snippet Cloud-Init mínimo
- Cloud-Init añade el archivo DEB822 `ppa:sinfallas/stuff` + `.asc` e instala `myapt` en el primer arranque; el agente solo interactúa con `myapt --json`.
