<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Spec 02: Arquitectura Técnica, Módulos y Motores Internos (`myapt`)

- **Relacionado con:** [myapt-v1-core.spec.md](myapt-v1-core.spec.md)
- **Runtime:** Python `3.11+` stdlib puro (`dependencies = []`)
- **Reglas QA-11X de complejidad:** Ruff `C901 <= 5`, `PLR0913 <= 4` (usar dataclasses de opciones/contexto), `PLR0911 <= 4`, cobertura de ramas `>= 95%`.

---

## 1. Arquitectura de Alto Nivel

```mermaid
flowchart TD
    Agent["AI Agent / Human / Proxmox pct exec"] --> CLI["cli.py (Parser + Dispatch)"]
    CLI --> Safety["safety.py (Read-Only, Root, Removals, Protected, HostGrid)"]
    CLI --> Config["config.py (TOML + O_NOFOLLOW + Env)"]
    CLI --> Report["reporting.py (Minified JSON, --quiet-ok, --max-bytes)"]

    Safety --> Planner["planner.py (apt-get -s Parser)"]
    Safety --> Ops["ops.py (update, install, upgrade, remove, fix, bootstrap)"]
    Safety --> Repos["repos.py (ppa/repo DEB822 + OpenPGP v4 Stdlib)"]
    CLI --> Views["views.py (context, doctor, capabilities, search, policy, list)"]

    Ops --> Planner
    Ops --> Downloader["downloader.py (Stdlib Parallel + Range + SHA-256)"]
    Ops --> Runner["apt_runner.py (Non-Interactive Exec + Log Capture)"]
    Downloader --> Cache["/var/cache/apt/archives/ (Atomic Move)"]
    Runner --> APT["apt-get / dpkg (Native OS Verification & Unpack)"]
    Runner --> Logs["/var/log/myapt/<run_id>.log (0640 Rotated)"]
    Repos --> Keyrings["/etc/apt/keyrings/myapt-*.asc (0644)"]
    Repos --> Sources["/etc/apt/sources.list.d/myapt-*.sources (0644)"]
```

---

## 2. Estructura de Paquete y Fronteras de Capas

### Árbol de Directorios (`src/myapt/`)

```text
myapt/
├── pyproject.toml                  # setuptools>=61.0 (Guard G5 Ubuntu 24.04), dependencies=[]
├── debian/                         # Launchpad PPA (Architecture: all, 0 debconf prompts)
├── architecture/myapt.calm.json    # FINOS CALM (7 controles de seguridad obligatorios)
├── .agents/boundaries.json         # Reglas topológicas verificadas con Graphify AST
├── specs/
│   ├── myapt-v1-core.spec.md
│   ├── 02-architecture-and-modules.md
│   ├── 03-cli-and-json-contracts.md
│   ├── 04-security-hostgrid-and-packaging.md
│   └── 05-qa-11x-test-pyramid-and-lab.md
├── src/myapt/
│   ├── __init__.py                 # __version__
│   ├── __main__.py                 # python3 -m myapt
│   ├── cli.py                      # argparse + grupos Human / AI-Automation + dispatch
│   ├── errors.py                   # ExitCode (0,1,2,4,5,6) + MyAptError + redaction helpers
│   ├── config.py                   # Carga segura config.toml (O_NOFOLLOW, perm check)
│   ├── models.py                   # Dataclasses tipadas (PlanResult, DownloadItem, RunOutcome...)
│   ├── reporting.py                # Envelope JSON, minificación, --max-bytes, human renderer
│   ├── safety.py                   # Guardrails: READ_ONLY, euid==0, regex pkg, removals, HostGrid
│   ├── apt_runner.py               # Wrapper no interactivo apt-get/dpkg + captura + extractor errores
│   ├── planner.py                  # Parser determinista de apt-get -s y --print-uris
│   ├── downloader.py               # Motor paralelo stdlib + HTTP Range + verificación SHA-256 + proxy
│   ├── downloader_aria2.py         # Backend opcional silencioso aria2c -i (REQ-024)
│   ├── openpgp.py                  # Parser RFC 4880 ASCII Armor + CRC24 + Fingerprint v4 SHA-1
│   ├── repos.py                    # Launchpad API + DEB822 .sources + gestión myapt-*
│   ├── ops.py                      # Orquestación: update, install, upgrade, remove, clean, fix, bootstrap
│   ├── views.py                    # Solo lectura: context, doctor, capabilities, search, policy, list
│   ├── locks.py                    # Inspección solo lectura de locks APT/dpkg y /proc
│   └── agent_init.py               # Generación/verificación de bloques AGENTS.md / CLAUDE.md / .cursorrules
└── tests/
    ├── unit/                       # >= 95% branch coverage (HTTP stubs + fake apt-get)
    ├── integration/                # Repositorio APT local offline real + dpkg aislado
    └── lab/                        # Escenarios embebidos espejo de myapt-lab
```

### Fronteras Topológicas (`.agents/boundaries.json`)

| Capa | Módulos | Puede importar | Prohibido importar |
| :--- | :--- | :--- | :--- |
| **L0 Core** | `errors`, `models`, `openpgp` | Solo Python stdlib | Cualquier otro módulo interno |
| **L1 Config & I/O** | `config`, `locks`, `apt_runner`, `reporting` | L0 + stdlib | `ops`, `views`, `cli`, `repos` |
| **L2 Domain Engines** | `planner`, `safety`, `downloader`, `downloader_aria2`, `repos` | L0, L1 | `cli`, `ops`, `views` |
| **L3 Orchestration** | `ops`, `views`, `agent_init` | L0, L1, L2 | `cli` |
| **L4 Presentation** | `cli`, `__main__` | L0–L3 | Ninguno (entry point) |

---

## 3. Flujo del Motor de Descarga Paralela + Instalación (Secuencia)

```mermaid
sequenceDiagram
    participant Ag as AI Agent
    participant CLI as myapt install
    participant Saf as safety.py
    participant Pln as planner.py
    participant Dlr as downloader.py (stdlib)
    participant Apt as apt-get / dpkg

    Ag->>CLI: myapt install docker-ce nginx --quiet-ok --json
    CLI->>Saf: check_read_only(), check_root(), validate_pkg_names()
    CLI->>Pln: simulate(apt-get -s install ...)
    Pln-->>CLI: PlanResult(to_install, to_upgrade, to_remove)
    CLI->>Saf: check_removals(plan) & check_protected(plan)
    CLI->>Pln: resolve_uris(apt-get --print-uris -qq ...)
    Pln-->>CLI: list[DownloadItem(url, filename, size, sha256)]
    CLI->>Dlr: fetch_all(items, workers=6, host_caps)
    Note over Dlr: 1. Omite .deb ya válidos en caché<br/>2. Descarga paralela en staging 0700<br/>3. HTTP Range (>=2 MiB, sin proxy LAN)<br/>4. Verifica size + SHA-256<br/>5. os.replace() -> /var/cache/apt/archives/
    Dlr-->>CLI: DownloadReport(downloaded, cached, bytes, ms)
    CLI->>Apt: DEBIAN_FRONTEND=noninteractive apt-get -y --no-download install ...
    Note over Apt: Log completo capturado en /var/log/myapt/<run_id>.log
    Apt-->>CLI: rc=0 + stdout/stderr capturados
    CLI-->>Ag: {"schema_version":"1.0","command":"install","ok":true,"exit_code":0,"data":{...}} (<=512B)
```

> [!TIP]
> **Detalle clave de `--no-download`:** una vez que `downloader.py` verificó SHA-256 y colocó todos los `.deb` en `/var/cache/apt/archives/`, invocar `apt-get` con `--no-download` garantiza que APT valide las firmas contra sus listas `InRelease` y desempaquete **sin re-descargar nada ni abrir sockets de red extra**.

---

## 4. Verificador OpenPGP v4 Puro en Stdlib (`openpgp.py`)

Para eliminar `software-properties-common` y `gnupg` sin sacrificar seguridad criptográfica:

1. **Entrada:** Bloque ASCII-armored descargado sobre HTTPS (`https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x<FPR>&exact=on`) y huella esperada de `40` hex obtenida por HTTPS desde Launchpad API (`signing_key_fingerprint`).
2. **Decodificación RFC 4880 (Sección 6):**
   - Localiza `-----BEGIN PGP PUBLIC KEY BLOCK-----` y `-----END PGP PUBLIC KEY BLOCK-----`.
   - Ignora cabeceras (`Version:`, `Comment:`) hasta la línea en blanco separadora.
   - Separa la línea final de checksum `=<4-char-base64>` y valida el **CRC-24** (`init = 0xB704CE`, `poly = 0x1864CFB`) sobre los bytes decodificados en Base64.
3. **Extracción del paquete Public-Key (Tag 6, RFC 4880 Sección 4.2 & 12.2):**
   - Soporta cabecera de paquete formato antiguo (`bit 6 == 0`, tag `(first >> 2) & 0x0F == 6`) y nuevo (`bit 6 == 1`, tag `first & 0x3F == 6`).
   - Verifica versión del paquete `body[0] == 4` (OpenPGP v4; rechaza v3 obsoletos).
   - Calcula `fingerprint = hashlib.sha1(b"\x99" + struct.pack(">H", len(body)) + body).hexdigest().upper()`.
4. **Aserción fail-closed:** `hmac.compare_digest(fingerprint, expected_fpr.upper())`. Si no coincide, se aborta con código `4` y **cero archivos escritos** en `/etc/apt/`.
5. **Escritura compatible con APT moderno y HostGrid:**
   - `/etc/apt/keyrings/myapt-ppa-<owner>-<ppa>.asc` (`0644`, `root:root`)
   - `/etc/apt/sources.list.d/myapt-ppa-<owner>-<ppa>.sources` (`0644`, `root:root`):
     ```ini
     Types: deb
     URIs: https://ppa.launchpadcontent.net/sinfallas/stuff/ubuntu
     Suites: noble
     Components: main
     Signed-By: /etc/apt/keyrings/myapt-ppa-sinfallas-stuff.asc
     ```
   - Esta línea exacta `Signed-By: /etc/apt/keyrings/...asc` cumple el regex `(?i)^\s*signed-by\s*:\s*\S+` de `HostGrid` (`agent/internal/collectors/system.go:60`).

---

## 5. Estrategia de Captura de Logs y Extracción de Errores (*Pass-Quiet / Fail-Verbose*)

* **Directorio de logs:** `/var/log/myapt/` (`0750`, `root:adm` o `root:root`), archivos `<YYYYMMDDTHHMMSSZ>-<command>-<pid>.log` (`0640`).
* **Rotación automática:** al iniciar cada comando mutante, elimina logs antiguos si el conteo supera `[logging].max_log_files` (`50`), y trunca el guardado en disco si un proceso defectuoso supera `[logging].max_file_bytes` (`5242880` = 5 MiB).
* **Extractor de diagnóstico ante fallo (`rc != 0`):**
  1. Escanea el log capturado buscando patrones de alta señal: `^E:`, `^dpkg: error`, `^subprocess .* returned error exit status`, `Unmet dependencies`, `Depends: .* but it is not`, `Could not get lock`, `No space left on device`, `NO_PUBKEY`, `Hash Sum mismatch`, `Unable to locate package`.
  2. Si no hay match de patrón, toma las últimas `15` líneas no vacías sin ANSI.
  3. Genera `hints[]` deterministas por firma de error:
     - `dpkg was interrupted` → `"Run 'myapt fix --json' to repair interrupted dpkg state."`
     - `Could not get lock` → `"Lock held by PID <pid> (<comm>); wait or inspect with 'myapt doctor --json'."`
     - `Unable to locate package` → `"Run 'myapt update --json' or verify package name with 'myapt search <query> --json'."`
     - `No space left on device` → `"Run 'myapt clean --json' and check free disk space with 'myapt doctor --json'."`
  4. Recorta `errors[]` estrictamente para que el JSON final nunca supere `--max-bytes` (`4096` por defecto).

---

## 6. Esquema de Configuración (`/etc/myapt/config.toml`)

```toml
[defaults]
update_timeout_sec = 120
apt_timeout_sec = 600
lock_timeout_sec = 60
max_bytes = 4096
no_recommends = false

[download]
engine = "stdlib"                 # "stdlib" (default, 0 deps) | "aria2" (optional)
workers = 6                       # 1..16 concurrent .deb downloads
max_connections_per_host = 4      # default per-mirror cap
ppa_connections_per_host = 2      # conservative cap for ppa.launchpadcontent.net
range_min_bytes = 2097152         # 2 MiB threshold for HTTP Range chunking
range_chunks = 4                  # 1..8 chunks per large file
http_timeout_sec = 30
retries = 3
require_https = false             # true forces https:// for all APT mirrors
proxy = ""                        # e.g. "http://10.0.0.5:3142" (apt-cacher-ng)

[safety]
read_only = false
allow_removals = false
protected_packages = [
  "openssh-server",
  "systemd",
  "systemd-sysv",
  "init",
  "libc6",
  "apt",
  "dpkg",
  "ca-certificates",
  "sudo",
  "ufw",
  "nftables",
  "hostgrid-agent",
]

[hostgrid]
respect_governance = true
agent_config_path = "/etc/hostgrid/agent.json"

[logging]
dir = "/var/log/myapt"
max_log_files = 50
max_file_bytes = 5242880
```

---

## 7. Controles FINOS CALM (`architecture/myapt.calm.json`)

| Control CALM | Implementación concreta en `myapt` |
| :--- | :--- |
| **Input Validation** | Regex estricta Debian para paquetes (`REQ-005`), slugs PPA (`REQ-011`) y nombres de repo (`REQ-012`); `shell=False`. |
| **Cryptographic Integrity** | Verificación SHA-256 + tamaño de `.deb` (`REQ-008`) + verificación OpenPGP v4 CRC24/SHA-1 de claves PPA (`REQ-010`). |
| **Least Privilege & Guardrails** | `MYAPT_READ_ONLY=1`, chequeo `euid == 0` fail-fast, bloqueo anti-remociones y paquetes protegidos (`REQ-017`, `REQ-018`). |
| **Governance Interoperability** | Detección `/etc/hostgrid/agent.json` + respeto a `OPS-DEPLOY-GATE-01` en Día 2 (`REQ-019`). |
| **Secret Redaction** | Redacción de credenciales de proxy/HTTP en `stdout`, `stderr`, JSON y logs `0640` (`REQ-023`). |
| **Supply Chain & Build Sovereignty** | `dependencies = []`, `Architecture: all`, firma manual GPG en Launchpad (`QA-GIT-GATE-01`, `G5`). |
| **Deterministic Observability** | Logs rotados `0640` + sobre JSON con `schema_version`, `exit_code`, `duration_ms` y `log_path` (`REQ-003`, `REQ-014`). |
