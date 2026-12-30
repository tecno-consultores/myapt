<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Spec 02: Arquitectura Técnica, Módulos y Motores Internos (`myapt`)

- **Relacionado con:** [myapt-v1-core.spec.md](myapt-v1-core.spec.md) · [myapt-v0.2-hold.spec.md](myapt-v0.2-hold.spec.md)
- **Runtime:** Python `3.11+` stdlib puro (`dependencies = []`) — sin `aria2`, sin `software-properties-common`, sin `gnupg`
- **Reglas QA-11X de complejidad:** Ruff `C901 <= 5`, `PLR0913 <= 4` (usar dataclasses de opciones/contexto), `PLR0911 <= 4`, cobertura de ramas `>= 95%`.

---

## 1. Arquitectura de Alto Nivel

```mermaid
flowchart TD
    Agent["AI Agent / Human / Proxmox pct exec"] --> CLI["cli.py (Parser + Dispatch)"]
    CLI --> Safety["safety.py (Read-Only, Root, Removals, Protected, HostGrid)"]
    CLI --> Config["config.py (TOML + O_NOFOLLOW + Env)"]
    CLI --> Report["reporting.py (Compact Human / Minified JSON / --quiet-ok)"]

    Safety --> Planner["planner.py (apt-get -s & --print-uris Parser)"]
    Safety --> Ops["ops.py / _hold.py (update, install --update --clean, upgrade, remove, autoremove, clean, fix, hold, unhold)"]
    Safety --> Repos["repos.py (ppa/repo DEB822 + Release Probe + zstd + OpenPGP v4)"]
    CLI --> Views["views.py (context, doctor, capabilities, search, policy, list)"]

    Ops --> Planner
    Ops --> Downloader["downloader.py (Stdlib Parallel + Range + Same-FS Staging + SHA-256)"]
    Ops --> Runner["apt_runner.py (Non-Interactive Exec + Log Capture)"]
    Downloader --> Staging["/var/cache/apt/archives/.myapt-staging-<pid>/ (0700 -> 0644)"]
    Staging --> Cache["/var/cache/apt/archives/ (Atomic os.replace)"]
    Runner --> APT["apt-get / dpkg (Native Verification & Unpack)"]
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
├── config/config.toml              # Conffile por defecto instalado en /etc/myapt/config.toml
├── debian/                         # Launchpad PPA (Architecture: all, 0 debconf prompts)
├── architecture/myapt.calm.json    # FINOS CALM (controles de seguridad obligatorios)
├── .agents/boundaries.json         # Reglas topológicas verificadas con Graphify AST
├── specs/
│   ├── myapt-v1-core.spec.md       # Spec EARS aprobada (REQ-001..REQ-022)
│   ├── myapt-v0.2-hold.spec.md     # Spec EARS aprobada (REQ-023..REQ-028: hold/unhold, list --held, trixie/resolute)
│   ├── 02-architecture-and-modules.md
│   ├── 03-cli-and-json-contracts.md
│   ├── 04-security-hostgrid-and-packaging.md
│   └── 05-qa-11x-test-pyramid-and-lab.md
├── src/myapt/
│   ├── __init__.py                 # __version__ (single source of truth)
│   ├── __main__.py                 # python3 -m myapt
│   ├── _apt_conf.py                # Parser de apt.conf(.d) proxy y auth.conf(.d)
│   ├── _catalog.py                 # Catálogo de subcomandos/flags para capabilities
│   ├── _cli_parser.py              # Construcción de argparse + grupos Human / AI-Automation
│   ├── _deb822_io.py               # Sanitización DEB822, escritura atómica + rollback y lectura O_NOFOLLOW
│   ├── _hold.py                    # Ejecución hold/unhold sobre dpkg-query y apt-mark (helper L3 de ops.py)
│   ├── _http_fetch.py              # Cliente HTTP(S) stdlib con deadline total, max_bytes, Retry-After
│   ├── _queries.py                 # Consultas dpkg-query / apt-cache / apt-mark (helper L3 de views.py y _hold.py)
│   ├── _net_policy.py              # Validación anti-SSRF IP/URL, DNS resolver y políticas NetPolicy
│   ├── _range_fetch.py             # Motor HTTP Range multi-segmento y degradación transparente a flujo único
│   ├── _sources.py                 # Parser de fuentes APT (.sources + .list)
│   ├── _sysinfo.py                 # Lectura /etc/os-release (UBUNTU_CODENAME) y sondas dpkg zstd
│   ├── cli.py                      # Dispatch CLI, _RunState, MYAPT_JSON=1 y manejo estructurado de excepciones
│   ├── errors.py                   # ExitCode (0,1,2,4,5,6) + MyAptError + redacción de secretos
│   ├── config.py                   # Carga segura config.toml (O_NOFOLLOW, O_NONBLOCK, root-owner/perm check)
│   ├── models.py                   # Dataclasses tipadas (PlanResult, DownloadItem, FixRequest, RunOutcome...)
│   ├── net_guard.py                # Anti-SSRF pre-DNS + DNS IP pinning + SNI (metadata/NAT64/6to4/Teredo; LAN/loopback proxy)
│   ├── reporting.py                # Salida humana ultracompacta + JSON minificado + --max-bytes (data/errors/hints) + --quiet-ok
│   ├── safety.py                   # Guardrails: READ_ONLY, euid==0, regex pkg, removals, protected, HostGrid Día 2
│   ├── apt_runner.py               # Wrapper no interactivo apt-get/dpkg con grupos de proceso + logs propios rotados
│   ├── planner.py                  # Parser determinista de apt-get -s + enriquecimiento --print-uris
│   ├── downloader.py               # Motor paralelo stdlib + HTTP Range + staging mismo FS + SHA-256/512
│   ├── openpgp.py                  # Parser RFC 4880 ASCII Armor (bloque único) + CRC24 + Tag 6 único v4
│   ├── repos.py                    # Launchpad API + HEAD Release probe + dpkg zstd + DEB822
│   ├── ops.py                      # Orquestación: update, install (--update/--clean), upgrade, remove, autoremove, clean, fix, hold, unhold
│   ├── views.py                    # Solo lectura: context (incl. held_count), doctor, capabilities, search, policy, list (--held)
│   ├── locks.py                    # Inspección solo lectura de locks APT/dpkg y /proc/locks
│   └── agent_init.py               # Generación/verificación de bloques AGENTS.md / CLAUDE.md / .cursorrules
└── tests/
    ├── unit/                       # >= 95% branch coverage + contratos de infraestructura (compose, Makefile, manpage, mutmut)
    ├── integration/                # Repositorio APT local GPG-firmado, Range>=2MiB, TLS, fcntl, proxy, CLI subproceso, .deb dpkg
    └── scripts/                    # Suite BATS de scripts QA/seguridad (verificar-secretos, auditar-infra, limpieza)
```

### Fronteras Topológicas (`.agents/boundaries.json`)

| Capa | Módulos | Política en `.agents/boundaries.json` |
| :--- | :--- | :--- |
| **Aislamiento de artefactos** | `src/myapt`, `scripts`, `debian`, `architecture` | Independencia estricta (`src/myapt` nunca importa `scripts`, `debian` ni `architecture`) |
| **L0 Core / Seguridad base** | `errors`, `models`, `openpgp`, `_net_policy`, `net_guard` | Prohibido importar capas superiores (`cli`, `ops`, `repos`, `views`, `_queries`, `downloader`, `apt_runner`, `planner`, `safety`) |
| **L1 Helpers (Transporte, I/O, Formato & Parser)** | `_sysinfo`, `_sources`, `_apt_conf`, `_deb822_io`, `_http_fetch`, `_range_fetch`, `_catalog`, `_cli_parser`, `reporting` | Prohibido importar motores L2 ni capas L3/L4 (`cli`, `ops`, `repos`, `views`, `_queries`, `downloader`, `apt_runner`, `planner`) |
| **L2 Domain Engines & Services** | `safety`, `locks`, `config`, `planner`, `downloader`, `repos`, `apt_runner` | Lógica de dominio, guardrails y transporte; prohibido importar L3/L4 (`cli`, `ops`, `views`, `_queries`, `agent_init`) |
| **L3 Orchestration & View Helpers** | `ops`, `_hold` (helper de `ops`), `views`, `_queries` (helper de `views` y `_hold`), `agent_init` | Composición de flujos mutantes y vistas de solo lectura (`_queries` no importa `cli`, `ops`, `views` ni `_hold`; `_hold` no importa `cli`, `ops` ni `views`) |
| **L4 Presentation** | `cli`, `__main__` (`__init__` para `__version__`) | Entry point argparse + despacho + formateo de salida |

---

## 3. Flujo del Motor de Descarga Paralela + Instalación (Secuencia)

```mermaid
sequenceDiagram
    participant Ag as AI Agent
    participant CLI as myapt install --update --clean
    participant Saf as safety.py
    participant Pln as planner.py
    participant Dlr as downloader.py (stdlib)
    participant Apt as apt-get / dpkg

    Ag->>CLI: myapt install --update --clean nginx ops-11x-target-host --quiet-ok --json
    CLI->>Saf: check_read_only(), check_root(), validate_pkg_names()
    CLI->>Apt: (opt-in --update) apt-get update capturado
    CLI->>Pln: simulate(apt-get -s install ...)
    Pln-->>CLI: PlanResult(to_install, to_upgrade, to_remove)
    CLI->>Saf: check_removals(plan) & check_protected(plan)
    CLI->>Pln: resolve_uris(apt-get --print-uris -qq ...)
    Pln-->>CLI: list[DownloadItem(url, filename, size, checksum)]
    Note over Dlr: Si auth.conf.d / no-HTTP(S) / sin SHA-256 -> fallback apt-native
    CLI->>Dlr: fetch_all(items, workers=6, host_caps, staging=/var/cache/apt/archives/.myapt-staging-<pid>)
    Note over Dlr: 1. Omite .deb válidos en caché<br/>2. Paralelo + Range (>=2 MiB, sin proxy LAN)<br/>3. Verifica size + SHA-256<br/>4. chmod 0644 + os.replace() (mismo FS, 0 EXDEV)<br/>5. Limpia staging en finally
    Dlr-->>CLI: DownloadReport(downloaded, cached, bytes, proxy_used, ms)
    CLI->>Apt: DEBIAN_FRONTEND=noninteractive apt-get -y --no-download install ...
    Note over Apt: Log completo en /var/log/myapt/<run_id>.log (0640)
    Apt-->>CLI: rc=0 + metrics (reboot_required, services_to_restart=[])
    CLI->>Apt: (opt-in --clean) libera caché APT y calcula freed_bytes
    CLI-->>Ag: {"schema_version":"1.0","command":"install","ok":true,"exit_code":0,"data":{...}} (<=512B)
```

---

## 4. Verificador OpenPGP v4, Sonda de Suites y Detección `zstd` (`openpgp.py` / `repos.py`)

1. **Sonda de suite + compatibilidad `zstd` (antes de escribir nada):**
   - En Ubuntu y derivados Ubuntu (`ID=ubuntu` o `UBUNTU_CODENAME` en `/etc/os-release`): usa `UBUNTU_CODENAME`/`VERSION_CODENAME` (o `--suite` explícito).
   - En Debian/Proxmox y otras distribuciones sin `UBUNTU_CODENAME`: si no se pasa `--suite`, prueba en orden `[ppa].non_ubuntu_suite_order` (`["focal", "jammy", "noble"]`).
   - Para cada candidata ejecuta `HEAD https://ppa.launchpadcontent.net/<owner>/<ppa>/ubuntu/dists/<suite>/Release` (exigiendo `200 OK`, anti-SSRF global).
   - Detecta soporte `zstd` local (`dpkg --version` >= `1.21.18` o `dpkg-deb --help` contiene `zstd`). Si la suite seleccionada es `!= focal/bionic/xenial/trusty` y el `dpkg` local no soporta `zstd`, aborta fail-closed con código `2` y hint explícito.
2. **Decodificación RFC 4880 (Sección 6) y Fingerprint v4 (Sección 4.2 & 12.2):**
   - Exige un único bloque `-----BEGIN PGP PUBLIC KEY BLOCK-----` .. `-----END PGP PUBLIC KEY BLOCK-----` (sin bloques adicionales ni texto posterior), valida el **CRC-24** (`init = 0xB704CE`, `poly = 0x1864CFB`), escanea todos los paquetes exigiendo **exactamente un paquete Tag 6** (clave primaria v4, rechazando claves intrusas concatenadas) y calcula `SHA-1(0x99 || len_u16be || body)`.
   - Comparación constante `hmac.compare_digest(computed, expected_fpr)`. Si falla → `exit 4`, `0` archivos escritos.
3. **Escritura DEB822 compatible con APT moderno y HostGrid:**
   - `/etc/apt/keyrings/myapt-ppa-<owner>-<ppa>.asc` (`0644`, desambiguando colisiones y sanitizando `+`, preservando copias de seguridad ante rollback)
   - `/etc/apt/sources.list.d/myapt-ppa-<owner>-<ppa>.sources` (`0644`) con `Signed-By: /etc/apt/keyrings/<stem>.asc` en una sola línea (cumple `deb822SignedByRe` de `HostGrid`).

---

## 5. Estrategia de Captura de Logs y Salida Dual-UX (*Pass-Quiet / Fail-Verbose*)

* **Salida humana por defecto (sin `--json`):** 3–6 líneas compactas con resumen (`installed`, `upgraded`, `download_bytes`, `duration_ms`, `reboot_required`). Nunca imprime el spam crudo de `dpkg`/`apt` en caso de éxito.
* **Logs en disco:** `/var/log/myapt/<YYYYMMDDTHHMMSSZ>-<command>-<pid>-<seq>.log` (`0640`, rotación acotada exclusivamente al patrón propio de `myapt` reteniendo `<= 50` archivos, `<= 5 MiB` cada uno; `--dry-run` no escribe logs).
* **Extractor de errores ante fallo (`rc != 0`):** busca patrones de alta señal (`^E:`, `^dpkg: error`, `postinst`, `Unmet dependencies`, `Could not get lock`, `No space left on device`, `NO_PUBKEY`, `Hash Sum mismatch`), genera `hints[]` accionables y recorta a `<= max_bytes` (`4096`).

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
workers = 6                       # 1..16 concurrent .deb downloads (pure stdlib)
max_connections_per_host = 4      # default per-mirror cap
ppa_connections_per_host = 2      # conservative cap for ppa.launchpadcontent.net
range_min_bytes = 2097152         # 2 MiB threshold for HTTP Range chunking
range_chunks = 4                  # 1..8 chunks per large file
http_timeout_sec = 30
retries = 3
require_https = false             # true forces https:// for all APT mirrors
proxy = ""                        # e.g. "http://10.0.0.5:3142" (apt-cacher-ng; forces split=1)

[ppa]
non_ubuntu_suite_order = ["focal", "jammy", "noble"]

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
