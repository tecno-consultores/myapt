<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Spec 05: Pirámide QA-11X, Laboratorio Ground-Truth (`myapt-lab`) y Plan de Olas

- **Relacionado con:** [myapt-v1-core.spec.md](myapt-v1-core.spec.md) · [myapt-v0.2-hold.spec.md](myapt-v0.2-hold.spec.md) · `ops-11x-ecosystem/CONTRACTS.md` (`QA-LAB-11X-STD`)
- **Regla Cero:** Linters, pruebas unitarias, integración real offline, BATS, mutación, Trivy `config` (`--network none`) y `myapt-lab` corren en Docker no-root efímero de solo lectura serializado (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --network none`). El escaneo de vulnerabilidades `trivy fs` con actualización de `trivy-db` corre en Docker no-root de solo lectura con red en CI (`qa-trivy-audit`), y la validación FINOS CALM corre vía MCP (`validate_calm_architecture`).

---

## 1. Pirámide de Pruebas QA-11X (Objetivo de Certificación)

| Nivel | Herramientas (Docker `sinfallas/base-python-uv` + `sinfallas/base-bash-qa` + MCP) | Umbral obligatorio | Qué verifica |
| :--- | :--- | :---: | :--- |
| **Estático, Topología & Seguridad** | `ruff` (`C901<=5`, `PLR0913<=4`, `PLR0911<=4`), `mypy --strict`, `radon cc/mi` Grado A, `bandit`, `shellcheck`/`shfmt`, `auditar-infra.sh` (`--static-only`, `trivy config` offline + `trivy fs` online en CI `qa-trivy-audit`), `lint_workflows.py`, `verify_topological_health.py`, MCP `validate_calm_architecture` | `0` errores, `0` HIGH/CRITICAL | Complejidad baja, tipado estricto, cero `shell=True`, cero secretos (`SEC-06`, incl. PGP/ED25519/age), fronteras topológicas L0–L3, controles CALM (`27` módulos no-dunder) y hardening IaC/CI. |
| **Unit & Contratos Infra (`tests/unit/*.unit.py`)** | `pytest --cov=src/myapt --cov-branch` | **`>= 95%` branch coverage** | Todos los módulos `REQ-001`..`REQ-028`, paridad manpage/CLI/ExitCode/versión/`config.toml`, compose `network_mode: none`/`read_only`/`:ro`, `Makefile` (anti-silent-skip y guarda negativa sin `dpkg-buildpackage`/`qa-deb`), `debian/` (`postinst`/`postrm`/`control`/`rules`) y `mutmut_gates.py`. |
| **Scripts BATS (`tests/scripts/*.bats`)** | `bats` en `sinfallas/base-bash-qa` (`qa-scripts-test`) | **`100%` PASS** | Pruebas conductuales reales sobre los 5 scripts: `verificar-secretos.sh` (PAT/PGP/ED25519/age/`.env` `0644`/traversal), `auditar-infra.sh` (positivo y negativos `QA-CI-ESCAPE-01`/`QA-MAKE-CURDIR-01`/exit 2), `limpieza.sh` (L1/L2/`graphify-out`/`--docker-prune` y aislamiento estricto), `actualizar-grafos-graphify.sh` y `generar-sbom-cyclonedx.sh` (flags/traversal/symlinks/directorios). |
| **Mutación (`mutmut_gates.py`)** | `mutmut` sobre `14` módulos núcleo de seguridad: `errors.py`, `locks.py`, `safety.py`, `openpgp.py`, `_net_policy.py`, `net_guard.py`, `_apt_conf.py`, `_deb822_io.py`, `_range_fetch.py`, `downloader.py`, `planner.py`, `config.py`, `reporting.py`, `_hold.py` (`RLIMIT_CORE=0`) | **`>= 85%` mutation score (`0` timeouts)** | Clasifica cualquier estado no `killed`/`survived`/`timeout` de mutmut 3.x en `unverified` dentro del denominador y expone `stderr` si `results` falla; acotado al presupuesto CI de 20 min mientras garantiza guardrails (`exit 6`), anti-SSRF, SHA-256, DEB822, reporting, `hold`/`unhold` y OpenPGP v4 sin mutantes críticos. |
| **Integración Real Offline (`tests/integration/*.int.py`)** | Repositorio APT GPG-firmado (`dpkg-deb` + `gpg --clearsign`), HTTP `Range >= 2 MiB`, TLS/SNI/CA real, `fcntl` `/proc/locks`, proxy loopback y `CONNECT` real, `--security-only` y `hold`/`unhold` con APT/`apt-mark` reales, matriz `trixie`/`resolute` (`zstd` + `op_update`/`op_install`), subproceso `python3 -m myapt`, verificación aislada `DPKG_ROOT` de `debian/postinst`/`postrm` (cero build `.deb` local), `op_fix` dpkg interrumpido, `postinst` fallido, `apt-native` con HTTP 401 Basic Auth (`auth.conf.d`), guarda `Conflicts:` (`REQ-017`), `add_ppa`, timeouts/429/502 (`--network none`) | **`100%` PASS (`20/20`)** | Ejecución real sin mocks: `repo add` / `add_ppa` GPG firmados + rechazo de `InRelease` adulterado, `Range 206` (`>= 2 MiB`), `plan` `download_bytes`, `upgrade` / `--security-only` / `autoremove` / `fix` / `hold` / `unhold` + `list --held`, matriz `trixie`/`resolute` real (`zstd`), `postinst` Fail-Verbose, `apt-native` Basic Auth, guarda `Conflicts:`, HTTPS/SNI fail-closed, contención real `fcntl` con `apt-get`, proxy loopback & `CONNECT`, subproceso CLI, scripts `debian/postinst`/`postrm` bajo `DPKG_ROOT` (`0750` + `dpkg-statoverride` + `purge`) y pacing real de sockets. |
| **Empaquetado `.deb` (`G5`)** | **Construcción `.deb` exclusivamente en Launchpad.net (`ppa:sinfallas/stuff` vía `bzr/myapt`; cero targets `dpkg-buildpackage`/`qa-deb` en `Makefile`, scripts o GitHub Actions)** + `qa-integration` (`DPKG_ROOT` `postinst`/`postrm`) y `test_infra_contracts.unit.py` | `0` constructores `.deb` locales/CI | Verifica `Architecture: all`, `G5` (`setuptools>=61.0` + `python3-wheel`), `execute_after_dh_fixperms`, `postinst`/`postrm` con `DPKG_ROOT`/`! -L`/`dpkg-statoverride`, `0` prompts debconf y ausencia total de `aria2`/`software-properties-common`/`gnupg`. |
| **Conformance Gate** | `specs/myapt-v1-core.spec.md` + `specs/myapt-v0.2-hold.spec.md` + `certify_11x_gate` | `28/28` `REQ-NNN` trazados (`0` `MUST` pendientes) | Matriz de Conformidad con `file:L<line>` reales verificados y evidencia fresca en `.agents/.qa-evidence.json`. |

---

## 2. Especificación del Laboratorio Externo (`myapt-lab` — `QA-LAB-11X-STD`)

Siguiendo `REQ-ECO-006` de `ops-11x-ecosystem`, el producto se empareja con su laboratorio independiente `myapt-lab` (`run-lab.sh --json all`, `--network none --read-only --cap-drop=ALL`, montaje `:ro` del repo `myapt`, salida JSON `<= 2 KB`, `0` ANSI, verificación Zero-Footprint SHA-256; combina `12` invocaciones de subproceso CLI real + `23` escenarios de motor en proceso dentro del contenedor efímero):

| Grupo de escenarios (`35` total) | Cantidad | Escenarios clave verificados contra binario real |
| :--- | :---: | :--- |
| **A. CLI, Dual-UX, JSON & Byte-Capping** | `6` | `--help <= 2s` (incl. `hold`/`unhold`), salida humana compacta por defecto, `MYAPT_JSON=1` (versión dinámica `myapt.__version__`), `context <= 4KB` (`held_count`), minificación `>= 25%` + `--quiet-ok <= 512B`, `truncated: true` bajo `--max-bytes`. |
| **B. Config, Input & Anti-SSRF Hardening** | `6` | `config.toml` world-writable (`exit 2`), symlink `O_NOFOLLOW` (`exit 2`), inyección `-o` en paquete (`exit 2`), bloqueo metadata `169.254.169.254` (`exit 4`), RFC1918 permitido en mirror LAN, redacción de credenciales proxy. |
| **C. Descarga Paralela, Range, Staging & Fallback** | `6` | Descarga paralela multi-archivo contra stub HTTP local, omisión de `.deb` ya en caché, Range `206` para `>= 2 MiB` + fallback `200`, staging en mismo FS + corrupción SHA-256 (`exit 4` + `0` archivos en caché), detección proxy `split=1`, fallback automático `apt-native` ante `auth.conf.d` o ausencia de SHA-256. |
| **D. OpenPGP v4, Release Probe & `zstd`** | `5` | `ppa add` feliz (Launchpad + keyserver stubs → `.asc` + `.sources` `0644` compatible con `HostGrid`), sonda Debian `focal -> jammy -> noble` + bloqueo `zstd` en `dpkg` antiguo (`exit 2`), suite `404` (`exit 2`, `0` archivos), fallo CRC24/huella (`exit 4`, `0` archivos), `ppa remove` limitado a prefijo `myapt-`. |
| **E. Guardrails & HostGrid Día 2** | `5` | `MYAPT_READ_ONLY=1` (`exit 6`), `euid != 0` fail-fast (`exit 6`), remoción inesperada sin `--allow-removals` (`exit 6`), paquete protegido (`openssh-server`, `exit 6`), `/etc/hostgrid/agent.json` bloqueando `upgrade`/`remove`/`autoremove`/`fix`/`hold`/`unhold` (`exit 6`) mientras permite `install` y lecturas. |
| **F. Real APT Offline, Hold/Unhold, Matriz, Logs & `agent-init`** | `7` | `plan` solo lectura (`0` escrituras), `install --update --clean` real sobre repo `.deb` local offline con `needrestart` ausente (`services_to_restart: []`), fallo simulado de `postinst` (`Fail-Verbose` + `log_path` + `hints`), `agent-init --write` + `--check`, `apt-mark hold`/`unhold` real + `list --held` + `context.held_count`, guardrails CLI de `hold`/`unhold`, y matriz Debian `13` (`trixie`) / Ubuntu `26.04` (`resolute`) + `D-01 OPT-B`. |

---

## 3. Hoja de Ruta de Implementación (Olas)

```mermaid
flowchart LR
    W0["Ola 0: Specs APPROVED & Harness<br/>(Docker QA, pyproject, Makefile, CALM)"] --> W1["Ola 1: Núcleo CLI + Guardrails<br/>(config, reporting, safety, planner, views, locks)"]
    W1 --> W2["Ola 2: Motores Stdlib<br/>(net_guard + downloader paralelo/Range + openpgp v4 + DEB822)"]
    W2 --> W3["Ola 3: Lifecycle APT/dpkg<br/>(apt_runner, ops, install --update --clean, agent-init)"]
    W3 --> W4["Ola 4: PPA Launchpad & Lab<br/>(debian/ G5 en bzr/myapt, myapt-lab 35/35, docs-11x propuesta)"]
```

| Ola | Entregables concretos | Criterio de salida (`Gate`) |
| :---: | :--- | :--- |
| **Ola 0** | `SPEC-MYAPT-V1-CORE` (`APPROVED`), gobernanza `enterprise`, `bzr/myapt` inicializado en Launchpad, y harness Python Docker Rule Zero (`Makefile`, `docker-compose.qa.yml`, `pyproject.toml`, `lefthook.yml`). | `validate_calm_architecture` PASS + `certify_11x_gate` PASS. |
| **Ola 1** | `errors`, `models`, `config`, `reporting`, `safety`, `locks`, `planner`, `views` (`context`, `capabilities`, `doctor`, `plan`, `search`, `policy`, `list`). | `REQ-001`..`005`, `REQ-013`, `REQ-015`..`019` con `>= 95%` branch coverage. |
| **Ola 2** | `net_guard`, `downloader` (paralelo + HTTP `Range` + staging mismo FS + SHA-256 + proxy + fallback `apt-native`), `openpgp` (RFC 4880 CRC24 + v4 Tag 6), `repos` (sonda `Release` + `zstd` + DEB822). | `REQ-006`..`012`, `REQ-022` + `mutmut >= 85%` en módulos críticos. |
| **Ola 3** | `apt_runner` (no interactivo + captura/rotación logs + extractor errores + `needrestart`-opcional), `ops` (`update`, `install --update --clean`, `upgrade`, `remove`, `autoremove`, `clean`, `fix`), `agent_init`. | `REQ-014`, `REQ-020` + integración real APT offline PASS. |
| **Ola 4** | Sincronización `bzr/myapt` (`G5`, `ppa:sinfallas/stuff`), `myapt-lab` (`35/35`), registro en `ops-11x-ecosystem` y propuesta en `docs-11x/propuestas/`. | `certify_11x_gate` PASS + `myapt-lab` `35/35` PASS + commit local certificado (`QA-GIT-GATE-01`). |
