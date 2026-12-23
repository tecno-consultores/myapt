<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Spec 05: Pirámide QA-11X, Laboratorio Ground-Truth (`myapt-lab`) y Plan de Olas

- **Relacionado con:** [myapt-v1-core.spec.md](myapt-v1-core.spec.md) · `ops-11x-ecosystem/CONTRACTS.md` (`QA-LAB-11X-STD`)
- **Regla Cero:** 100% de linters, pruebas unitarias, integración, mutación, Trivy, CALM y laboratorio corren en Docker no-root serializado (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --network none`).

---

## 1. Pirámide de Pruebas QA-11X (Objetivo de Certificación)

| Nivel | Herramientas (Docker `sinfallas/base-python-qa`) | Umbral obligatorio | Qué verifica |
| :--- | :--- | :---: | :--- |
| **Estático & Seguridad** | `ruff` (`C901<=5`, `PLR0913<=4`, `PLR0911<=4`), `mypy --strict`, `bandit`, `trivy config/fs`, `validate_calm_architecture` | `0` errores, `0` HIGH/CRITICAL | Complejidad baja, tipado estricto, cero `shell=True`, cero secretos (`SEC-06`), 7 controles CALM. |
| **Unit (`tests/unit/*.unit.py`)** | `pytest --cov=src/myapt --cov-branch` | **`>= 95%` branch coverage** | Todos los módulos `REQ-001`..`REQ-024` con servidores HTTP locales efímeros (`127.0.0.1`), paquetes OpenPGP sintéticos reales y `apt-get` simulado. Cada test incluye el token literal `REQ-NNN`. |
| **Mutación (`mutmut_gates.py`)** | `mutmut` sobre `safety.py`, `openpgp.py`, `downloader.py`, `planner.py`, `config.py` | **`>= 85%` mutation score** | Garantiza que los guardrails (`exit 6`), verificación SHA-256 y huella OpenPGP v4 no tengan mutantes sobrevivientes. |
| **Integración Real Offline (`tests/integration/*.int.py`)** | Repositorio APT local real (`dpkg-deb` + `Packages` + `Release` en `http://127.0.0.1:<port>` dentro de contenedor Debian/Ubuntu offline con `--network none`) | **`100%` PASS** | Prueba real sin mocks de `apt-get --print-uris` → descarga paralela + Range → verificación SHA-256 → `apt-get --no-download install` → `dpkg` en rootfs aislado (igual que `HostGrid` `make test-patching-real`). |
| **Empaquetado `.deb` & Zipapp** | `dpkg-buildpackage -us -uc -b` (offline en contenedor Ubuntu 24.04 `noble`) + `lintian` | `0` errores Lintian | Verifica `Architecture: all`, `G5` (`setuptools>=61.0`), `0` prompts debconf y ausencia de `aria2`/`software-properties-common`/`gnupg` en `Depends`. |
| **Conformance Gate** | `verify_spec_conformance.py` + `certify_11x_gate` | `24/24` `REQ-NNN` trazados (`0` `MUST` pendientes) | Matriz de Conformidad con `file:L<line>` reales y token `REQ-NNN` verificado en tests. |

---

## 2. Especificación del Laboratorio Externo (`myapt-lab` — `QA-LAB-11X-STD`)

Siguiendo `REQ-ECO-006` de `ops-11x-ecosystem`, el producto se empareja con su laboratorio independiente `myapt-lab` (`run-lab.sh --json all`, `--network none --read-only --cap-drop=ALL`, montaje `:ro` del repo `myapt`, salida JSON `<= 2 KB`, `0` ANSI, verificación Zero-Footprint SHA-256):

| Grupo de escenarios (`32` total) | Cantidad | Escenarios clave verificados contra binario real |
| :--- | :---: | :--- |
| **A. CLI, JSON & Byte-Capping** | `6` | `--help <= 2s`, `capabilities`, `context <= 4KB`, minificación `>= 25%`, `--quiet-ok <= 512B`, `truncated: true` bajo `--max-bytes`. |
| **B. Config & Input Hardening** | `5` | `config.toml` world-writable (`exit 2`), symlink `O_NOFOLLOW` (`exit 2`), inyección de flag `-o` en paquete (`exit 2`), slug PPA inválido (`exit 2`), redacción de credenciales proxy en JSON y logs. |
| **C. Descarga Paralela, Range & SHA-256** | `6` | Descarga paralela multi-archivo contra stub HTTP local, omisión de `.deb` ya en caché, Range `206` para `>= 2 MiB`, fallback `200`, corrupción SHA-256 (`exit 4` + 0 archivos en caché), detección proxy `split=1` + `proxy_used: true`. |
| **D. OpenPGP v4 & DEB822 sin `gnupg`** | `5` | `ppa add` feliz (Launchpad + keyserver stubs → `.asc` + `.sources` `0644`), compatibilidad regex `HostGrid` `Signed-By:`, fallo CRC24 (`exit 4`, 0 archivos), huella distinta (`exit 4`, 0 archivos), `ppa remove` limitado a prefijo `myapt-`. |
| **E. Guardrails & HostGrid Día 2** | `6` | `MYAPT_READ_ONLY=1` en todos los mutantes (`exit 6`), `euid != 0` fail-fast (`exit 6`), remoción inesperada sin `--allow-removals` (`exit 6`), paquete protegido (`openssh-server`, `exit 6`), `/etc/hostgrid/agent.json` bloqueando `upgrade` (`exit 6`) y permitiendo con `--allow-managed-host`, `remove` non-TTY sin `--yes` (`exit 6`). |
| **F. Real APT Offline, Logs & Bootstrap** | `4` | `plan` solo lectura (`0` escrituras), `install` + `bootstrap` idempotente sobre repo `.deb` real local, fallo simulado de `postinst` (`Fail-Verbose` + `log_path` + `hints`), `agent-init --write` + `--check`. |

---

## 3. Hoja de Ruta de Implementación (Olas)

```mermaid
flowchart LR
    W0["Ola 0: Scaffold QA-11X<br/>(specs, governance enterprise, CALM, Docker QA)"] --> W1["Ola 1: Núcleo CLI + Guardrails<br/>(config, reporting, safety, planner, views, locks)"]
    W1 --> W2["Ola 2: Motores Stdlib<br/>(downloader paralelo/Range + openpgp v4 + DEB822)"]
    W2 --> W3["Ola 3: Lifecycle + Bootstrap<br/>(apt_runner, ops, bootstrap, agent-init, aria2 opcional)"]
    W3 --> W4["Ola 4: Empaquetado & Lab<br/>(debian/ G5, zipapp .pyz, myapt-lab 32/32, docs-11x propuesta)"]
```

| Ola | Entregables concretos | Criterio de salida (`Gate`) |
| :---: | :--- | :--- |
| **Ola 0** | Repo `tecno-consultores/myapt`, `specs/myapt-v1-core.spec.md`, gobernanza `enterprise` (`AGENTS.md`, `.qa-11x.json`, `CHANGELOG.md`, `ROADMAP.md`, `TESTING.md`, `SECURITY.md`, `architecture/myapt.calm.json`, `.agents/boundaries.json`). | `validate_calm_architecture` PASS + `certify_11x_gate` PASS. |
| **Ola 1** | `errors`, `models`, `config`, `reporting`, `safety`, `locks`, `planner`, `views` (`context`, `capabilities`, `doctor`, `plan`, `search`, `policy`, `list`). | `REQ-001`..`005`, `REQ-013`, `REQ-016`..`020` con `>= 95%` branch coverage. |
| **Ola 2** | `downloader` (paralelo + HTTP `Range` + SHA-256 + proxy), `openpgp` (RFC 4880 CRC24 + v4 SHA-1), `repos` (`ppa`/`repo` DEB822). | `REQ-006`..`012`, `REQ-023` + `mutmut >= 85%` en `openpgp`/`downloader`/`safety`. |
| **Ola 3** | `apt_runner` (no interactivo + captura/rotación logs + extractor errores), `ops`, `bootstrap`, `agent_init`, `downloader_aria2`. | `REQ-014`, `REQ-015`, `REQ-021`, `REQ-024` + integración real APT offline PASS. |
| **Ola 4** | `debian/` (`G5`), build `.deb` + `myapt.pyz`, `myapt-lab` (`32/32`), actualización `ops-11x-ecosystem` y propuesta en `docs-11x/propuestas/`. | `certify_11x_gate` PASS + `myapt-lab` `32/32` PASS + commit local certificado (`QA-GIT-GATE-01`). |
