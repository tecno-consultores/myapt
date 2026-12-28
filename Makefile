# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

.PHONY: qa-static-infra qa-lint qa-shell-lint qa-scripts-test qa-unit qa-integration qa-mutation qa-lab qa-deb qa-ci qa-all sbom graph clean-cache clean qa-clean

COMPOSE_FILE ?= docker-compose.qa.yml
SERVICE_NAME ?= qa-backend
PROJECT_DIR ?= $(CURDIR)
QA_UID ?= $(shell id -u)
QA_GID ?= $(shell id -g)
QA_BASH_IMAGE ?= sinfallas/base-bash-qa@sha256:9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d
QA_DEB_IMAGE ?=
export QA_UID QA_GID

qa-static-infra:
	@echo "🛡️ [11X] Running static IaC & CI guardrails (QA-CI-ESCAPE-01 / QA-MAKE-CURDIR-01 / QA-DOCKER-LOOP-01)..."
	@./scripts/auditar-infra.sh --static-only

qa-shell-lint:
	@echo "🐚 [11X] Running Secret Scan, ShellCheck, and shfmt in non-root offline Docker..."
	@docker run --rm --restart=no --network none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
		--memory=512m --pids-limit=128 --tmpfs /tmp:size=64M,noexec,nosuid,nodev \
		-u "$(QA_UID):$(QA_GID)" -e HOME=/tmp \
		-v "$(PROJECT_DIR):/repo:ro" -w /repo \
		"$(QA_BASH_IMAGE)" \
		bash -euo pipefail -c 'bash ./scripts/verificar-secretos.sh && shellcheck -x scripts/*.sh debian/postinst debian/postrm && shfmt -i 2 -ci -d scripts/*.sh'

qa-scripts-test:
	@echo "🧪 [11X] Running BATS tests for QA/security scripts in non-root offline Docker..."
	@docker run --rm --restart=no --network none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
		--memory=512m --pids-limit=128 --tmpfs /tmp:size=64M,exec,nosuid,nodev \
		-u "$(QA_UID):$(QA_GID)" -e HOME=/tmp \
		-v "$(PROJECT_DIR):/repo:ro" -w /repo \
		"$(QA_BASH_IMAGE)" \
		bash -euo pipefail -c 'if [ ! -d tests/scripts ] || [ -z "$$(find tests/scripts -maxdepth 2 -name "*.bats" -print -quit 2>/dev/null)" ]; then echo "❌ [11X] ERROR: tests/scripts/*.bats suites are required and missing." >&2; exit 1; fi; bats tests/scripts'

qa-lint: qa-shell-lint
	@echo "🔍 [11X] Running Ruff, Mypy --strict, Radon Grade A CC/MI, and Bandit SAST..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" $(SERVICE_NAME) bash -euo pipefail -c '\
		py_targets=(); mypy_targets=(); radon_targets=(); \
		[ -d src ] && py_targets+=(src/) && mypy_targets+=(src/) && radon_targets+=(src/); \
		[ -d tests ] && py_targets+=(tests/); \
		[ -f mutmut_gates.py ] && py_targets+=(mutmut_gates.py) && mypy_targets+=(mutmut_gates.py) && radon_targets+=(mutmut_gates.py); \
		ruff check "$${py_targets[@]}" && \
		ruff format --check "$${py_targets[@]}" && \
		mypy --strict --cache-dir=/tmp/mypy-cache "$${mypy_targets[@]}" && \
		cc_out="$$(radon cc --min B -s "$${radon_targets[@]}")" && if [ -n "$$cc_out" ]; then echo "$$cc_out" >&2; exit 1; fi && \
		mi_out="$$(radon mi --min B -s "$${radon_targets[@]}")" && if [ -n "$$mi_out" ]; then echo "$$mi_out" >&2; exit 1; fi && \
		bandit -c pyproject.toml -q -r "$${radon_targets[@]}"'

qa-unit:
	@echo "🧪 [11X] Running Unit Tests and Branch Coverage >= 95% (Pytest)..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" -e COVERAGE_FILE=/tmp/.coverage -e PYTHONPATH=/app/src $(SERVICE_NAME) bash -euo pipefail -c '\
		pytest -q --tb=short -o cache_dir=/tmp/pytest-cache -m "not integration" --cov-report=term-missing:skip-covered'

qa-integration:
	@echo "🧪 [11X] Running Offline Real APT/dpkg/TLS/CLI Integration Tests (--network none)..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" -e COVERAGE_FILE=/tmp/.coverage -e PYTHONPATH=/app/src $(SERVICE_NAME) bash -euo pipefail -c '\
		if [ ! -d tests/integration ] || [ -z "$$(find tests/integration -maxdepth 2 -name "*.int.py" -print -quit 2>/dev/null)" ]; then echo "❌ [11X] ERROR: tests/integration/*.int.py suites are required and missing." >&2; exit 1; fi; \
		pytest -q --tb=short --no-cov -o cache_dir=/tmp/pytest-cache -m "integration"'

qa-mutation:
	@echo "🧬 [11X] Running blocking Mutation Testing gate (mutmut MSI >= 85%)..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" $(SERVICE_NAME) \
		bash -euo pipefail -c 'ulimit -c 0 && mkdir -p /tmp/mut_work && cp -r /app/pyproject.toml /app/mutmut_gates.py /app/src /app/tests /app/config /app/debian /app/architecture /app/.github /app/scripts /app/specs /app/.qa-11x.json /app/README.md /app/TESTING.md /app/Makefile /app/CHANGELOG.md /app/docker-compose.qa.yml /tmp/mut_work/ && cd /tmp/mut_work && python3 mutmut_gates.py'

qa-lab:
	@echo "🔬 [11X] Running external myapt-lab Ground-Truth Harness (32/32 offline scenarios)..."
	@if [ -x "$(PROJECT_DIR)/../myapt-lab/harness/run-lab.sh" ]; then \
		"$(PROJECT_DIR)/../myapt-lab/harness/run-lab.sh" --json all; \
	else \
		echo "❌ [11X] ERROR: sibling ../myapt-lab/harness/run-lab.sh not found." >&2; exit 1; \
	fi

qa-deb:
	@echo "📦 [11X] Running offline Debian .deb build + lintian + chrootless install smoke check..."
	@case "$(QA_DEB_IMAGE)" in \
		*@sha256:[0-9a-f]*) ;; \
		*) echo "❌ [11X] QA_DEB_IMAGE must be a pre-built @sha256-pinned Debian packaging image (debhelper, dh-python, pybuild-plugin-pyproject, python3-wheel, lintian)." >&2; exit 2 ;; \
	esac
	@docker run --rm --restart=no --network none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
		--memory=1g --pids-limit=256 --tmpfs /tmp:size=512M,exec,nosuid,nodev \
		-u "$(QA_UID):$(QA_GID)" -e HOME=/tmp \
		-v "$(PROJECT_DIR):/src:ro" -w /tmp \
		"$(QA_DEB_IMAGE)" \
		bash -euo pipefail -c 'for tool in dpkg-buildpackage dh lintian; do command -v "$$tool" >/dev/null || { echo "❌ QA_DEB_IMAGE missing required tool: $$tool" >&2; exit 1; }; done; mkdir -p /tmp/dpkg-shims /tmp/myapt-pkg /tmp/rootfs/var/lib/dpkg/{info,updates,triggers} && for shim in py3compile py3clean; do printf "#!/bin/sh\nif [ -n \"\$${DPKG_ROOT:-}\" ]; then exit 0; fi\nexec /usr/bin/%s \"\$$@\"\n" "$$shim" > "/tmp/dpkg-shims/$$shim" && chmod 0755 "/tmp/dpkg-shims/$$shim"; done && : >/tmp/rootfs/var/lib/dpkg/status && tar -C /src --exclude=.git -cf - . | tar -C /tmp/myapt-pkg -xf - && cd /tmp/myapt-pkg && dpkg-buildpackage -us -uc -b && shopt -s nullglob && deb_files=(../myapt_*_all.deb) && (( $${#deb_files[@]} == 1 )) && deb="$${deb_files[0]}" && lintian --fail-on error "$$deb" && PATH="/tmp/dpkg-shims:$$PATH" dpkg --root=/tmp/rootfs --admindir=/tmp/rootfs/var/lib/dpkg --force-not-root --force-depends --force-script-chrootless -i "$$deb" && [ "$$(stat -c %a /tmp/rootfs/var/log/myapt)" = "750" ] && [ -f /tmp/rootfs/etc/myapt/config.toml ] && PYTHONPATH=/tmp/rootfs/usr/lib/python3/dist-packages /tmp/rootfs/usr/bin/myapt --version && PYTHONPATH=/tmp/rootfs/usr/lib/python3/dist-packages /tmp/rootfs/usr/bin/myapt context --json >/dev/null && PATH="/tmp/dpkg-shims:$$PATH" dpkg --root=/tmp/rootfs --admindir=/tmp/rootfs/var/lib/dpkg --force-not-root --force-depends --force-script-chrootless --purge myapt && [ ! -e /tmp/rootfs/var/log/myapt ] && [ ! -e /tmp/rootfs/etc/myapt/config.toml ]'

qa-ci: qa-static-infra qa-lint qa-scripts-test qa-unit qa-integration
	@echo "✅ [11X] Local Pre-Commit QA Parity (static-infra + lint + scripts-test + unit + integration) passed."

qa-all: qa-ci qa-mutation
	@echo "✅ [11X] Full CI Parity QA pipeline (lint + scripts-test + unit + integration + mutation) completed."

sbom:
	@./scripts/generar-sbom-cyclonedx.sh

graph:
	@./scripts/actualizar-grafos-graphify.sh

clean-cache:
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" down --remove-orphans >/dev/null 2>&1 || true

clean: clean-cache
	@if [ -x ./scripts/limpieza.sh ]; then ./scripts/limpieza.sh; fi

qa-clean: clean
