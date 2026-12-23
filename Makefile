# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

.PHONY: qa-lint qa-shell-lint qa-unit qa-integration qa-mutation qa-ci certify qa-all clean-cache clean qa-clean

COMPOSE_FILE ?= docker-compose.qa.yml
SERVICE_NAME ?= qa-backend
PROJECT_DIR ?= $(CURDIR)
QA_UID ?= $(shell id -u)
QA_GID ?= $(shell id -g)
QA_OFFLINE ?= 1
QA_BASH_IMAGE ?= sinfallas/base-bash-qa@sha256:9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d
export QA_UID QA_GID QA_OFFLINE

qa-shell-lint:
	@echo "🐚 [11X] Running ShellCheck and shfmt in non-root offline Docker..."
	@docker run --rm --restart=no --network none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
		--memory=512m --pids-limit=128 --tmpfs /tmp:size=64M,noexec,nosuid,nodev \
		-u "$(QA_UID):$(QA_GID)" -e HOME=/tmp \
		-v "$(PROJECT_DIR):/repo:ro" -w /repo \
		"$(QA_BASH_IMAGE)" \
		bash -euo pipefail -c 'shellcheck -x scripts/*.sh debian/postinst && shfmt -i 2 -ci -d scripts/*.sh'

qa-lint:
	@echo "🔍 [11X] Running Secret Scan, Ruff, Mypy --strict, Radon Grade A CC/MI, Bandit SAST, and ShellCheck..."
	@[ ! -x ./scripts/verificar-secretos.sh ] || ./scripts/verificar-secretos.sh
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
	@$(MAKE) --no-print-directory qa-shell-lint

qa-unit:
	@echo "🧪 [11X] Running Unit Tests and Branch Coverage >= 95% (Pytest + coverage.xml)..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" -e COVERAGE_FILE=/tmp/.coverage -e PYTHONPATH=/app/src $(SERVICE_NAME) bash -euo pipefail -c '\
		pytest -q --tb=short -o cache_dir=/tmp/pytest-cache -m "not integration" --cov-report=xml:/tmp/coverage.xml --cov-report=term-missing:skip-covered'

qa-integration:
	@echo "🧪 [11X] Running Offline Real APT/dpkg Integration Tests (local .deb repo, --network none)..."
	@if [ ! -d tests/integration ] || [ -z "$$(find tests/integration -maxdepth 2 -name '*.int.py' -print -quit 2>/dev/null)" ]; then \
		echo "⏭️ [11X] SKIPPED: no tests/integration/*.int.py suites present yet."; \
	else \
		docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" -e COVERAGE_FILE=/tmp/.coverage -e PYTHONPATH=/app/src $(SERVICE_NAME) bash -euo pipefail -c '\
			pytest -q --tb=short --no-cov -o cache_dir=/tmp/pytest-cache -m "integration"'; \
	fi

qa-mutation:
	@echo "🧬 [11X] Running blocking Mutation Testing gate (mutmut MSI >= 85%)..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" $(SERVICE_NAME) \
		bash -euo pipefail -c 'mkdir -p /tmp/mut_work && cp -r /app/pyproject.toml /app/mutmut_gates.py /app/src /app/tests /app/config /app/debian /app/architecture /app/.agents /app/.github /app/scripts /app/specs /app/.qa-11x.json /app/README.md /app/Makefile /app/CHANGELOG.md /tmp/mut_work/ && cd /tmp/mut_work && python3 mutmut_gates.py'

qa-ci: qa-lint qa-unit qa-integration
	@echo "✅ [11X] Local Pre-Commit QA Parity (lint + unit + integration) passed."

certify:
	@echo "ℹ️ [Thin-Repo] Invoke @sinfallas/mcp-qa-11x certify_11x_gate & validate_calm_architecture."

qa-all: qa-ci qa-mutation
	@echo "✅ Standalone Python QA pipeline completed."

clean-cache:
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" down --remove-orphans >/dev/null 2>&1 || true

clean: clean-cache
	@if [ -x ./scripts/limpieza.sh ]; then ./scripts/limpieza.sh; fi

qa-clean: clean
