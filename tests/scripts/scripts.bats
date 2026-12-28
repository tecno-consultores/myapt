#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
# Real BATS functional tests for security and QA scripts (Rule Zero, --network none).

setup() {
  TEST_WORK="$(mktemp -d /tmp/myapt-bats-XXXXXX)"
  cp -r /repo/scripts "${TEST_WORK}/scripts"
  git -C "${TEST_WORK}" init -q
  git -C "${TEST_WORK}" config user.email "qa@example.com"
  git -C "${TEST_WORK}" config user.name "QA Bot"
  export QA11X_DOCKERENV_PATH="/etc/hostname"
}

teardown() {
  rm -rf "${TEST_WORK}"
}

@test "verificar-secretos.sh passes on clean file and rejects synthetic leaked PAT" {
  printf 'clean_key = "hello"\n' >"${TEST_WORK}/clean.txt"
  run bash -c "cd '${TEST_WORK}' && ./scripts/verificar-secretos.sh clean.txt"
  [ "${status}" -eq 0 ]

  # Build GitHub PAT pattern dynamically at test runtime so no secret pattern is committed
  local pfx="ghp_"
  local tail="A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
  printf 'TOKEN=%s%s\n' "${pfx}" "${tail}" >"${TEST_WORK}/leaked.txt"
  run bash -c "cd '${TEST_WORK}' && ./scripts/verificar-secretos.sh leaked.txt"
  [ "${status}" -ne 0 ]
}

@test "verificar-secretos.sh rejects synthetic PGP, ED25519, and age private keys" {
  local pgp_a="-----BEGIN PGP "
  local pgp_b="PRIVATE KEY BLOCK-----"
  printf '%s%s\nbody\n' "${pgp_a}" "${pgp_b}" >"${TEST_WORK}/pgp.asc"
  run bash -c "cd '${TEST_WORK}' && ./scripts/verificar-secretos.sh pgp.asc"
  [ "${status}" -ne 0 ]

  local ed_a="-----BEGIN ED25519 "
  local ed_b="PRIVATE KEY-----"
  printf '%s%s\nbody\n' "${ed_a}" "${ed_b}" >"${TEST_WORK}/ed.key"
  run bash -c "cd '${TEST_WORK}' && ./scripts/verificar-secretos.sh ed.key"
  [ "${status}" -ne 0 ]

  local age_a="AGE-SECRET-"
  local age_b="KEY-1"
  local age_c="QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"
  printf '%s%s%s\n' "${age_a}" "${age_b}" "${age_c}" >"${TEST_WORK}/age.txt"
  run bash -c "cd '${TEST_WORK}' && ./scripts/verificar-secretos.sh age.txt"
  [ "${status}" -ne 0 ]
}

@test "verificar-secretos.sh blocks world-readable .env (0644) and path traversal" {
  printf '.env\n' >"${TEST_WORK}/.gitignore"
  printf 'APP_MODE=test\n' >"${TEST_WORK}/.env"
  chmod 0644 "${TEST_WORK}/.env"
  printf 'ok\n' >"${TEST_WORK}/ok.txt"
  git -C "${TEST_WORK}" add .gitignore ok.txt
  run bash -c "cd '${TEST_WORK}' && ./scripts/verificar-secretos.sh"
  [ "${status}" -ne 0 ]

  chmod 0600 "${TEST_WORK}/.env"
  run bash -c "cd '${TEST_WORK}' && ./scripts/verificar-secretos.sh"
  [ "${status}" -eq 0 ]

  run bash -c "cd '${TEST_WORK}' && ./scripts/verificar-secretos.sh ../etc/passwd"
  [ "${status}" -ne 0 ]
}

@test "auditar-infra.sh --static-only passes on repository and --help exits 0" {
  run /repo/scripts/auditar-infra.sh --help
  [ "${status}" -eq 0 ]

  run bash -c "cd /repo && ./scripts/auditar-infra.sh --static-only"
  [ "${status}" -eq 0 ]
}

@test "auditar-infra.sh detects QA-CI-ESCAPE-01, QA-MAKE-CURDIR-01, and exits 2 on unknown flag" {
  run "${TEST_WORK}/scripts/auditar-infra.sh" --unknown-flag
  [ "${status}" -eq 2 ]

  mkdir -p "${TEST_WORK}/.github/workflows"
  printf 'name: bad\non: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo %s%s(uname)\n' '$' '$' >"${TEST_WORK}/.github/workflows/bad.yml"
  run "${TEST_WORK}/scripts/auditar-infra.sh" --static-only
  [ "${status}" -ne 0 ]
  [[ "${output}" == *"QA-CI-ESCAPE-01"* ]]
  rm -f "${TEST_WORK}/.github/workflows/bad.yml"

  mkdir -p "${TEST_WORK}/sub"
  printf 'all:\n\t@echo %s(PWD)\n' '$' >"${TEST_WORK}/sub/Makefile"
  run "${TEST_WORK}/scripts/auditar-infra.sh" --static-only
  [ "${status}" -ne 0 ]
  [[ "${output}" == *"QA-MAKE-CURDIR-01"* ]]
}

@test "limpieza.sh --help works and container scope does not match sibling -lab repo" {
  run /repo/scripts/limpieza.sh --help
  [ "${status}" -eq 0 ]

  run grep -F '"${REPO_ROOT}" | "${REPO_ROOT}/"*' /repo/scripts/limpieza.sh
  [ "${status}" -eq 0 ]
  run grep -F '"${REPO_ROOT}"*' /repo/scripts/limpieza.sh
  [ "${status}" -ne 0 ]
  run grep -F 'qa_mcp_cleanroom_' /repo/scripts/limpieza.sh
  [ "${status}" -ne 0 ]
}

@test "limpieza.sh cleans L1 caches, preserves L2 reports and graphify-out, and enforces flags" {
  local safe_bin="${TEST_WORK}/safe-bin"
  mkdir -p "${safe_bin}"
  local cmd="" resolved=""
  for cmd in bash sh find rm rmdir stat id dirname basename mkdir chmod env; do
    resolved="$(command -v "${cmd}" 2>/dev/null || true)"
    if [ -n "${resolved}" ]; then
      ln -sf "${resolved}" "${safe_bin}/${cmd}"
    fi
  done

  mkdir -p "${TEST_WORK}/.pytest_cache" "${TEST_WORK}/pkg/__pycache__" \
    "${TEST_WORK}/htmlcov" "${TEST_WORK}/graphify-out/cache"
  printf 'cache\n' >"${TEST_WORK}/.pytest_cache/v"
  printf 'pyc\n' >"${TEST_WORK}/pkg/__pycache__/a.pyc"
  printf '<html/>\n' >"${TEST_WORK}/htmlcov/index.html"
  printf '<cov/>\n' >"${TEST_WORK}/coverage.xml"
  printf '{"nodes":[]}\n' >"${TEST_WORK}/graphify-out/graph.json"
  printf '# Report\n' >"${TEST_WORK}/graphify-out/GRAPH_REPORT.md"
  printf 'tmp\n' >"${TEST_WORK}/graphify-out/cache/stale"

  run env PATH="${safe_bin}" "${TEST_WORK}/scripts/limpieza.sh" --unknown-flag
  [ "${status}" -ne 0 ]

  run env PATH="${safe_bin}" "${TEST_WORK}/scripts/limpieza.sh" --docker-prune
  [ "${status}" -ne 0 ]

  run env PATH="${safe_bin}" "${TEST_WORK}/scripts/limpieza.sh"
  [ "${status}" -eq 0 ]
  [ ! -d "${TEST_WORK}/.pytest_cache" ]
  [ ! -d "${TEST_WORK}/pkg/__pycache__" ]
  [ -f "${TEST_WORK}/coverage.xml" ]
  [ -f "${TEST_WORK}/htmlcov/index.html" ]
  [ -f "${TEST_WORK}/graphify-out/graph.json" ]
  [ -f "${TEST_WORK}/graphify-out/GRAPH_REPORT.md" ]
  [ ! -d "${TEST_WORK}/graphify-out/cache" ]

  run env PATH="${safe_bin}" "${TEST_WORK}/scripts/limpieza.sh" --include-reports
  [ "${status}" -eq 0 ]
  [ ! -f "${TEST_WORK}/coverage.xml" ]
  [ ! -d "${TEST_WORK}/htmlcov" ]
  [ -f "${TEST_WORK}/graphify-out/graph.json" ]
}

@test "actualizar-grafos-graphify.sh validates flags, traversal, and symlink escape before Docker" {
  run "${TEST_WORK}/scripts/actualizar-grafos-graphify.sh" --help
  [ "${status}" -eq 0 ]

  run "${TEST_WORK}/scripts/actualizar-grafos-graphify.sh" --unknown-flag
  [ "${status}" -ne 0 ]

  run "${TEST_WORK}/scripts/actualizar-grafos-graphify.sh" ../escape
  [ "${status}" -ne 0 ]
  [[ "${output}" == *"fuera de REPO_ROOT"* ]]

  local outside_dir=""
  outside_dir="$(mktemp -d /tmp/myapt-bats-out-XXXXXX)"
  ln -s "${outside_dir}" "${TEST_WORK}/sym_escape"
  run "${TEST_WORK}/scripts/actualizar-grafos-graphify.sh" sym_escape
  rm -rf "${outside_dir}"
  [ "${status}" -ne 0 ]
  [[ "${output}" == *"escapa de REPO_ROOT"* ]]
}

@test "generar-sbom-cyclonedx.sh validates flags, traversal, symlink escape, and directory target" {
  run "${TEST_WORK}/scripts/generar-sbom-cyclonedx.sh" --help
  [ "${status}" -eq 0 ]

  run "${TEST_WORK}/scripts/generar-sbom-cyclonedx.sh" --unknown-flag
  [ "${status}" -ne 0 ]

  run "${TEST_WORK}/scripts/generar-sbom-cyclonedx.sh" ../escape.json
  [ "${status}" -ne 0 ]
  [[ "${output}" == *"relativo dentro del repositorio"* ]]

  run "${TEST_WORK}/scripts/generar-sbom-cyclonedx.sh" /tmp/abs-sbom.json
  [ "${status}" -ne 0 ]

  local outside_dir=""
  outside_dir="$(mktemp -d /tmp/myapt-bats-sbom-out-XXXXXX)"
  ln -s "${outside_dir}" "${TEST_WORK}/sym_sbom_dir"
  run "${TEST_WORK}/scripts/generar-sbom-cyclonedx.sh" sym_sbom_dir/out.json
  rm -rf "${outside_dir}"
  [ "${status}" -ne 0 ]
  [[ "${output}" == *"enlace simbólico"* ]]

  mkdir -p "${TEST_WORK}/existing_dir"
  run "${TEST_WORK}/scripts/generar-sbom-cyclonedx.sh" existing_dir
  [ "${status}" -ne 0 ]
  [[ "${output}" == *"directorio"* ]]
}
