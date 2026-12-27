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

@test "limpieza.sh --help works and container scope does not match sibling -lab repo" {
  run /repo/scripts/limpieza.sh --help
  [ "${status}" -eq 0 ]

  run grep -F '"${REPO_ROOT}" | "${REPO_ROOT}/"*' /repo/scripts/limpieza.sh
  [ "${status}" -eq 0 ]
  run grep -F '"${REPO_ROOT}"*' /repo/scripts/limpieza.sh
  [ "${status}" -ne 0 ]
}
