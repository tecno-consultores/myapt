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

@test "verificar-secretos.sh blocks world-readable .env (0644), path traversal, and scans tracked+untracked union" {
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

  local pfx="ghp_"
  local tail="A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
  printf 'TOKEN=%s%s\n' "${pfx}" "${tail}" >"${TEST_WORK}/tracked_leak.txt"
  git -C "${TEST_WORK}" add .gitignore ok.txt tracked_leak.txt
  git -C "${TEST_WORK}" commit -qm "seed tracked leak"
  printf 'clean_untracked = true\n' >"${TEST_WORK}/untracked_clean.txt"
  run bash -c "cd '${TEST_WORK}' && ./scripts/verificar-secretos.sh"
  [ "${status}" -ne 0 ]
  git -C "${TEST_WORK}" rm -qf tracked_leak.txt
  rm -f "${TEST_WORK}/untracked_clean.txt"

  run bash -c "cd '${TEST_WORK}' && ./scripts/verificar-secretos.sh ../etc/passwd"
  [ "${status}" -ne 0 ]

  run bash -c "cd '${TEST_WORK}' && ./scripts/verificar-secretos.sh '${TEST_WORK}/..'"
  [ "${status}" -ne 0 ]

  run bash -c "cd '${TEST_WORK}' && ./scripts/verificar-secretos.sh '${TEST_WORK}/nonexistent/../../etc/passwd'"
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

@test "auditar-infra.sh detects QA-DOCKER-LOOP-01 for restart: always and unbounded compose --wait" {
  printf 'services:\n  qa:\n    image: alpine:3.21\n    restart: always\n' >"${TEST_WORK}/docker-compose.qa.yml"
  run "${TEST_WORK}/scripts/auditar-infra.sh" --static-only
  [ "${status}" -ne 0 ]
  [[ "${output}" == *"QA-DOCKER-LOOP-01"* ]]
  rm -f "${TEST_WORK}/docker-compose.qa.yml"

  printf 'up:\n\tdocker compose up -d --wait\n' >"${TEST_WORK}/Makefile"
  run "${TEST_WORK}/scripts/auditar-infra.sh" --static-only
  [ "${status}" -ne 0 ]
  [[ "${output}" == *"QA-DOCKER-LOOP-01"* ]]
  rm -f "${TEST_WORK}/Makefile"

  printf '#!/usr/bin/env bash\ndocker compose -f docker-compose.qa.yml up --wait\n' >"${TEST_WORK}/ci.sh"
  run "${TEST_WORK}/scripts/auditar-infra.sh" --static-only
  [ "${status}" -ne 0 ]
  [[ "${output}" == *"QA-DOCKER-LOOP-01"* ]]
}

@test "limpieza.sh --help works and container cleanup strictly isolates sibling -lab repo" {
  run /repo/scripts/limpieza.sh --help
  [ "${status}" -eq 0 ]

  local stub_bin="${TEST_WORK}/stub-bin"
  local docker_log="${TEST_WORK}/docker-calls.log"
  local test_root=""
  test_root="$(cd "${TEST_WORK}" && pwd -P)"
  mkdir -p "${stub_bin}"
  cat >"${stub_bin}/docker" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"${DOCKER_LOG}"
case "${1:-}" in
  ps)
    printf 'cid-root\ncid-sub\ncid-lab\n'
    ;;
  inspect)
    case "${4:-}" in
      cid-root) printf '%s|proj-root|exited\n' "${STUB_ROOT}" ;;
      cid-sub) printf '%s/sub|proj-sub|restarting\n' "${STUB_ROOT}" ;;
      cid-lab) printf '%s-lab|proj-lab|exited\n' "${STUB_ROOT}" ;;
    esac
    ;;
  *)
    exit 0
    ;;
esac
STUB
  chmod 0755 "${stub_bin}/docker"

  run env PATH="${stub_bin}:${PATH}" DOCKER_LOG="${docker_log}" STUB_ROOT="${test_root}" "${TEST_WORK}/scripts/limpieza.sh"
  [ "${status}" -eq 0 ]
  grep -qx 'rm -fv cid-root' "${docker_log}"
  grep -qx 'rm -fv cid-sub' "${docker_log}"
  grep -qx 'update --restart=no cid-sub' "${docker_log}"
  ! grep -q 'rm -fv cid-lab' "${docker_log}"
  ! grep -q 'proj-lab' "${docker_log}"
}

@test "limpieza.sh cleans L1 caches, preserves L2 reports, enforces --deep build/ and refuses 0666 local hook" {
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
    "${TEST_WORK}/.pybuild" "${TEST_WORK}/debian/.debhelper" "${TEST_WORK}/debian/myapt" \
    "${TEST_WORK}/build" "${TEST_WORK}/.agents" \
    "${TEST_WORK}/htmlcov" "${TEST_WORK}/graphify-out/cache"
  printf 'cache\n' >"${TEST_WORK}/.pytest_cache/v"
  printf 'pyc\n' >"${TEST_WORK}/pkg/__pycache__/a.pyc"
  printf 'pyb\n' >"${TEST_WORK}/.pybuild/stamp"
  printf 'dh\n' >"${TEST_WORK}/debian/.debhelper/log"
  printf 'pkg\n' >"${TEST_WORK}/debian/myapt/bin"
  printf 'files\n' >"${TEST_WORK}/debian/files"
  printf 'dhlog\n' >"${TEST_WORK}/debian/myapt.debhelper.log"
  printf 'sv\n' >"${TEST_WORK}/debian/myapt.substvars"
  printf 'stamp\n' >"${TEST_WORK}/debian/debhelper-build-stamp"
  printf 'artifact\n' >"${TEST_WORK}/build/out.bin"
  printf ': >"%s/hook-ran"\n' "${TEST_WORK}" >"${TEST_WORK}/.agents/limpieza.local.sh"
  chmod 0666 "${TEST_WORK}/.agents/limpieza.local.sh"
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
  [ ! -d "${TEST_WORK}/.pybuild" ]
  [ ! -d "${TEST_WORK}/debian/.debhelper" ]
  [ ! -d "${TEST_WORK}/debian/myapt" ]
  [ ! -e "${TEST_WORK}/debian/files" ]
  [ ! -e "${TEST_WORK}/debian/myapt.debhelper.log" ]
  [ ! -e "${TEST_WORK}/debian/myapt.substvars" ]
  [ ! -e "${TEST_WORK}/debian/debhelper-build-stamp" ]
  [ -d "${TEST_WORK}/build" ]
  [ -f "${TEST_WORK}/coverage.xml" ]
  [ -f "${TEST_WORK}/htmlcov/index.html" ]
  [ -f "${TEST_WORK}/graphify-out/graph.json" ]
  [ -f "${TEST_WORK}/graphify-out/GRAPH_REPORT.md" ]
  [ ! -d "${TEST_WORK}/graphify-out/cache" ]
  [ ! -e "${TEST_WORK}/hook-ran" ]
  [[ "${output}" == *"permisos inseguros"* ]]

  run env PATH="${safe_bin}" "${TEST_WORK}/scripts/limpieza.sh" --include-reports
  [ "${status}" -eq 0 ]
  [ ! -f "${TEST_WORK}/coverage.xml" ]
  [ ! -d "${TEST_WORK}/htmlcov" ]
  [ -f "${TEST_WORK}/graphify-out/graph.json" ]
  [ -d "${TEST_WORK}/build" ]

  run env PATH="${safe_bin}" "${TEST_WORK}/scripts/limpieza.sh" --deep
  [ "${status}" -eq 0 ]
  [ ! -d "${TEST_WORK}/build" ]
  [ ! -e "${TEST_WORK}/hook-ran" ]
  [[ "${output}" == *"permisos inseguros"* ]]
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

  # In-repo leaf and parent-directory symlinks MUST also be rejected (prevents realpath -m bypass)
  printf 'sentinel\n' > "${TEST_WORK}/tracked-target.txt"
  ln -s "${TEST_WORK}/tracked-target.txt" "${TEST_WORK}/inrepo-leaf.json"
  run "${TEST_WORK}/scripts/generar-sbom-cyclonedx.sh" inrepo-leaf.json
  [ "${status}" -ne 0 ]
  [[ "${output}" == *"enlace simbólico"* ]]
  [ "$(cat "${TEST_WORK}/tracked-target.txt")" = "sentinel" ]

  mkdir -p "${TEST_WORK}/real_sub"
  ln -s "${TEST_WORK}/real_sub" "${TEST_WORK}/inrepo_sym_dir"
  run "${TEST_WORK}/scripts/generar-sbom-cyclonedx.sh" inrepo_sym_dir/out.json
  [ "${status}" -ne 0 ]
  [[ "${output}" == *"enlace simbólico"* ]]
}

@test "generar-sbom-cyclonedx.sh and actualizar-grafos-graphify.sh enforce Rule Zero flags with stub docker" {
  local fake_bin="${TEST_WORK}/fake-bin"
  mkdir -p "${fake_bin}"
  local log_file="${TEST_WORK}/docker-invocations.log"
  cat <<'EOF' > "${fake_bin}/docker"
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "${DOCKER_STUB_LOG}"
if [[ "$*" == *"--format cyclonedx"* ]]; then
  out_dir=""
  out_name=""
  prev=""
  for tok in "$@"; do
    if [ "${prev}" = "-v" ] && [[ "${tok}" == *":/out" ]]; then
      out_dir="${tok%%:/out}"
    elif [ "${prev}" = "--output" ]; then
      out_name="$(basename "${tok}")"
    fi
    prev="${tok}"
  done
  printf '{"bomFormat":"CycloneDX","specVersion":"1.7"}\n' > "${out_dir}/${out_name}"
elif [[ "$*" == *"SBOM_OUTPUT_FILE="* ]]; then
  out_dir=""
  out_name=""
  prev=""
  for tok in "$@"; do
    if [ "${prev}" = "-v" ] && [[ "${tok}" == *":/out" ]]; then
      out_dir="${tok%%:/out}"
    elif [[ "${tok}" == SBOM_OUTPUT_FILE=* ]]; then
      out_name="${tok#SBOM_OUTPUT_FILE=}"
    fi
    prev="${tok}"
  done
  printf 'deadbeef  %s\n' "${out_name}" > "${out_dir}/${out_name}.sha256"
fi
exit 0
EOF
  chmod 0755 "${fake_bin}/docker"

  run env PATH="${fake_bin}:${PATH}" DOCKER_STUB_LOG="${log_file}" QA11X_TRIVY_CACHE_DIR="${TEST_WORK}/trivy-cache" \
    "${TEST_WORK}/scripts/generar-sbom-cyclonedx.sh" custom-sbom.json
  [ "${status}" -eq 0 ]
  [ -f "${TEST_WORK}/custom-sbom.json" ]
  [ -f "${TEST_WORK}/custom-sbom.json.sha256" ]
  grep -q -- "--network none" "${log_file}"
  grep -q -- "--memory=2g" "${log_file}"
  grep -q -- "--tmpfs /tmp:size=512M," "${log_file}"
  grep -q -- "--read-only" "${log_file}"

  # Verify actualizar-grafos-graphify.sh invokes Docker with full Rule Zero isolation
  local graph_log="${TEST_WORK}/graphify-docker.log"
  mkdir -p "${TEST_WORK}/src/myapt"
  printf 'x = 1\n' > "${TEST_WORK}/src/myapt/sample.py"
  run env PATH="${fake_bin}:${PATH}" DOCKER_STUB_LOG="${graph_log}" \
    "${TEST_WORK}/scripts/actualizar-grafos-graphify.sh" --all
  [ "${status}" -eq 0 ]
  grep -q -- "--network none" "${graph_log}"
  grep -q -- "--read-only" "${graph_log}"
  grep -q -- "--cap-drop=ALL" "${graph_log}"
  grep -q -- "--security-opt=no-new-privileges:true" "${graph_log}"
  grep -q -- "--memory=1g" "${graph_log}"
  grep -q -- "--pids-limit=256" "${graph_log}"
  grep -q -- "graphify extract" "${graph_log}"

  # Verify scripts/limpieza.sh Alpine fallback passes --read-only and prunes .venv/venv/vendor
  local clean_log="${TEST_WORK}/clean-docker.log"
  run env PATH="${fake_bin}:${PATH}" DOCKER_STUB_LOG="${clean_log}" \
    bash -c "cd '${TEST_WORK}' && ./scripts/limpieza.sh"
  [ "${status}" -eq 0 ]
  grep -q -- "--read-only" "${clean_log}"
  grep -q -- '-name ".venv"' "${clean_log}"

  # Verify auditar-infra.sh detects unbounded --wait in scripts/*.sh and allows bounded --wait-timeout 60
  cat <<'EOF' > "${TEST_WORK}/scripts/bad-wait.sh"
#!/usr/bin/env bash
docker compose up -d --wait
EOF
  chmod 0755 "${TEST_WORK}/scripts/bad-wait.sh"
  run "${TEST_WORK}/scripts/auditar-infra.sh" --static-only
  [ "${status}" -ne 0 ]
  [[ "${output}" == *"QA-DOCKER-LOOP-01"* ]]
  rm -f "${TEST_WORK}/scripts/bad-wait.sh"

  cat <<'EOF' > "${TEST_WORK}/scripts/ok-wait.sh"
#!/usr/bin/env bash
docker compose up -d --wait --wait-timeout 60
EOF
  chmod 0755 "${TEST_WORK}/scripts/ok-wait.sh"
  run "${TEST_WORK}/scripts/auditar-infra.sh" --static-only
  [ "${status}" -eq 0 ]
}
