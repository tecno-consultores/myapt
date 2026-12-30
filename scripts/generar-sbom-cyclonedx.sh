#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
# Propósito: Generación de SBOM / CBOM en formato CycloneDX JSON (ECMA-424)
# y cumplimiento con DISA ASD STIG V6R5 (APSC-DV-001430 / APSC-DV-003140).
# Ejecución 100% en contenedor efímero Trivy (Regla Cero).

set -euo pipefail

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  echo "Uso: ./scripts/generar-sbom-cyclonedx.sh [archivo_salida_relativo]"
  echo "  Por defecto genera sbom.cyclonedx.json en la raíz del repositorio."
  exit 0
fi

REPO_ROOT_REAL="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
if [ $# -gt 1 ]; then
  echo "ERROR: Demasiados argumentos (uso: ./scripts/generar-sbom-cyclonedx.sh [archivo_salida_relativo])." >&2
  exit 1
fi
if [ $# -eq 1 ]; then
  case "$1" in
    -*)
      echo "ERROR: Opción no reconocida en generar-sbom-cyclonedx.sh: $1" >&2
      exit 1
      ;;
  esac
  OUTPUT_FILE="$1"
else
  OUTPUT_FILE="sbom.cyclonedx.json"
fi

if [[ "${OUTPUT_FILE}" == /* ]] || [[ "${OUTPUT_FILE}" == *".."* ]] || [ -z "${OUTPUT_FILE}" ] || [ "${OUTPUT_FILE}" = "." ] || [[ "${OUTPUT_FILE}" == */ ]]; then
  echo "ERROR: La ruta de salida debe ser un archivo relativo dentro del repositorio (recibido: '${OUTPUT_FILE}')." >&2
  exit 1
fi

_chk_path="${REPO_ROOT_REAL}"
IFS='/' read -r -a _parts <<<"${OUTPUT_FILE}"
for _part in "${_parts[@]}"; do
  [ -n "${_part}" ] || continue
  _chk_path="${_chk_path}/${_part}"
  if [ -L "${_chk_path}" ]; then
    echo "ERROR: La ruta de salida no puede atravesar ni apuntar a un enlace simbólico (recibido: '${OUTPUT_FILE}')." >&2
    exit 1
  fi
done

if command -v realpath >/dev/null 2>&1 && realpath -m "${REPO_ROOT_REAL}" >/dev/null 2>&1; then
  ABS_OUTPUT_REAL="$(realpath -m "${REPO_ROOT_REAL}/${OUTPUT_FILE}")"
  if [ "${ABS_OUTPUT_REAL#"${REPO_ROOT_REAL}/"}" = "${ABS_OUTPUT_REAL}" ]; then
    echo "ERROR: La ruta de salida escapa del repositorio vía enlace simbólico (recibido: '${OUTPUT_FILE}')." >&2
    exit 1
  fi
else
  ABS_OUTPUT_REAL="${REPO_ROOT_REAL}/${OUTPUT_FILE}"
fi

if [ -d "${ABS_OUTPUT_REAL}" ] || [ -L "${ABS_OUTPUT_REAL}" ] || [ -L "${REPO_ROOT_REAL}/${OUTPUT_FILE}" ]; then
  echo "ERROR: La ruta de salida no puede ser un directorio ni un enlace simbólico (recibido: '${OUTPUT_FILE}')." >&2
  exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: Se requiere Docker disponible en PATH para generar el SBOM bajo Regla Cero." >&2
  exit 1
fi

TRIVY_IMAGE="aquasec/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"
TRIVY_CACHE_HOST_DIR="${QA11X_TRIVY_CACHE_DIR:-${XDG_CACHE_HOME:-${HOME:-/tmp}/.cache}/qa-11x-trivy}"
if ! mkdir -p "${TRIVY_CACHE_HOST_DIR}" 2>/dev/null || [ ! -w "${TRIVY_CACHE_HOST_DIR}" ] || [ -L "${TRIVY_CACHE_HOST_DIR}" ] || [ ! -O "${TRIVY_CACHE_HOST_DIR}" ]; then
  TRIVY_CACHE_HOST_DIR="${TMPDIR:-/tmp}/.qa11x_trivy_cache_$(id -u 2>/dev/null || echo 0)"
  if [ -L "${TRIVY_CACHE_HOST_DIR}" ]; then
    echo "ERROR: Caché temporal Trivy insegura (symlink detectado): ${TRIVY_CACHE_HOST_DIR}" >&2
    exit 1
  fi
  mkdir -p "${TRIVY_CACHE_HOST_DIR}"
  if [ -L "${TRIVY_CACHE_HOST_DIR}" ] || [ ! -d "${TRIVY_CACHE_HOST_DIR}" ] || [ ! -O "${TRIVY_CACHE_HOST_DIR}" ]; then
    echo "ERROR: Caché temporal Trivy insegura (propietario o tipo inválido): ${TRIVY_CACHE_HOST_DIR}" >&2
    exit 1
  fi
  chmod 700 "${TRIVY_CACHE_HOST_DIR}"
else
  chmod 700 "${TRIVY_CACHE_HOST_DIR}" 2>/dev/null || true
fi
TRIVY_SKIP_DIRS="node_modules,.git,dist,target,graphify-out,vendor,.venv"
TRIVY_CONFIG_ARGS=(--skip-dirs "${TRIVY_SKIP_DIRS}")
if [ -f "${REPO_ROOT_REAL}/.trivy.yaml" ]; then
  TRIVY_CONFIG_ARGS=(--config /workspace/.trivy.yaml)
fi

OUT_BASE_NAME="$(basename "${ABS_OUTPUT_REAL}")"
OUT_PARENT="$(dirname "${ABS_OUTPUT_REAL}")"
STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/myapt-sbom-stage.XXXXXX")"
CURRENT_TMP_DST=""
cleanup_sbom_tmp() {
  if [ -n "${CURRENT_TMP_DST}" ]; then
    rm -f "${CURRENT_TMP_DST}"
    CURRENT_TMP_DST=""
  fi
  rm -rf "${STAGE_DIR}"
}
trap cleanup_sbom_tmp EXIT
chmod 700 "${STAGE_DIR}"

docker run --rm --network none --restart=no --read-only \
  --cap-drop=ALL --security-opt=no-new-privileges:true \
  --memory=2g --pids-limit=256 \
  --tmpfs /tmp:size=512M,noexec,nosuid,nodev \
  -u "$(id -u):$(id -g)" \
  -e HOME=/tmp \
  -e TRIVY_CACHE_DIR=/tmp/trivy-cache \
  -v "${TRIVY_CACHE_HOST_DIR}:/tmp/trivy-cache" \
  -v "${REPO_ROOT_REAL}:/workspace:ro" \
  -v "${STAGE_DIR}:/out" \
  -w /workspace \
  "${TRIVY_IMAGE}" fs \
  --quiet \
  "${TRIVY_CONFIG_ARGS[@]}" \
  --format cyclonedx \
  --output "/out/${OUT_BASE_NAME}" \
  /workspace

PY_IMAGE_NAME="${QA_PYTHON_IMAGE:-sinfallas/base-python-uv@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7}"
if [ ! -f "${STAGE_DIR}/${OUT_BASE_NAME}" ]; then
  echo "ERROR: Trivy no generó el archivo SBOM esperado (${OUT_BASE_NAME})." >&2
  exit 1
fi

DOCKER_ENV_ARGS=()
if [ -n "${QA11X_ATTESTATION_KEY:-}" ]; then
  export QA11X_ATTESTATION_KEY
  DOCKER_ENV_ARGS+=(-e QA11X_ATTESTATION_KEY)
fi
docker run --rm --network none --restart=no --read-only \
  --cap-drop=ALL --security-opt=no-new-privileges:true \
  --memory=512m --pids-limit=128 \
  --tmpfs /tmp:size=32M,noexec,nosuid,nodev \
  -u "$(id -u):$(id -g)" \
  -e HOME=/tmp \
  -e PYTHONDONTWRITEBYTECODE=1 \
  -e SBOM_OUTPUT_FILE="${OUT_BASE_NAME}" \
  ${DOCKER_ENV_ARGS[@]+"${DOCKER_ENV_ARGS[@]}"} \
  -v "${STAGE_DIR}:/out" \
  -w /out \
  "${PY_IMAGE_NAME}" \
  python3 -c '
import hashlib, hmac, os
from pathlib import Path

target = Path("/out") / os.environ["SBOM_OUTPUT_FILE"]
data = target.read_bytes()
digest = hashlib.sha256(data).hexdigest()
sha_path = target.with_name(f"{target.name}.sha256")
sha_path.write_text(f"{digest}  {target.name}\n", encoding="utf-8")
if os.environ.get("QA11X_ATTESTATION_KEY"):
    sig = hmac.new(
        os.environ["QA11X_ATTESTATION_KEY"].encode("utf-8"),
        data,
        hashlib.sha256,
    ).hexdigest()
    hmac_path = target.with_name(f"{target.name}.hmac")
    hmac_path.write_text(f"HMAC-SHA256({target.name})= {sig}\n", encoding="utf-8")
    os.chmod(hmac_path, 0o644)
'
mkdir -p "${OUT_PARENT}"
for artifact in "${OUT_BASE_NAME}" "${OUT_BASE_NAME}.sha256" "${OUT_BASE_NAME}.hmac"; do
  if [ -f "${STAGE_DIR}/${artifact}" ]; then
    dst_path="${OUT_PARENT}/${artifact}"
    if [ -d "${dst_path}" ] || [ -L "${dst_path}" ]; then
      echo "ERROR: Destino inválido al escribir artefacto SBOM: ${dst_path}" >&2
      exit 1
    fi
    tmp_dst="$(mktemp "${OUT_PARENT}/.${artifact}.tmp.XXXXXX")"
    CURRENT_TMP_DST="${tmp_dst}"
    cp "${STAGE_DIR}/${artifact}" "${tmp_dst}"
    chmod 644 "${tmp_dst}"
    mv -f "${tmp_dst}" "${dst_path}"
    CURRENT_TMP_DST=""
  fi
done

echo "✔ [SBOM CycloneDX] Generado exitosamente en: ${OUTPUT_FILE}"
