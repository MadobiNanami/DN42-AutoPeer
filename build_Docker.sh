#!/usr/bin/env bash
# DN42-AutoPeer Docker 多架构镜像构建与打包脚本:
# 复用 build_Linux.sh 编译静态 Linux 二进制，基于根目录 Dockerfile 构建
# Linux.{x86_64, x86, armv7, aarch64} Docker 镜像并导出为可直接 `docker load -i` 导入的 .tar.gz 包.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BINARY_NAME="${BINARY_NAME:-dn42-autopeer}"
IMAGE_NAME="${IMAGE_NAME:-dn42-autopeer}"
VERSION_TAG="${VERSION_TAG:-}"
IMAGE_TAG="${IMAGE_TAG:-${VERSION_TAG:-latest}}"
DIST_DIR="${DIST_DIR:-${ROOT_DIR}/dist/Docker}"
SKIP_BUILD="${SKIP_BUILD:-0}"
KEEP_LOCAL_IMAGES="${KEEP_LOCAL_IMAGES:-0}"
WRITE_CHECKSUMS="${WRITE_CHECKSUMS:-1}"
TARGET_ARCHS="${TARGET_ARCHS:-}"

log_info() {
  printf '[%s] [INFO] %s\n' "$(date -u +"%Y-%m-%d %H:%M:%S UTC")" "$1"
}

log_warn() {
  printf '[%s] [WARN] %s\n' "$(date -u +"%Y-%m-%d %H:%M:%S UTC")" "$1" >&2
}

log_error() {
  printf '[%s] [ERROR] %s\n' "$(date -u +"%Y-%m-%d %H:%M:%S UTC")" "$1" >&2
}

trap 'log_error "Docker image build aborted unexpectedly at line $LINENO."' ERR

cd "${ROOT_DIR}"

if ! command -v docker >/dev/null 2>&1; then
  log_error "docker CLI is required to build and package Docker images."
  exit 1
fi

if [[ ! -f "${ROOT_DIR}/Dockerfile" ]]; then
  log_error "Dockerfile not found at ${ROOT_DIR}/Dockerfile"
  exit 1
fi

if [[ "${SKIP_BUILD}" != "1" ]]; then
  log_info "Compiling Linux binaries via build_Linux.sh before building Docker images..."
  SKIP_ARCHIVE=1 WRITE_CHECKSUMS=0 RUN_TESTS=0 bash "${ROOT_DIR}/build_Linux.sh"
fi

mkdir -p "${DIST_DIR}"
DIST_ABS="$(cd "${DIST_DIR}" && pwd)"

# 规范化 Docker 镜像标签 (仅允许小写字母、数字、点、横线与下划线).
SAFE_IMAGE_TAG="$(printf '%s' "${IMAGE_TAG}" | tr '[:upper:]' '[:lower:]' | sed -E 's/[^a-z0-9._-]+/-/g')"
if [[ -z "${SAFE_IMAGE_TAG}" ]]; then
  SAFE_IMAGE_TAG="latest"
fi

ARCHIVE_PREFIX=""
if [[ -n "${VERSION_TAG}" ]]; then
  ARCHIVE_PREFIX="-${VERSION_TAG}"
fi

DOCKER_CTX="$(mktemp -d)"
cleanup() {
  rm -rf "${DOCKER_CTX}"
}
trap cleanup EXIT

cp "${ROOT_DIR}/Dockerfile" "${DOCKER_CTX}/Dockerfile"
if [[ -f "${ROOT_DIR}/config.example.json" ]]; then
  cp "${ROOT_DIR}/config.example.json" "${DOCKER_CTX}/config.example.json"
fi
if [[ -d "${ROOT_DIR}/template" ]]; then
  cp -R "${ROOT_DIR}/template" "${DOCKER_CTX}/template"
fi

USE_BUILDX=0
if docker buildx version >/dev/null 2>&1; then
  USE_BUILDX=1
fi

# 目标列表: ARCH_LABEL|DOCKER_PLATFORM|BIN_SUBDIR
TARGETS=(
  "x86_64|linux/amd64|linux_amd64"
  "x86|linux/386|linux_386"
  "armv7|linux/arm/v7|linux_armv7"
  "aarch64|linux/arm64|linux_arm64"
)

BUILT_FILES=()
for entry in "${TARGETS[@]}"; do
  IFS='|' read -r ARCH_LABEL DOCKER_PLATFORM BIN_SUBDIR <<< "${entry}"
  if [[ -n "${TARGET_ARCHS}" ]] && ! printf ' %s ' "${TARGET_ARCHS//,/ }" | grep -q " ${ARCH_LABEL} "; then
    continue
  fi
  SRC_BIN="${ROOT_DIR}/out/Linux/${ARCH_LABEL}/${BINARY_NAME}"

  if [[ ! -f "${SRC_BIN}" ]]; then
    log_warn "Skipping Docker image for Linux.${ARCH_LABEL}: binary not found at ${SRC_BIN}"
    continue
  fi

  mkdir -p "${DOCKER_CTX}/bin/${BIN_SUBDIR}"
  cp "${SRC_BIN}" "${DOCKER_CTX}/bin/${BIN_SUBDIR}/${BINARY_NAME}"
  chmod +x "${DOCKER_CTX}/bin/${BIN_SUBDIR}/${BINARY_NAME}"

  FULL_TAG="${IMAGE_NAME}:${SAFE_IMAGE_TAG}-${ARCH_LABEL}"
  ARCHIVE_NAME="${BINARY_NAME}${ARCHIVE_PREFIX}-Docker-Linux-${ARCH_LABEL}.tar.gz"
  ARCHIVE_PATH="${DIST_ABS}/${ARCHIVE_NAME}"

  log_info "Building Docker image ${FULL_TAG} (${DOCKER_PLATFORM})..."
  if [[ "${USE_BUILDX}" == "1" ]]; then
    docker buildx build \
      --load \
      --platform "${DOCKER_PLATFORM}" \
      --tag "${FULL_TAG}" \
      --file "${DOCKER_CTX}/Dockerfile" \
      "${DOCKER_CTX}"
  else
    DOCKER_BUILDKIT=1 docker build \
      --platform "${DOCKER_PLATFORM}" \
      --tag "${FULL_TAG}" \
      --file "${DOCKER_CTX}/Dockerfile" \
      "${DOCKER_CTX}"
  fi

  log_info "Exporting Docker image ${FULL_TAG} -> ${ARCHIVE_PATH}..."
  docker save "${FULL_TAG}" | gzip -9 > "${ARCHIVE_PATH}"
  BUILT_FILES+=("${ARCHIVE_NAME}")

  if [[ "${KEEP_LOCAL_IMAGES}" != "1" ]]; then
    docker rmi -f "${FULL_TAG}" >/dev/null 2>&1 || true
  fi
done

if [[ ${#BUILT_FILES[@]} -eq 0 ]]; then
  log_error "No Docker images were built."
  exit 1
fi

if [[ "${WRITE_CHECKSUMS}" == "1" ]]; then
  (cd "${DIST_ABS}" && sha256sum "${BUILT_FILES[@]}" > SHA256SUMS-Docker.txt)
  log_info "Docker image build complete. Artifacts in ${DIST_ABS}:"
  ls -lh "${DIST_ABS}"
fi
