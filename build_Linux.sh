#!/usr/bin/env bash
# DN42-AutoPeer Linux 多架构构建与打包脚本:
# 自动构建 Vue 3 前端并内嵌至 web/dist，可选执行 Go 静态检查与单元测试，
# 交叉编译并打包 Linux.{x86_64, x86, armv7, aarch64} 产物到 DIST_DIR.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FRONTEND_DIR="${ROOT_DIR}/frontend"
WEB_DIST_DIR="${ROOT_DIR}/web/dist"
BINARY_NAME="${BINARY_NAME:-dn42-autopeer}"
DIST_DIR="${DIST_DIR:-${ROOT_DIR}/dist/Linux}"
VERSION_TAG="${VERSION_TAG:-}"
RUN_TESTS="${RUN_TESTS:-0}"
SKIP_FRONTEND="${SKIP_FRONTEND:-0}"
SKIP_ARCHIVE="${SKIP_ARCHIVE:-0}"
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

trap 'log_error "Linux multi-arch build aborted unexpectedly at line $LINENO."' ERR

cd "${ROOT_DIR}"

if [[ "${SKIP_FRONTEND}" != "1" ]]; then
  if [[ ! -d "${FRONTEND_DIR}" ]]; then
    log_error "Frontend directory not found: ${FRONTEND_DIR}"
    exit 1
  fi
  if [[ "${CI:-}" == "true" || ! -d "${FRONTEND_DIR}/node_modules" ]]; then
    if [[ -f "${FRONTEND_DIR}/package-lock.json" ]]; then
      log_info "Installing frontend dependencies with npm ci..."
      npm ci --prefix "${FRONTEND_DIR}"
    else
      log_info "Installing frontend dependencies with npm install..."
      npm install --prefix "${FRONTEND_DIR}"
    fi
  fi
  log_info "Building Vue 3 frontend..."
  npm run build --prefix "${FRONTEND_DIR}"
  if [[ ! -d "${FRONTEND_DIR}/dist" ]]; then
    log_error "Frontend build did not produce ${FRONTEND_DIR}/dist"
    exit 1
  fi
  rm -rf "${WEB_DIST_DIR}"
  mv "${FRONTEND_DIR}/dist" "${WEB_DIST_DIR}"
  log_info "Frontend bundle staged at ${WEB_DIST_DIR}."
fi

if [[ "${RUN_TESTS}" == "1" ]]; then
  log_info "Running go vet and unit tests..."
  go vet ./...
  go test -count=1 ./...
fi

COMMIT_HASH="${COMMIT_HASH:-$(git -C "${ROOT_DIR}" rev-parse --short=7 HEAD 2>/dev/null || echo "unknown")}"
BUILD_TIME="${BUILD_TIME:-$(date -u +"%Y-%m-%dT%H:%M:%SZ")}"
LDFLAGS="-s -w -X main.BuildTime=${BUILD_TIME} -X main.CommitHash=${COMMIT_HASH}"
SUPPORTED_PLATFORMS="$(go tool dist list)"

log_info "Resolved build metadata: CommitHash=${COMMIT_HASH}, BuildTime=${BUILD_TIME}"

if [[ "${SKIP_ARCHIVE}" != "1" ]]; then
  mkdir -p "${DIST_DIR}"
  DIST_ABS="$(cd "${DIST_DIR}" && pwd)"
fi

ARCHIVE_PREFIX=""
if [[ -n "${VERSION_TAG}" ]]; then
  ARCHIVE_PREFIX="-${VERSION_TAG}"
fi

# 目标列表: ARCH_LABEL|GOARCH|GOARM
TARGETS=(
  "x86_64|amd64|"
  "x86|386|"
  "armv7|arm|7"
  "aarch64|arm64|"
)

BUILT_FILES=()
for entry in "${TARGETS[@]}"; do
  IFS='|' read -r ARCH_LABEL TARGET_GOARCH TARGET_GOARM <<< "${entry}"
  if [[ -n "${TARGET_ARCHS}" ]] && ! printf ' %s ' "${TARGET_ARCHS//,/ }" | grep -q " ${ARCH_LABEL} "; then
    continue
  fi
  PLATFORM_KEY="linux/${TARGET_GOARCH}"

  if ! printf '%s\n' "${SUPPORTED_PLATFORMS}" | grep -qx "${PLATFORM_KEY}"; then
    log_warn "Skipping Linux.${ARCH_LABEL} (${PLATFORM_KEY}): unsupported by $(go version)."
    continue
  fi

  STAGE_DIR="${ROOT_DIR}/out/Linux/${ARCH_LABEL}"
  rm -rf "${STAGE_DIR}"
  mkdir -p "${STAGE_DIR}"

  log_info "Compiling Linux.${ARCH_LABEL} (${PLATFORM_KEY}${TARGET_GOARM:+/v${TARGET_GOARM}})..."
  if [[ -n "${TARGET_GOARM}" ]]; then
    CGO_ENABLED=0 GOOS=linux GOARCH="${TARGET_GOARCH}" GOARM="${TARGET_GOARM}" \
      go build -trimpath -ldflags "${LDFLAGS}" -o "${STAGE_DIR}/${BINARY_NAME}" .
  else
    CGO_ENABLED=0 GOOS=linux GOARCH="${TARGET_GOARCH}" \
      go build -trimpath -ldflags "${LDFLAGS}" -o "${STAGE_DIR}/${BINARY_NAME}" .
  fi

  chmod +x "${STAGE_DIR}/${BINARY_NAME}"
  if [[ -f "${ROOT_DIR}/config.example.json" ]]; then
    cp "${ROOT_DIR}/config.example.json" "${STAGE_DIR}/config.example.json"
  fi
  if [[ -d "${ROOT_DIR}/template" ]]; then
    cp -R "${ROOT_DIR}/template" "${STAGE_DIR}/template"
  fi

  if [[ "${SKIP_ARCHIVE}" != "1" ]]; then
    ARCHIVE_NAME="${BINARY_NAME}${ARCHIVE_PREFIX}-Linux-${ARCH_LABEL}.tar.gz"
    ARCHIVE_PATH="${DIST_ABS}/${ARCHIVE_NAME}"
    tar -czf "${ARCHIVE_PATH}" -C "${STAGE_DIR}" .
    BUILT_FILES+=("${ARCHIVE_NAME}")
    log_info "Packaged ${ARCHIVE_PATH}"
  fi
done

if [[ "${SKIP_ARCHIVE}" != "1" && "${WRITE_CHECKSUMS}" == "1" && ${#BUILT_FILES[@]} -gt 0 ]]; then
  (cd "${DIST_ABS}" && sha256sum "${BUILT_FILES[@]}" > SHA256SUMS-Linux.txt)
  log_info "Linux build complete. Artifacts in ${DIST_ABS}:"
  ls -lh "${DIST_ABS}"
fi
