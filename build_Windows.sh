#!/usr/bin/env bash
# DN42-AutoPeer Windows 多架构构建与打包脚本 (兼容 windows-latest Git Bash 与 Linux/macOS):
# 自动构建 Vue 3 前端并内嵌至 web/dist，可选执行 go vet，
# 交叉编译并打包 Windows.{x86_64, x86, armv7, aarch64} 产物到 DIST_DIR.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FRONTEND_DIR="${ROOT_DIR}/frontend"
WEB_DIST_DIR="${ROOT_DIR}/web/dist"
BINARY_NAME="${BINARY_NAME:-dn42-autopeer}"
DIST_DIR="${DIST_DIR:-${ROOT_DIR}/dist/Windows}"
VERSION_TAG="${VERSION_TAG:-}"
RUN_VET="${RUN_VET:-0}"
SKIP_FRONTEND="${SKIP_FRONTEND:-0}"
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

trap 'log_error "Windows multi-arch build aborted unexpectedly at line $LINENO."' ERR

create_zip() {
  local src_dir="$1"
  local dst_zip="$2"
  rm -f "${dst_zip}"
  if command -v zip >/dev/null 2>&1; then
    (cd "${src_dir}" && zip -q -r "${dst_zip}" .)
  elif command -v pwsh >/dev/null 2>&1 || command -v powershell.exe >/dev/null 2>&1; then
    local ps_cmd="pwsh"
    if ! command -v pwsh >/dev/null 2>&1; then
      ps_cmd="powershell.exe"
    fi
    local win_src="${src_dir}"
    local win_dst="${dst_zip}"
    if command -v cygpath >/dev/null 2>&1; then
      win_src="$(cygpath -w "${src_dir}")"
      win_dst="$(cygpath -w "${dst_zip}")"
    fi
    "${ps_cmd}" -NoProfile -Command "Compress-Archive -Path '${win_src}\\*' -DestinationPath '${win_dst}' -Force"
  elif command -v python3 >/dev/null 2>&1; then
    python3 - "${src_dir}" "${dst_zip}" <<'PYEOF'
import os, sys, zipfile
src, dst = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as zf:
    for root, _, files in os.walk(src):
        for fn in sorted(files):
            full = os.path.join(root, fn)
            zf.write(full, os.path.relpath(full, src))
PYEOF
  else
    log_error "No zip tool found (tried zip, pwsh, powershell.exe, python3)."
    exit 1
  fi
}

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

if [[ "${RUN_VET}" == "1" ]]; then
  log_info "Running go vet..."
  go vet ./...
fi

COMMIT_HASH="${COMMIT_HASH:-$(git -C "${ROOT_DIR}" rev-parse --short=7 HEAD 2>/dev/null || echo "unknown")}"
BUILD_TIME="${BUILD_TIME:-$(date -u +"%Y-%m-%dT%H:%M:%SZ")}"
LDFLAGS="-s -w -X main.BuildTime=${BUILD_TIME} -X main.CommitHash=${COMMIT_HASH}"
SUPPORTED_PLATFORMS="$(go tool dist list | tr -d '\r')"

log_info "Resolved build metadata: CommitHash=${COMMIT_HASH}, BuildTime=${BUILD_TIME}"

mkdir -p "${DIST_DIR}"
DIST_ABS="$(cd "${DIST_DIR}" && pwd)"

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
  PLATFORM_KEY="windows/${TARGET_GOARCH}"

  if ! printf '%s\n' "${SUPPORTED_PLATFORMS}" | grep -qx "${PLATFORM_KEY}"; then
    log_warn "Skipping Windows.${ARCH_LABEL} (${PLATFORM_KEY}): unsupported by $(go version)."
    continue
  fi

  STAGE_DIR="${ROOT_DIR}/out/Windows/${ARCH_LABEL}"
  rm -rf "${STAGE_DIR}"
  mkdir -p "${STAGE_DIR}"

  log_info "Compiling Windows.${ARCH_LABEL} (${PLATFORM_KEY}${TARGET_GOARM:+/v${TARGET_GOARM}})..."
  if [[ -n "${TARGET_GOARM}" ]]; then
    CGO_ENABLED=0 GOOS=windows GOARCH="${TARGET_GOARCH}" GOARM="${TARGET_GOARM}" \
      go build -trimpath -ldflags "${LDFLAGS}" -o "${STAGE_DIR}/${BINARY_NAME}.exe" .
  else
    CGO_ENABLED=0 GOOS=windows GOARCH="${TARGET_GOARCH}" \
      go build -trimpath -ldflags "${LDFLAGS}" -o "${STAGE_DIR}/${BINARY_NAME}.exe" .
  fi

  if [[ -f "${ROOT_DIR}/config.example.json" ]]; then
    cp "${ROOT_DIR}/config.example.json" "${STAGE_DIR}/config.example.json"
  fi
  if [[ -d "${ROOT_DIR}/template" ]]; then
    cp -R "${ROOT_DIR}/template" "${STAGE_DIR}/template"
  fi

  ARCHIVE_NAME="${BINARY_NAME}${ARCHIVE_PREFIX}-Windows-${ARCH_LABEL}.zip"
  ARCHIVE_PATH="${DIST_ABS}/${ARCHIVE_NAME}"
  create_zip "${STAGE_DIR}" "${ARCHIVE_PATH}"
  BUILT_FILES+=("${ARCHIVE_NAME}")
  log_info "Packaged ${ARCHIVE_PATH}"
done

if [[ "${WRITE_CHECKSUMS}" == "1" && ${#BUILT_FILES[@]} -gt 0 ]]; then
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "${DIST_ABS}" && sha256sum "${BUILT_FILES[@]}" > SHA256SUMS-Windows.txt)
  elif command -v shasum >/dev/null 2>&1; then
    (cd "${DIST_ABS}" && shasum -a 256 "${BUILT_FILES[@]}" > SHA256SUMS-Windows.txt)
  fi
  log_info "Windows build complete. Artifacts in ${DIST_ABS}:"
  ls -lh "${DIST_ABS}"
fi
