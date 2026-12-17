#!/usr/bin/env bash
# Release builder for DN42-AutoPeer (Linux x86-64): builds the Vue3 frontend,
# moves dist into web/dist, injects BuildTime and CommitHash via ldflags,
# and outputs the compiled Linux amd64 server bundle to out/Linux/x86_64.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FRONTEND_DIR="${ROOT_DIR}/frontend"
WEB_DIST_DIR="${ROOT_DIR}/web/dist"
OUT_DIR="${ROOT_DIR}/out/Linux/x86_64"
BINARY_NAME="dn42-autopeer"
OUT_BINARY="${OUT_DIR}/${BINARY_NAME}"

log_info() {
  printf '[%s] [INFO] %s\n' "$(date -u +"%Y-%m-%d %H:%M:%S UTC")" "$1"
}

log_error() {
  printf '[%s] [ERROR] %s\n' "$(date -u +"%Y-%m-%d %H:%M:%S UTC")" "$1" >&2
}

trap 'log_error "Linux x86-64 build aborted unexpectedly at line $LINENO."' ERR

cd "${ROOT_DIR}"

if [[ ! -d "${FRONTEND_DIR}" ]]; then
  log_error "Frontend directory not found: ${FRONTEND_DIR}"
  exit 1
fi

if [[ ! -d "${FRONTEND_DIR}/node_modules" ]]; then
  log_info "frontend/node_modules not found; installing frontend dependencies..."
  npm install --prefix "${FRONTEND_DIR}"
  log_info "Frontend dependencies installed."
fi

log_info "Building Vue3 frontend in ${FRONTEND_DIR}..."
npm run build --prefix "${FRONTEND_DIR}"

if [[ ! -d "${FRONTEND_DIR}/dist" ]]; then
  log_error "Frontend build finished but ${FRONTEND_DIR}/dist was not produced."
  exit 1
fi

log_info "Moving built frontend bundle to ${WEB_DIST_DIR}..."
rm -rf "${WEB_DIST_DIR}"
mv "${FRONTEND_DIR}/dist" "${WEB_DIST_DIR}"
log_info "Frontend bundle staged at ${WEB_DIST_DIR}."

COMMIT_HASH="$(git -C "${ROOT_DIR}" rev-parse --short HEAD 2>/dev/null || echo "unknown")"
BUILD_TIME="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
LDFLAGS="-s -w -X main.BuildTime=${BUILD_TIME} -X main.CommitHash=${COMMIT_HASH}"

log_info "Resolved build metadata: CommitHash=${COMMIT_HASH}, BuildTime=${BUILD_TIME}"
log_info "Preparing output directory: ${OUT_DIR}"
mkdir -p "${OUT_DIR}"

log_info "Compiling Linux x86-64 Go binary -> ${OUT_BINARY}..."
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "${LDFLAGS}" -o "${OUT_BINARY}" .

if [[ -f "${ROOT_DIR}/config.example.json" ]]; then
  cp "${ROOT_DIR}/config.example.json" "${OUT_DIR}/config.example.json"
fi

if [[ -d "${ROOT_DIR}/template" ]]; then
  rm -rf "${OUT_DIR}/template"
  cp -R "${ROOT_DIR}/template" "${OUT_DIR}/template"
fi

log_info "Build succeeded. Artifacts in ${OUT_DIR}:"
ls -lh "${OUT_DIR}"
