#!/bin/sh
# Grimsel unified CLI bootstrapper.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/liusmycroft/grimsel/master/deploy/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/liusmycroft/grimsel/master/deploy/install.sh | sh -s -- openhands
#   curl -fsSL https://raw.githubusercontent.com/liusmycroft/grimsel/master/deploy/install.sh | sh -s -- paseo
#
# Environment overrides:
#   GRIMSEL_VERSION          Release version/tag (default: latest)
#   GRIMSEL_BIN_DIR          Install directory (default: $HOME/.local/bin)
#   GRIMSEL_RELEASE_BASE_URL Base releases URL (default: https://github.com/liusmycroft/grimsel/releases)
#   GRIMSEL_SKIP_CHECKSUM    Set to 1 only for local unsigned testing (default: 0)

set -eu

REPO_RELEASES="${GRIMSEL_RELEASE_BASE_URL:-https://github.com/liusmycroft/grimsel/releases}"
VERSION="${GRIMSEL_VERSION:-latest}"
BIN_DIR="${GRIMSEL_BIN_DIR:-${HOME}/.local/bin}"
SKIP_CHECKSUM="${GRIMSEL_SKIP_CHECKSUM:-0}"

log() {
    printf '[grimsel] %s\n' "$*" >&2
}

die() {
    printf '[grimsel] error: %s\n' "$*" >&2
    exit 1
}

detect_os() {
    os="$(uname -s 2>/dev/null || printf 'unknown')"
    case "${os}" in
        Linux)  printf 'linux' ;;
        Darwin) printf 'darwin' ;;
        *)      die "unsupported operating system: ${os}" ;;
    esac
}

detect_arch() {
    arch="$(uname -m 2>/dev/null || printf 'unknown')"
    case "${arch}" in
        x86_64|amd64)   printf 'x86_64' ;;
        aarch64|arm64)  printf 'aarch64' ;;
        *)              die "unsupported CPU architecture: ${arch}" ;;
    esac
}

download_file() {
    url="$1"
    dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-delay 1 "${url}" -o "${dest}"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "${dest}" "${url}"
    else
        die "neither curl nor wget is installed; install curl and retry"
    fi
}

compute_sha256() {
    file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "${file}" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "${file}" | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "${file}" | awk '{print $NF}'
    else
        die "no SHA-256 verification tool found (install sha256sum, shasum, or openssl)"
    fi
}

verify_checksum() {
    archive_path="$1"
    archive_name="$2"
    sums_path="$3"

    expected="$(awk -v name="${archive_name}" '
        {
            f = $2
            sub(/^\*/, "", f)
            sub(/^.*\//, "", f)
            if (f == name) {
                print tolower($1)
                exit 0
            }
        }
    ' "${sums_path}")"

    if [ -z "${expected}" ]; then
        die "checksum entry for ${archive_name} not found in SHA256SUMS.txt"
    fi

    actual="$(compute_sha256 "${archive_path}" | tr '[:upper:]' '[:lower:]')"
    if [ "${actual}" != "${expected}" ]; then
        die "SHA-256 mismatch for ${archive_name}: expected ${expected}, got ${actual}"
    fi
    log "Verified SHA-256 checksum for ${archive_name}"
}

OS="$(detect_os)"
ARCH="$(detect_arch)"
ARCHIVE_NAME="grimsel-${OS}-${ARCH}.tar.gz"

if [ "${VERSION}" = "latest" ]; then
    DOWNLOAD_PREFIX="${REPO_RELEASES}/latest/download"
else
    case "${VERSION}" in
        v*) TAG="${VERSION}" ;;
        *)  TAG="v${VERSION}" ;;
    esac
    DOWNLOAD_PREFIX="${REPO_RELEASES}/download/${TAG}"
fi

ARCHIVE_URL="${DOWNLOAD_PREFIX}/${ARCHIVE_NAME}"
SUMS_URL="${DOWNLOAD_PREFIX}/SHA256SUMS.txt"

TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t grimsel-install)"
cleanup() {
    rm -rf "${TMP_DIR}"
}
trap cleanup EXIT HUP INT TERM

ARCHIVE_PATH="${TMP_DIR}/${ARCHIVE_NAME}"
SUMS_PATH="${TMP_DIR}/SHA256SUMS.txt"

log "Downloading ${ARCHIVE_NAME} (${OS}/${ARCH})..."
download_file "${ARCHIVE_URL}" "${ARCHIVE_PATH}"

if [ "${SKIP_CHECKSUM}" != "1" ]; then
    log "Downloading SHA256SUMS.txt..."
    download_file "${SUMS_URL}" "${SUMS_PATH}"
    verify_checksum "${ARCHIVE_PATH}" "${ARCHIVE_NAME}" "${SUMS_PATH}"
else
    log "Warning: skipping SHA-256 verification because GRIMSEL_SKIP_CHECKSUM=1"
fi

EXTRACT_DIR="${TMP_DIR}/extract"
mkdir -p "${EXTRACT_DIR}"
tar -xzf "${ARCHIVE_PATH}" -C "${EXTRACT_DIR}"

BIN_SRC=""
if [ -f "${EXTRACT_DIR}/grimsel" ]; then
    BIN_SRC="${EXTRACT_DIR}/grimsel"
else
    BIN_SRC="$(find "${EXTRACT_DIR}" -maxdepth 3 -type f -name 'grimsel' | head -n 1 || true)"
fi

if [ -z "${BIN_SRC}" ] || [ ! -f "${BIN_SRC}" ]; then
    die "downloaded archive ${ARCHIVE_NAME} did not contain a grimsel binary"
fi

mkdir -p "${BIN_DIR}"
TARGET_PATH="${BIN_DIR}/grimsel"
STAGED_PATH="${BIN_DIR}/.grimsel.tmp.$$"
cp "${BIN_SRC}" "${STAGED_PATH}"
chmod 0755 "${STAGED_PATH}"
mv -f "${STAGED_PATH}" "${TARGET_PATH}"

log "Installed grimsel to ${TARGET_PATH}"

case ":${PATH:-}:" in
    *":${BIN_DIR}:"*) ;;
    *)
        log "Add ${BIN_DIR} to your PATH:"
        log "  export PATH=\"${BIN_DIR}:\$PATH\""
        ;;
esac

if [ "$#" -gt 0 ]; then
    log "Running: grimsel $*"
    exec "${TARGET_PATH}" "$@"
fi
