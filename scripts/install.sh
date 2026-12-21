#!/usr/bin/env bash
set -euo pipefail

# Zero-compile, SHA-256 checksum-verified installer for secret-git (Linux & macOS).
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/vincentbockaert/secret-git/main/scripts/install.sh | bash
# Optional env vars:
#   SECRET_GIT_VERSION=v0.1.0        Install a specific release tag (default: latest)
#   SECRET_GIT_INSTALL_DIR=~/.local/bin  Destination directory

REPO="vincentbockaert/secret-git"
INSTALL_DIR="${SECRET_GIT_INSTALL_DIR:-${HOME}/.local/bin}"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}" in
  Linux)
    case "${ARCH}" in
      x86_64|amd64) ASSET="secret-git-x86_64-unknown-linux-musl.tar.gz" ;;
      aarch64|arm64) ASSET="secret-git-aarch64-unknown-linux-musl.tar.gz" ;;
      *) echo "ERROR: Unsupported Linux architecture: ${ARCH}" >&2; exit 1 ;;
    esac
    ;;
  Darwin)
    ASSET="secret-git-universal-apple-darwin.tar.gz"
    ;;
  *)
    echo "ERROR: Unsupported OS: ${OS}. On Windows, use scripts/install.ps1." >&2
    exit 1
    ;;
esac

if [[ -n "${SECRET_GIT_VERSION:-}" ]]; then
  TAG="${SECRET_GIT_VERSION}"
else
  TAG="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1)"
  if [[ -z "${TAG}" ]]; then
    echo "ERROR: Could not resolve latest release tag from GitHub." >&2
    exit 1
  fi
fi

BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "Downloading secret-git ${TAG} (${ASSET})..."
curl -fsSLo "${TMP_DIR}/${ASSET}" "${BASE_URL}/${ASSET}"
curl -fsSLo "${TMP_DIR}/SHA256SUMS.txt" "${BASE_URL}/SHA256SUMS.txt"

EXPECTED_SHA="$(awk -v f="${ASSET}" '$2 == f || $2 == "*" f { print $1; exit }' "${TMP_DIR}/SHA256SUMS.txt")"
if [[ -z "${EXPECTED_SHA}" ]]; then
  echo "ERROR: Checksum for ${ASSET} not found in SHA256SUMS.txt" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
else
  echo "ERROR: Neither sha256sum nor shasum is installed; refusing unverified install." >&2
  exit 1
fi

if [[ "${ACTUAL_SHA}" != "${EXPECTED_SHA}" ]]; then
  echo "ERROR: SHA-256 mismatch for ${ASSET}!" >&2
  echo "  expected: ${EXPECTED_SHA}" >&2
  echo "  actual  : ${ACTUAL_SHA}" >&2
  exit 1
fi

echo "SHA-256 verified (${ACTUAL_SHA})."
tar -xzf "${TMP_DIR}/${ASSET}" -C "${TMP_DIR}"
mkdir -p "${INSTALL_DIR}"
install -m 0755 "${TMP_DIR}/secret-git" "${INSTALL_DIR}/secret-git"

echo "Installed secret-git to ${INSTALL_DIR}/secret-git"
if [[ ":${PATH}:" != *":${INSTALL_DIR}:"* ]]; then
  echo "Add ${INSTALL_DIR} to your PATH:"
  echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
fi
"${INSTALL_DIR}/secret-git" --version
