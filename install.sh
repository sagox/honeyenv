#!/usr/bin/env sh
set -eu

REPO="sagox/honeyenv"
VERSION="${HONEYENV_VERSION:-v0.1.0}"
INSTALL_DIR="${HONEYENV_INSTALL_DIR:-$HOME/.local/bin}"

OS="$(uname -s)"
ARCH="$(uname -m)"
case "$OS-$ARCH" in
  Linux-x86_64) TARGET="x86_64-unknown-linux-gnu" ;;
  Linux-aarch64|Linux-arm64) TARGET="aarch64-unknown-linux-gnu" ;;
  Darwin-x86_64) TARGET="x86_64-apple-darwin" ;;
  Darwin-arm64) TARGET="aarch64-apple-darwin" ;;
  *) echo "Unsupported platform: $OS-$ARCH" >&2; exit 1 ;;
esac

ARCHIVE="honeyenv-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/sha256sums.txt" -o "${TMP}/sha256sums.txt"

(cd "$TMP" && grep " ${ARCHIVE}$" sha256sums.txt | sha256sum -c -)
mkdir -p "$INSTALL_DIR"
tar -xzf "${TMP}/${ARCHIVE}" -C "$TMP"
install -m 0755 "${TMP}/honeyenv" "${INSTALL_DIR}/honeyenv"
echo "Installed honeyenv ${VERSION} to ${INSTALL_DIR}/honeyenv"
