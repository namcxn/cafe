#!/usr/bin/env bash
# Downloads and verifies the cafe release binary and adds it to PATH.
# Env: CAFE_VERSION, RUNNER_OS, RUNNER_ARCH, RUNNER_TEMP, GITHUB_PATH
set -euo pipefail

case "$RUNNER_OS" in
  Linux) os=linux ;;
  macOS) os=darwin ;;
  *) echo "::error::unsupported runner OS: $RUNNER_OS"; exit 1 ;;
esac
case "$RUNNER_ARCH" in
  X64) arch=amd64 ;;
  ARM64) arch=arm64 ;;
  *) echo "::error::unsupported runner arch: $RUNNER_ARCH"; exit 1 ;;
esac

asset="cafe-${os}_${arch}"
if [ "$CAFE_VERSION" = "latest" ]; then
  base="https://github.com/namcxn/cafe/releases/latest/download"
else
  base="https://github.com/namcxn/cafe/releases/download/${CAFE_VERSION}"
fi

dir="$RUNNER_TEMP/cafe-bin"
mkdir -p "$dir"
cd "$dir"
curl -fsSLO "$base/$asset"
curl -fsSLO "$base/$asset.sha256sum.txt"
if command -v sha256sum >/dev/null; then
  sha256sum -c "$asset.sha256sum.txt"
else
  shasum -a 256 -c "$asset.sha256sum.txt"
fi
mv "$asset" cafe
chmod +x cafe
echo "$dir" >> "$GITHUB_PATH"
