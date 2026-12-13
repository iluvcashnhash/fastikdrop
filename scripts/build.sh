#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
FASTIKDROP_GO="${FASTIKDROP_GO:-go}"
for target in windows macos; do
  goos="$target"
  [[ "$target" != macos ]] || goos=darwin
  for arch in x64 arm64; do
    goarch="$arch"
    [[ "$arch" != x64 ]] || goarch=amd64
    filename=FastikDrop
    [[ "$target" != windows ]] || filename=FastikDrop.exe
    mkdir -p "build/$target-$arch"
    CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" "$FASTIKDROP_GO" build -mod=vendor -trimpath -ldflags='-s -w' -o "build/$target-$arch/$filename" .
    if [[ "$target" == macos ]]; then
      CGO_ENABLED=0 GOOS=darwin GOARCH="$goarch" "$FASTIKDROP_GO" build -mod=vendor -trimpath -ldflags='-s -w' -o "build/$target-$arch/FastikDrop-launcher" ./cmd/launcher
    fi
  done
done
python3 scripts/package.py
