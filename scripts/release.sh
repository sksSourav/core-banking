#!/bin/sh
# Builds both programs for all systems into dist/.
set -e
cd "$(dirname "$0")/.."
rm -rf dist && mkdir dist
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
  os=${target%/*} arch=${target#*/}
  name="corebank-$os-$arch"
  mkdir "dist/$name"
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags="-s -w" -o "dist/$name/" ./cmd/corebank ./cmd/corebank-customers
  cp README.md LICENSE "dist/$name/"
  if [ "$os" = windows ]; then (cd dist && zip -qr "$name.zip" "$name"); else tar -C dist -czf "dist/$name.tar.gz" "$name"; fi
  rm -r "dist/$name"
done
(cd dist && sha256sum -- * > SHA256SUMS.txt)
