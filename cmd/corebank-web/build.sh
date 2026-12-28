#!/bin/sh
# Builds the files of the browser demo into a folder: corebank.wasm.gz, wasm_exec.js and worker.js.
#   cmd/corebank-web/build.sh ../hello-apps/Hello-Core-Banking
set -e
out=$(cd "$1" && pwd)
cd "$(dirname "$0")/../.."
GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o "$out/corebank.wasm" ./cmd/corebank-web
gzip -9 -n -f "$out/corebank.wasm"
rm -f "$out/wasm_exec.js"
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" cmd/corebank-web/worker.js "$out/"
chmod 644 "$out/wasm_exec.js"
