#!/usr/bin/env bash
# End-to-end demo against the fictitious projects in examples/. No network, nothing is executed.
set -euo pipefail
cd "$(dirname "$0")/.."
BIN=./bin/vite-host-check
[ -x "$BIN" ] || go build -o bin/ ./cmd/...

echo "== affected ranges"
"$BIN" -ranges

echo
echo "== fictitious monorepo (vite 8.3.6, --host in a script and a devcontainer)"
set +e
"$BIN" -ci examples/monorepo | tee /tmp/vite-host-check-demo.txt
code=${PIPESTATUS[0]}
set -e
[ "$code" -eq 2 ] || { echo "expected exit 2, got $code"; exit 1; }
grep -q "exposed-vulnerable.*vite 8.3.6 (fixed in 8.3.7)" /tmp/vite-host-check-demo.txt

echo
echo "== patched project (vite 8.4.4, host: true): exposure reported, exit 0"
"$BIN" -ci examples/patched | tee /tmp/vite-host-check-demo2.txt
grep -q "^exposed .*vite.config.ts:4" /tmp/vite-host-check-demo2.txt
echo
echo "demo OK"
