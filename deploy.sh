#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

echo "[1/3] Build binary (host)..."
CGO_ENABLED=0 go build -o ale-tunnel ./cmd/ale-tunnel

echo "[2/3] Build & restart container..."
docker compose up -d --build

echo "[3/3] Cleanup dangling docker images/cache..."
docker image prune -f >/dev/null || true
docker builder prune -f >/dev/null || true

echo "Done."
