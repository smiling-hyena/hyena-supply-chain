#!/bin/bash
# Builds (if needed) and runs the signal extractor against one run's raw
# logs -- writes logs/<run-id>/signals/*.json + events.jsonl. run.sh calls
# this automatically at the end of every run, but it's also meant to be
# re-run standalone while iterating on extraction logic, without re-running
# the (slow) sandboxed npm install itself.
# Usage: analyze.sh <run-log-dir>   (e.g. analyze.sh logs/20260822-101500-1234)
set -euo pipefail
cd "$(dirname "$0")"

LOGDIR="${1:?usage: analyze.sh <run-log-dir>}"

BIN="analysis/extractor/extractor"
if [ ! -x "$BIN" ] || [ -n "$(find analysis/extractor -name '*.go' -newer "$BIN" 2>/dev/null)" ]; then
  echo "[*] building extractor..."
  GO_BIN="$(command -v go || true)"
  if [ -z "$GO_BIN" ] && [ -x /usr/local/go/bin/go ]; then
    GO_BIN=/usr/local/go/bin/go
  fi
  if [ -z "$GO_BIN" ]; then
    echo "analyze.sh: Go toolchain unavailable" >&2
    exit 1
  fi
  (cd analysis/extractor && "$GO_BIN" build -o extractor .)
fi

exec "$BIN" "$LOGDIR"
