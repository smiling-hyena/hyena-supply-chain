#!/bin/bash
# Runs sandbox/instrument/static-scan.js (entropy + suspicious-API regex scan
# over every JS-like file under node_modules) inside the still-running
# container -- same reasoning as fs-diff.sh/package-json-snapshot.sh: files
# written under gVisor are only visible via `docker exec`, not `docker diff`.
# `-e NODE_OPTIONS=` clears the instrumentation hook (sandbox/Dockerfile) for
# this one exec so the scanner's own requires don't pollute code-exec.log.
# Usage: static-scan.sh <container-name> <out-file>
set -euo pipefail
docker exec -e NODE_OPTIONS= "$1" node /instrument/static-scan.js > "$2" 2>/dev/null || echo '{"scanned_files":0,"files":[]}' > "$2"
