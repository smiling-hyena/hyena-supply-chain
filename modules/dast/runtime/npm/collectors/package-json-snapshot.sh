#!/bin/bash
# Dumps every package.json under /app/node_modules (target package + its
# transitive deps) via sandbox/instrument/snapshot-package-json.js, read from
# *inside* the still-running container -- same reasoning as fs-diff.sh: files
# written under gVisor aren't visible to `docker diff`/`docker export`.
# `-e NODE_OPTIONS=` clears the image's instrumentation hook (sandbox/Dockerfile)
# for this one exec so the snapshot script's own fs/path requires don't show
# up as fabricated activity in code-exec.log.
# Usage: package-json-snapshot.sh <container-name> <out-file>
set -euo pipefail
docker exec -e NODE_OPTIONS= "$1" node /instrument/snapshot-package-json.js > "$2" 2>/dev/null || echo '[]' > "$2"
