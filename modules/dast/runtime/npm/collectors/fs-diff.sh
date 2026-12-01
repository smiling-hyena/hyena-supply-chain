#!/bin/bash
# Lists files created/modified since the container started, read from *inside*
# the still-running container via `docker exec` -- `docker diff`/`docker export`
# don't see anything under gVisor (see sandbox/entrypoint.sh for why), but a
# find from inside the sandbox sees its own filesystem view correctly under
# both runc and runsc.
# Usage: fs-diff.sh <container-name> <out-file>
set -euo pipefail
# /tmp/.dast-* (start/done/exit-code markers, plus the Node instrumentation's
# env-access.log/code-exec.log -- see sandbox/instrument/hook.cjs) are our own
# collection scaffolding, not something the target package created.
#
# The container runs as a non-root user against a mostly-read-only root fs
# (see sandbox/Dockerfile, run.sh's docker create) -- `find /` now hits
# "Permission denied" on most root-owned system paths it can't even read,
# which is expected noise, not something worth keeping in fs-diff.log.
#
# No -xdev: /app, /tmp, and /home/dev are now separate tmpfs mounts (same
# docker create), not plain directories inside one root filesystem -- -xdev
# would stop `find` right at each mount point instead of descending into it,
# which silently turned this into a near-empty diff. /proc/sys/dev are
# excluded by path instead, same as /tmp/.dast-* already was.
docker exec "$1" find / -newer /tmp/.dast-start \
  -not -path '/proc/*' -not -path '/sys/*' -not -path '/dev/*' -not -path '/tmp/.dast-*' \
  > "$2" 2>/dev/null || true
