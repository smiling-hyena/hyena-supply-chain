#!/bin/bash
# Starts an already-created container and captures npm lifecycle stdout/stderr
# (postinstall included, thanks to --foreground-scripts in sandbox/entrypoint.sh).
# Returns once the entrypoint signals the install is done (/tmp/.dast-done),
# while the container is still alive -- it lingers so the caller can `docker
# exec` a filesystem diff before tearing it down (see collectors/fs-diff.sh).
# Usage: package-log.sh <container-name> <out-file>
# Prints the background `docker logs -f` PID on stdout; caller should wait/kill it.
#
# Two bounds on the wait for /tmp/.dast-done (see sandbox/entrypoint.sh):
#
#  - LIFECYCLE_SOFT_CAP_S: once the lifecycle has run this long without
#    signalling done, stop waiting and let run.sh proceed to teardown+analysis
#    on whatever was already observed. A malicious lifecycle that never returns
#    -- a beacon loop, a miner, a `while true` -- is fully characterised in its
#    first seconds (execve/connect/dns are all captured immediately), so the
#    remaining minutes are pure waste. Such runs
#    could burn minutes only to be hard-killed by the executor's outer `timeout`,
#    which discarded their evidence entirely (no summary.json -> FAILED). We drop
#    a `.lifecycle-timeout` sentinel so run.sh records exit-code `lifecycle_timeout`,
#    which the adapter maps to a PARTIAL bundle that KEEPS the observations.
#  - INSTALL_TIMEOUT_S: absolute backstop, only relevant if the soft cap is
#    raised above it. Hitting it still aborts hard (exit 1).
#
# The soft cap must stay below the executor's outer timeout minus the time the
# rest of run.sh needs (require-probe, fs-diff, analyze) -- ~30s is plenty.
# Raise LIFECYCLE_SOFT_CAP_S for a VM where genuine native-addon builds
# (node-gyp) legitimately run longer; such a run is then reported PARTIAL with
# an honest "did not finish" note rather than being cut off mid-install unseen.
set -uo pipefail
CONTAINER="$1" OUT="$2"
LIFECYCLE_SOFT_CAP_S="${LIFECYCLE_SOFT_CAP_S:-90}"
INSTALL_TIMEOUT_S="${INSTALL_TIMEOUT_S:-900}"
HARD_CAP_S=$((LIFECYCLE_SOFT_CAP_S > INSTALL_TIMEOUT_S ? LIFECYCLE_SOFT_CAP_S : INSTALL_TIMEOUT_S))

if ! docker start "$CONTAINER" >/dev/null; then
  echo "package-log.sh: docker start $CONTAINER failed" >&2
  exit 1
fi
docker logs -f "$CONTAINER" > "$OUT" 2>&1 &
echo $!

for i in $(seq 1 $((HARD_CAP_S * 5))); do
  docker exec "$CONTAINER" test -f /tmp/.dast-done 2>/dev/null && exit 0
  if [ "$i" -ge $((LIFECYCLE_SOFT_CAP_S * 5)) ]; then
    echo "package-log.sh: lifecycle still running after ${LIFECYCLE_SOFT_CAP_S}s soft cap;" \
         "collecting what was observed and proceeding" >&2
    touch "$(dirname "$OUT")/.lifecycle-timeout"
    exit 0
  fi
  sleep 0.2
done
echo "package-log.sh: timed out after ${HARD_CAP_S}s waiting for install to finish" >&2
exit 1
