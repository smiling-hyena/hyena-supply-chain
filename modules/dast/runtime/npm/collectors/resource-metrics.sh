#!/bin/bash
# Polls `docker stats` (cgroup CPU/RAM/IO) for the target container at a fixed
# interval for the duration of the run, one JSON line per sample.
# Usage:
#   resource-metrics.sh start <container-name> <out-file>   -> prints poller pid
#   resource-metrics.sh stop  <pid>
#
# The poller ends itself. It used to loop on `while :` and only ever stop when
# run.sh's cleanup() called `stop`, which meant that any run whose shell died
# without running its EXIT trap left the poller behind forever, growing
# resource.json without bound. Two independent brakes now apply, so no single
# failure can produce that:
#
#   * the container going away (it was seen, then stops answering), which is
#     the normal end of a run and ends polling within a few seconds; and
#   * a wall-clock deadline, which covers every case where the container is
#     still there but nothing is coming back to stop us.
#
# The output is capped as well: a sample line is ~200 bytes twice a second, so
# a poller that outlives its run is also a disk-filler. Hitting the cap writes
# one final marker line and stops, so a truncated file is never mistaken for a
# complete recording.
set -uo pipefail
ACTION="$1"; shift

# Longer than any legitimate run (the lifecycle soft cap plus the post-install
# linger is minutes, not tens of minutes) and short enough that a leaked poller
# is gone well before anyone notices it.
MAX_SECONDS="${HYENA_DAST_METRICS_MAX_SECONDS:-1800}"
MAX_BYTES="${HYENA_DAST_METRICS_MAX_BYTES:-33554432}"
# The container is usually created but not started yet when polling begins, so
# an empty read cannot mean "gone" until at least one real sample has arrived.
# After that, this many consecutive empty reads (0.5s apart) end the poller.
GONE_READS="${HYENA_DAST_METRICS_GONE_READS:-20}"

case "$ACTION" in
  start)
    CONTAINER="$1" OUT="$2"
    # Redirect the subshell's own stdout/stderr away, not just append the data
    # file -- otherwise it keeps the caller's stdout pipe open in the
    # background forever, hanging any `$(...)` capture of this script's PID.
    ( DEADLINE=$(( $(date +%s) + MAX_SECONDS ))
      SEEN=0
      EMPTY=0
      while [ "$(date +%s)" -lt "$DEADLINE" ]; do
        STATS="$(docker stats --no-stream --format '{{json .}}' "$CONTAINER" 2>/dev/null)"
        if [ -n "$STATS" ]; then
          SEEN=1
          EMPTY=0
          printf '{"time":"%s","stats":%s}\n' "$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)" "$STATS" >> "$OUT"
          SIZE="$(stat -c %s "$OUT" 2>/dev/null || echo 0)"
          if [ "$SIZE" -ge "$MAX_BYTES" ]; then
            printf '{"time":"%s","poller":"stopped","reason":"output_cap_reached","bytes":%s}\n' \
              "$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)" "$SIZE" >> "$OUT"
            break
          fi
        elif [ "$SEEN" -eq 1 ]; then
          EMPTY=$(( EMPTY + 1 ))
          if [ "$EMPTY" -ge "$GONE_READS" ]; then
            printf '{"time":"%s","poller":"stopped","reason":"container_gone"}\n' \
              "$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)" >> "$OUT"
            break
          fi
        fi
        sleep 0.5
      done
      # Reaching the deadline is itself a finding: it means nothing stopped this
      # poller, so say so in the file rather than just ending.
      if [ "$(date +%s)" -ge "$DEADLINE" ]; then
        printf '{"time":"%s","poller":"stopped","reason":"deadline_reached","seconds":%s}\n' \
          "$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)" "$MAX_SECONDS" >> "$OUT"
      fi ) </dev/null >/dev/null 2>&1 &
    disown
    echo $!
    ;;
  stop)
    PID="$1"
    # Only the subshell is signalled, never the process group: this script runs
    # from a non-interactive shell with job control off, so the poller shares
    # run.sh's own process group and a group kill would take run.sh down with
    # it. A `sleep` or `docker stats` the poller was blocked in is orphaned by
    # this and exits on its own within a second.
    kill "$PID" 2>/dev/null || true
    sleep 0.2
    ;;
  *)
    echo "unknown action: $ACTION" >&2
    exit 1
    ;;
esac
