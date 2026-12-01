#!/bin/bash
# Manages sandbox/trace-collector, the custom replacement for the (removed)
# Falco gVisor plugin. Containers must run with `--runtime=runsc-trace` (registered by
# scripts/configure_runsc_trace.py with --pod-init-config=sandbox/session.json)
# to have their events sent here.
# Usage:
#   gvisor-trace.sh start <out-file>   -> prints collector pid
#   gvisor-trace.sh stop  <pid>
set -euo pipefail
ACTION="$1"; shift
REPO_BIN="$(cd "$(dirname "$0")/.." && pwd)/sandbox/trace-collector/trace-collector"
BIN="${GVISOR_TRACE_COLLECTOR_BIN:-$REPO_BIN}"
if [ ! -x "$BIN" ] && command -v dast-trace-collector >/dev/null 2>&1; then
  BIN="$(command -v dast-trace-collector)"
fi
SOCK="${GVISOR_TRACE_SOCKET:-/tmp/gvisor_events.sock}"
LOCK="${GVISOR_TRACE_LOCK:-/tmp/dast-gvisor-events.lock}"
RUNTIME="runsc-trace"
# Written by scripts/configure_runsc_trace.py: one "runtime socket lock" line per traced
# runtime this machine registered. More than one line means analyses can run side by
# side, each on its own runtime and socket. Absent or one line is the serial layout.
SLOT_TABLE="${GVISOR_TRACE_SLOT_TABLE:-/etc/hyena-dast/trace-slots}"

case "$ACTION" in
  start)
    OUT="$1"
    # pod-init-config has one fixed endpoint, shared by npm and PyPI. Keep the
    # lock fd open in the background collector so concurrent analyses cannot
    # remove each other's socket and silently mix or lose telemetry.
    # Opened read-only (flock works on any fd): an O_CREAT open of an existing
    # file owned by another user in sticky /tmp is refused under
    # fs.protected_regular -- exactly the npm-vs-PyPI different-account case
    # this lock exists for. Create it only when it is missing.
    SLOTS=()
    if [ -z "${GVISOR_TRACE_SOCKET:-}" ] && [ -r "$SLOT_TABLE" ]; then
      while read -r slot_runtime slot_sock slot_lock _; do
        [ -n "$slot_lock" ] && SLOTS+=("$slot_runtime $slot_sock $slot_lock")
      done < "$SLOT_TABLE"
    fi
    if [ "${#SLOTS[@]}" -le 1 ]; then
      if [ "${#SLOTS[@]}" -eq 1 ]; then
        read -r RUNTIME SOCK LOCK <<< "${SLOTS[0]}"
      fi
      [ -e "$LOCK" ] || : > "$LOCK" 2>/dev/null || true
      exec 9<"$LOCK"
      if ! flock -w "${GVISOR_TRACE_LOCK_TIMEOUT_S:-1200}" 9; then
        echo "timed out waiting for gvisor trace socket lock $LOCK" >&2
        exit 1
      fi
    else
      # Take the first free slot; wait, polling all of them, only when every slot is busy.
      # The lock fd stays open in the collector below, so the slot is held exactly as long
      # as this analysis's collector runs.
      deadline=$(( $(date +%s) + ${GVISOR_TRACE_LOCK_TIMEOUT_S:-1200} ))
      acquired=""
      while [ -z "$acquired" ]; do
        for slot in "${SLOTS[@]}"; do
          read -r RUNTIME SOCK LOCK <<< "$slot"
          [ -e "$LOCK" ] || : > "$LOCK" 2>/dev/null || true
          exec 9<"$LOCK" || continue
          if flock -n 9; then
            acquired=1
            break
          fi
          exec 9<&-
        done
        if [ -z "$acquired" ]; then
          if [ "$(date +%s)" -ge "$deadline" ]; then
            echo "timed out waiting for a free gvisor trace slot (${#SLOTS[@]} slots)" >&2
            exit 1
          fi
          sleep 0.5
        fi
      done
    fi
    # run.sh starts the container on the runtime whose socket this collector owns.
    if [ -n "${GVISOR_TRACE_RUNTIME_OUT:-}" ]; then
      printf '%s\n' "$RUNTIME" > "$GVISOR_TRACE_RUNTIME_OUT"
    fi
    # The socket path is fixed by the slot's session file (runsc's pod-init-config
    # points every container on that runtime at it), so runs on one slot cannot each
    # have their own.
    # A leftover socket owned by another user is therefore possible -- /tmp is
    # sticky, so `rm -f` on it fails, and under `set -e` that killed the whole
    # stage. One such leftover (from a single run started with sudo) failed every
    # DAST run afterwards, and the fail-closed gate then skipped execution for
    # all of them. Removal is best effort here; whether the collector is actually
    # up is decided below, by looking.
    if [ -e "$SOCK" ] && ! rm -f "$SOCK" 2>/dev/null; then
      sudo -n rm -f "$SOCK" 2>/dev/null || true
    fi
    if [ ! -x "$BIN" ]; then
      echo "gvisor trace collector binary missing or not executable: $BIN" >&2
      exit 1
    fi
    "$BIN" --endpoint "$SOCK" > "$OUT" 2>/dev/null &
    COLLECTOR_PID=$!
    disown
    for _ in $(seq 1 20); do [ -S "$SOCK" ] && break; sleep 0.1; done
    # Bound or not, said plainly. Returning success with no listening socket made
    # a run look observed when nothing was watching it.
    if [ ! -S "$SOCK" ]; then
      echo "gvisor trace collector did not bind $SOCK" >&2
      kill "$COLLECTOR_PID" 2>/dev/null || true
      exit 1
    fi
    if ! kill -0 "$COLLECTOR_PID" 2>/dev/null; then
      echo "gvisor trace collector exited immediately" >&2
      exit 1
    fi
    echo "$COLLECTOR_PID"
    ;;
  stop)
    PID="$1"
    kill "$PID" 2>/dev/null || true
    # SIGTERM stops accepting clients; the collector drains existing sockets to EOF.
    for _ in $(seq 1 60); do
      if ! kill -0 "$PID" 2>/dev/null; then exit 0; fi
      STATE="$(awk '{print $3}' "/proc/$PID/stat" 2>/dev/null || true)"
      if [ "$STATE" = Z ]; then exit 0; fi
      sleep 0.1
    done
    echo "gvisor trace collector did not finish draining" >&2
    exit 1
    ;;
  *)
    echo "unknown action: $ACTION" >&2
    exit 1
    ;;
esac
