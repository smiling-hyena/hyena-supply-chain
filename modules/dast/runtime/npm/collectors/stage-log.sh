#!/bin/bash
# Sourced (not executed) by run.sh: `run_stage`/`run_stage_capture` wrap one
# pipeline step each, recording its start/end time, exit code, and a status
# derived from that exit code into $STAGE_LOG -- and, critically, never
# re-raising under `set -e`. A failed/timed-out *stage* must not abort run.sh
# itself, or every collector after the first failure (fs-diff, require-probe,
# static-scan, DNS/netsim collection, signal extraction) silently never runs
# and all the evidence they'd have captured is lost, even though the
# container/sidecars producing it are often still alive (this replaces the
# old behavior where package-log.sh's own INSTALL_TIMEOUT_S made run.sh exit
# right there via `set -e`, before any of that ran).
#
# Requires $STAGE_LOG to already be set (and its parent directory to exist)
# before either function is called. Sets $LAST_STAGE_STATUS as a side effect
# for callers that need to react (e.g. required observability collectors).
#
# Usage:
#   run_stage <stage-name> <cmd...>
#   run_stage_capture <out-var> <stage-name> <cmd...>   # captures cmd's stdout into $out-var

_stage_log_entry() {
  local name="$1" rc="$2" start="$3" end="$4" status
  case "$rc" in
    0) status="succeeded" ;;
    124|137) status="timeout" ;;
    *) status="failed" ;;
  esac
  printf '{"stage":"%s","status":"%s","exit_code":%s,"started_at":"%s","ended_at":"%s"}\n' \
    "$name" "$status" "$rc" "$start" "$end" >> "$STAGE_LOG"
  LAST_STAGE_STATUS="$status"
}

run_stage() {
  local name="$1"; shift
  local start end rc
  start="$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)"
  set +e
  "$@"
  rc=$?
  set -e
  end="$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)"
  _stage_log_entry "$name" "$rc" "$start" "$end"
  return 0
}

run_stage_capture() {
  local __outvar="$1" name="$2"; shift 2
  local start end rc out
  start="$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)"
  set +e
  out="$("$@")"
  rc=$?
  set -e
  end="$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)"
  _stage_log_entry "$name" "$rc" "$start" "$end"
  printf -v "$__outvar" '%s' "$out"
  return 0
}
