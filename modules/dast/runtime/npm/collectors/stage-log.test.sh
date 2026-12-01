#!/bin/bash
# Plain-bash assertions for run_stage/run_stage_capture -- no framework, no
# docker. Run with: bash npm/collectors/stage-log.test.sh
set -euo pipefail
cd "$(dirname "$0")"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT
STAGE_LOG="$TMPDIR/stages.jsonl"
: > "$STAGE_LOG"
source ./stage-log.sh

FAILURES=0
assert_eq() {
  local desc="$1" got="$2" want="$3"
  if [ "$got" != "$want" ]; then
    echo "FAIL: $desc -- got [$got], want [$want]"
    FAILURES=$((FAILURES + 1))
  else
    echo "ok - $desc"
  fi
}

# 1. A stage that succeeds under `set -e` must not abort this script, and
#    must be recorded as succeeded.
set -e
run_stage "ok_stage" true
assert_eq "run_stage succeeded status" "$LAST_STAGE_STATUS" "succeeded"

# 2. A stage that FAILS must ALSO not abort this script (the whole point --
#    a failed install must not skip every collector after it).
run_stage "failing_stage" false
assert_eq "run_stage failed status" "$LAST_STAGE_STATUS" "failed"
echo "reached this line without aborting" >/dev/null

# 3. A stage that exits 124 (the `timeout`(1) convention) is classified as
#    "timeout", not a generic "failed" -- npm_adapter.py's PARTIAL/reason-code
#    mapping depends on this distinction.
run_stage "timeout_stage" bash -c 'exit 124'
assert_eq "run_stage timeout status" "$LAST_STAGE_STATUS" "timeout"

# 4. run_stage_capture must both preserve the wrapped command's stdout AND
#    record its status, even on failure.
run_stage_capture CAPTURED "capture_ok" bash -c 'echo hello-pid'
assert_eq "run_stage_capture value" "$CAPTURED" "hello-pid"
assert_eq "run_stage_capture status" "$LAST_STAGE_STATUS" "succeeded"

run_stage_capture CAPTURED2 "capture_fail" bash -c 'echo partial-output; exit 137'
assert_eq "run_stage_capture preserves stdout on failure" "$CAPTURED2" "partial-output"
assert_eq "run_stage_capture failure status" "$LAST_STAGE_STATUS" "timeout"

# 5. Every call appended exactly one JSON line, in order, each parseable.
LINE_COUNT="$(wc -l < "$STAGE_LOG" | tr -d ' ')"
assert_eq "stage log line count" "$LINE_COUNT" "5"
if python3 -c "import json" >/dev/null 2>&1; then
  python3 -c "
import json, sys
with open('$STAGE_LOG', encoding='utf-8') as f:
    lines = [json.loads(l) for l in f if l.strip()]
names = [l['stage'] for l in lines]
assert names == ['ok_stage', 'failing_stage', 'timeout_stage', 'capture_ok', 'capture_fail'], names
assert lines[1]['status'] == 'failed', lines[1]
assert lines[2]['status'] == 'timeout', lines[2]
assert all('started_at' in l and 'ended_at' in l for l in lines)
print('ok - stage log JSON structure')
" || FAILURES=$((FAILURES + 1))
fi

if [ "$FAILURES" -eq 0 ]; then
  echo "all stage-log.sh checks passed"
  exit 0
else
  echo "$FAILURES check(s) failed"
  exit 1
fi
