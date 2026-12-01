#!/usr/bin/env bash
# Run only on a disposable dedicated Linux analysis VM with Docker, runsc and Go.
# The test exports a cached Python image into a temporary OCI rootfs and executes
# synthetic code through the same direct host runsc path used by GCP.
set -euo pipefail

if [ -f /.dockerenv ]; then
  echo 'run on a dedicated Linux VM, not inside a container' >&2
  exit 1
fi
if [ "${EUID}" -ne 0 ]; then
  echo 'run as root on a disposable dedicated Linux VM' >&2
  exit 1
fi
for command in docker runsc go python3 tar; do
  command -v "$command" >/dev/null || { echo "missing command: $command" >&2; exit 1; }
done

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="$(mktemp -d)"
IMAGE="${DAST_GVISOR_TEST_IMAGE:-python:3.12-slim}"
TEMP_CONTAINER=''
TRACE_PID=''

cleanup() {
  [ -z "$TRACE_PID" ] || kill "$TRACE_PID" 2>/dev/null || true
  [ -z "$TEMP_CONTAINER" ] || docker rm "$TEMP_CONTAINER" >/dev/null 2>&1 || true
  if mountpoint -q "$WORK/state/null-netns" 2>/dev/null; then
    umount "$WORK/state/null-netns"
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

docker image inspect "$IMAGE" >/dev/null 2>&1 || {
  echo "cached test image is missing: $IMAGE" >&2
  exit 1
}
mkdir -p "$WORK/logs" "$WORK/artifacts" "$WORK/bundle" "$WORK/rootfs" \
  "$WORK/collector" "$WORK/extractor"
TEMP_CONTAINER="$(docker create "$IMAGE")"
docker export "$TEMP_CONTAINER" | tar -C "$WORK/rootfs" -xf -
docker rm "$TEMP_CONTAINER" >/dev/null
TEMP_CONTAINER=''

cp -r "$REPO/npm/sandbox/trace-collector/"* "$WORK/collector/"
find "$REPO/npm/analysis/extractor" -maxdepth 1 -type f \
  \( -name '*.go' -o -name go.mod -o -name go.sum \) \
  ! -name '*.sync-conflict-*' -exec cp {} "$WORK/extractor/" \;
(cd "$WORK/collector" && go build -o "$WORK/trace-collector" .)
(cd "$WORK/extractor" && go build -o "$WORK/extract" .)

CID="$(printf 'a%.0s' {1..64})"
export WORK REPO CID
python3 - <<'PY'
import json
import os
from datetime import datetime, timezone
from pathlib import Path

w = Path(os.environ["WORK"])
session = json.loads((Path(os.environ["REPO"]) / "npm/sandbox/session.json").read_text())
session["trace_session"]["sinks"][0]["config"]["endpoint"] = str(w / "events.sock")
(w / "session.json").write_text(json.dumps(session))
(w / "artifacts/stages.jsonl").write_text(
    json.dumps({"stage": "install", "started_at": datetime.now(timezone.utc).isoformat()}) + "\n"
)
(w / "artifacts/container-id.txt").write_text(os.environ["CID"])
PY

(cd "$WORK/bundle" && runsc spec)
python3 - <<'PY'
import json
import os
from pathlib import Path

w = Path(os.environ["WORK"])
p = w / "bundle/config.json"
spec = json.loads(p.read_text())
spec["root"] = {"path": str(w / "rootfs"), "readonly": False}
spec["process"]["terminal"] = False
spec["process"]["cwd"] = "/tmp"
spec["process"]["args"] = ["/usr/local/bin/python3", "-c", """
import os, time, ctypes, subprocess
p='/tmp/dast-b001-probe'
with open(p,'w') as f: f.write('probe')
os.chmod(p,0o755)
with open(p) as f: os.fchmod(f.fileno(),0o600)
subprocess.run(['/bin/true'])
class TS(ctypes.Structure): _fields_=[('sec',ctypes.c_long),('nsec',ctypes.c_long)]
relative=TS(2,100000000)
ctypes.CDLL(None).nanosleep(ctypes.byref(relative),None)
deadline=time.monotonic()+0.02
ts=TS(int(deadline),int((deadline%1)*1e9))
ctypes.CDLL(None).clock_nanosleep(1,1,ctypes.byref(ts),None)
if os.fork()==0:
    forever=TS(90,0)
    ctypes.CDLL(None).nanosleep(ctypes.byref(forever),None)
    os._exit(0)
time.sleep(1)
"""]
spec["linux"]["resources"] = {
    "memory": {"limit": 268435456},
    "pids": {"limit": 64},
    "cpu": {"quota": 100000, "period": 100000},
}
p.write_text(json.dumps(spec))
PY

"$WORK/trace-collector" --endpoint "$WORK/events.sock" > "$WORK/artifacts/gvisor-trace.json" &
TRACE_PID=$!
for _ in $(seq 1 50); do [ ! -S "$WORK/events.sock" ] || break; sleep 0.1; done
python3 "$REPO/npm/collectors/gvisor-strace.py" mark "$WORK/artifacts" --source "$WORK/logs"

STRACE_ARGS=()
if [ "${STRACE_MODE:-supplemental}" = supplemental ]; then
  STRACE_ARGS+=(--strace-syscalls=nanosleep,clock_nanosleep,chmod,fchmod,fchmodat)
fi
runsc --root="$WORK/state" --network=none --debug --strace "${STRACE_ARGS[@]}" \
  --debug-log="$WORK/logs/" --debug-log-format=text \
  --pod-init-config="$WORK/session.json" run --bundle="$WORK/bundle" "$CID"

kill "$TRACE_PID"
wait "$TRACE_PID"
TRACE_PID=''
python3 "$REPO/npm/collectors/gvisor-strace.py" collect "$WORK/artifacts" \
  --source "$WORK/logs" --container-id "$CID"
"$WORK/extract" "$WORK/artifacts"

python3 - <<'PY'
import json
import os
from pathlib import Path

signals = Path(os.environ["WORK"]) / "artifacts/signals"
summary = json.loads((signals / "summary.json").read_text())
if not summary["observability_ok"]:
    print(summary.get("strace_status"), summary.get("observability_failures"))
assert summary["observability_ok"], summary
status = summary["strace_status"]
assert status["collected"] and status["available"] and status["records"] > 0
assert not status.get("error"), status
filesystem = json.loads((signals / "filesystem_signals.json").read_text())
evasion = json.loads((signals / "evasion_signals.json").read_text())
assert len(filesystem["chmod_attempts"]) >= 2, filesystem
assert any(event["succeeded"] for event in filesystem["chmod_results"]), filesystem
assert any(event.get("requested_seconds", 0) >= 2 for event in evasion["sleep_requests"])
assert any(event["absolute"] and "requested_seconds" not in event for event in evasion["sleep_requests"])
assert all(event["stage"] == "install" for event in evasion["sleep_requests"])
assert len(evasion["long_sleep_requests"]) == 1, evasion["long_sleep_requests"]
assert evasion["long_sleep_requests"][0]["requested_seconds"] >= 60
assert any(event.get("elapsed_seconds", 0) >= 2 for event in evasion["sleep_completions"])
assert all(event["kind"] != "long_sleep_request" for event in evasion["sleep_completions"])
events = [json.loads(line) for line in (signals / "events.jsonl").read_text().splitlines()]
assert any(event["source"] == "process" and event["stage"] == "install" for event in events)
print("direct Linux runsc stream, supplemental logs, stage labels and signals passed")
PY
