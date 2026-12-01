#!/usr/bin/env bash
set -Eeuo pipefail

mkdir -p /var/lib/docker /var/run/docker
# npm and PyPI may run under different service users on a host deployment.
# The contents are irrelevant; both only need an fd they can flock.
install -m 0666 /dev/null /tmp/dast-gvisor-events.lock

cat >/etc/docker/daemon.json <<'JSON'
{
  "storage-driver": "vfs",
  "runtimes": {
    "runsc": {
      "path": "/usr/bin/runsc",
      "runtimeArgs": ["--ignore-cgroups"]
    },
    "runsc-trace": {
      "path": "/usr/bin/runsc",
      "runtimeArgs": [
        "--ignore-cgroups",
        "--pod-init-config=/opt/dast/npm/sandbox/session.json"
      ]
    }
  }
}
JSON

# Use the same transition policy as both host setup scripts.
python3 /opt/dast/scripts/configure_runsc_trace.py --session /opt/dast/npm/sandbox/session.json

echo "[runner] starting nested Docker daemon..."
dockerd --config-file=/etc/docker/daemon.json \
  --host=unix:///var/run/docker.sock \
  >/var/log/dockerd.log 2>&1 &
DOCKERD_PID=$!
trap 'kill "$DOCKERD_PID" 2>/dev/null || true' EXIT

for _ in $(seq 1 60); do
  if docker info >/dev/null 2>&1; then break; fi
  if ! kill -0 "$DOCKERD_PID" 2>/dev/null; then
    cat /var/log/dockerd.log >&2
    exit 1
  fi
  sleep 1
done
docker info >/dev/null 2>&1 || { cat /var/log/dockerd.log >&2; exit 1; }

echo "[runner] verifying gVisor..."
docker run --rm --runtime=runsc alpine:3.20 sh -c 'echo gVisor sandbox ready'
docker info --format 'runtimes={{json .Runtimes}}'

echo "[runner] starting integrated dashboard..."
cd /opt/dast
exec python3 -m uvicorn dashboard.main:app --host 0.0.0.0 --port 8000
