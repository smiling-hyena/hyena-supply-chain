#!/bin/bash
# Empirically verifies that Docker's --pids-limit/--memory actually reach the container's cgroup
# under a given runtime, instead of just trusting that requesting them means they happened.
# Ecosystem-agnostic (checks the underlying Docker/runtime environment, not npm- or PyPI-specific
# behavior) -- shared by npm/run.sh (as a run_stage) and PyPI/backend/app/sandbox.py's
# check_runtime() (as a subprocess call).
#
# Why this exists: gVisor's forbidden --ignore-cgroups setting silently drops Docker's own
# --memory/--cpus/--pids-limit enforcement without erroring, which would otherwise turn the
# fork-bomb/memory-bomb defense both sandboxes' container-creation comments assume exists into a
# no-op nobody would notice.
#
# Why it reads the cgroup instead of running a fork bomb: the previous version started a container
# with --pids-limit=8 and counted processes. Under gVisor that never worked -- the sentry's own
# threads count against the container's pids cgroup, so a limit that low refuses to start the
# sandbox at all ("OCI runtime create failed ... exit status 2"), and at higher limits the sandbox
# is killed mid-probe and prints nothing. Both look exactly like "could not verify", so on a
# correctly configured gVisor host every analysis failed closed: PyPI raised "sandbox unavailable"
# and npm skipped package execution. Confirmed live on Ubuntu 24.04 + runsc release-20260907.0.
# The cgroup values answer the real question directly: with --ignore-cgroups the container's cgroup
# is absent entirely, and without it pids.max/memory.max carry exactly what Docker was asked for.
#
# Usage: verify-resource-limits.sh <image> <runtime>
# Exit 0 only if both limits are actually present in the container's cgroup. Exit 1 on any other
# outcome -- including the probe itself failing to run for an unrelated reason -- since "couldn't
# confirm this is safe" must never be treated the same as "confirmed safe".
set -uo pipefail
IMAGE="${1:?usage: verify-resource-limits.sh <image> <runtime>}"
RUNTIME="${2:?usage: verify-resource-limits.sh <image> <runtime>}"

PROBE_PIDS_LIMIT=77          # arbitrary, just has to be a value nothing else would set by accident
PROBE_MEMORY_BYTES=536870912 # 512m

CID="$(timeout 60 docker run -d --rm --runtime="$RUNTIME" \
  --pids-limit="$PROBE_PIDS_LIMIT" --memory="$PROBE_MEMORY_BYTES" \
  --read-only --tmpfs /tmp:rw,nosuid,size=16m \
  "$IMAGE" sleep 30 2>&1 | tail -1)"
case "$CID" in
  *[!0-9a-f]*|"")
    echo "verify-resource-limits: probe container did not start under runtime=$RUNTIME: $CID" >&2
    exit 1
    ;;
esac
trap 'docker kill "$CID" >/dev/null 2>&1' EXIT

# cgroup v2 puts a docker container under either systemd's scope or a plain docker/ directory,
# depending on the cgroup driver; v1 splits controllers into their own hierarchies.
read_limit() {
  local file="$1" path
  for path in \
    "/sys/fs/cgroup/system.slice/docker-${CID}.scope/${file}" \
    "/sys/fs/cgroup/docker/${CID}/${file}" \
    "/sys/fs/cgroup/pids/docker/${CID}/pids.max" \
    "/sys/fs/cgroup/memory/docker/${CID}/memory.limit_in_bytes"; do
    if [ -r "$path" ]; then
      cat "$path"
      return 0
    fi
  done
  return 1
}

PIDS_MAX="$(read_limit pids.max)" || {
  echo "verify-resource-limits: no cgroup found for the probe container under runtime=$RUNTIME -- the runtime is not applying Docker's limits (--ignore-cgroups?)" >&2
  exit 1
}
MEMORY_MAX="$(read_limit memory.max)" || MEMORY_MAX="unreadable"

if [ "$PIDS_MAX" != "$PROBE_PIDS_LIMIT" ]; then
  echo "verify-resource-limits: pids-limit=$PROBE_PIDS_LIMIT was NOT applied (cgroup pids.max=$PIDS_MAX) under runtime=$RUNTIME" >&2
  exit 1
fi
if [ "$MEMORY_MAX" != "$PROBE_MEMORY_BYTES" ]; then
  echo "verify-resource-limits: --memory was NOT applied (cgroup memory.max=$MEMORY_MAX) under runtime=$RUNTIME" >&2
  exit 1
fi

echo "verify-resource-limits: pids.max=$PIDS_MAX and memory.max=$MEMORY_MAX confirmed in the container cgroup under runtime=$RUNTIME" >&2
exit 0
