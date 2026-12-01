#!/bin/bash
# Orchestrates one DAST run against a single npm package.
# Usage: run.sh /samples/<name>.tgz
# Registry package specs and non-tar inputs are rejected by the sandbox entrypoint.
set -euo pipefail
cd "$(dirname "$0")"

PKG="${1:?usage: run.sh <npm-package-spec>}"
# The registry relay token comes on standard input, never on a command line
# (hyena_dast.npm_relay). Read first, before anything else can consume stdin.
if [ "${NPM_REGISTRY_RELAY_TOKEN_STDIN:-}" = 1 ]; then
  IFS= read -r NPM_REGISTRY_RELAY_TOKEN || true
  # A Windows orchestrator's text-mode stdin ends the line with CR LF.
  NPM_REGISTRY_RELAY_TOKEN="${NPM_REGISTRY_RELAY_TOKEN%$'\r'}"
fi

# Where /samples comes from. A deployment that keeps samples outside the
# checkout sets this; the
# mount and package_files below must both read it, or the tarball listing
# silently comes back empty while the install itself still works.
# hyena_dast.npm_adapter stages into the same directory.
SAMPLES_ROOT="${HYENA_DAST_SAMPLES_ROOT:-$(pwd)/samples}"
case "$SAMPLES_ROOT" in
  /*) ;;
  *) echo "[!] HYENA_DAST_SAMPLES_ROOT must be an absolute path: $SAMPLES_ROOT" >&2; exit 1 ;;
esac

# The strace directory is shared with PyPI and is what grows with every run, so it is
# bounded first (../scripts/cap-runsc-logs.sh). After the free-space check below, as it
# was, a disk the logs had filled failed every run before the cap could free it (it
# never fails the run.
RUNSC_LOG_DIR="${NPM_RUNSC_LOG_DIR:-/var/log/runsc}" bash ../scripts/cap-runsc-logs.sh || true

# Checked before anything is written. On a full disk every later step fails --
# docker create, the sidecars, even the log directory -- and the run used to
# end as a package failure with no record of why: some failed runs said
# "no space left on device" outright. 75 is EX_TEMPFAIL: the host, not the package, and retrying before
# freeing space fails again. hyena_dast.npm_adapter maps it to
# SANDBOX_START_FAILED.
MIN_FREE_MB="${DAST_MIN_FREE_MB:-2048}"
DOCKER_ROOT="$(docker info -f '{{.DockerRootDir}}' 2>/dev/null || true)"
for dir in "$(pwd)" /tmp ${DOCKER_ROOT:+"$DOCKER_ROOT"}; do
  free_mb="$(df -Pm "$dir" 2>/dev/null | awk 'NR==2 {print $4}')"
  if [ -n "$free_mb" ] && [ "$free_mb" -lt "$MIN_FREE_MB" ]; then
    echo "[!] sandbox_disk_low: $dir has ${free_mb}MB free, need ${MIN_FREE_MB}MB (DAST_MIN_FREE_MB)" >&2
    exit 75
  fi
done

RUN_ID="$(date +%Y%m%d-%H%M%S)-$$"
LOG_ROOT="${HYENA_DAST_LOG_ROOT:?HYENA_DAST_LOG_ROOT must point under data/}"
SAMPLES_ROOT="${HYENA_DAST_SAMPLES_ROOT:?HYENA_DAST_SAMPLES_ROOT must point under data/}"
# Only this run's own sample is mounted, never the whole samples root. Concurrent runs
# stage their tarballs side by side there; with the directory mounted, a sample another
# run staged after this container started showed up in its filesystem diff as a write
# outside the package directory (a false medium finding), and the package under analysis
# could read every other sample. A spec that is not /samples/<name>.tgz, or a file that
# is not there, mounts nothing: the entrypoint then refuses or fails the install, and the
# run records that exactly as before.
SAMPLE_NAME="${PKG#/samples/}"
SAMPLE_MOUNT=()
case "$SAMPLE_NAME" in
  ""|*/*|*..*) ;;
  *.tgz)
    if [ "$PKG" = "/samples/$SAMPLE_NAME" ] && [ -f "${SAMPLES_ROOT%/}/${SAMPLE_NAME}" ]; then
      SAMPLE_MOUNT=(-v "${SAMPLES_ROOT%/}/${SAMPLE_NAME}:/samples/${SAMPLE_NAME}:ro")
    fi
    ;;
esac
# Optional, off unless a directory is given. A package whose own code does
# almost nothing and whose payload arrives through a declared dependency
# cannot be observed offline: the dependency never installs, so its code never
# runs. This mounts a directory of dependency tarballs read-only; the
# entrypoint unpacks them beside the target and runs their install phases,
# which is the delivery path itself. Still no registry and no network --
# whatever is in the directory was put there by an approved collection step,
# exactly like the sample itself.
MIRROR_ROOT="${HYENA_DAST_MIRROR_ROOT:-}"
MIRROR_MOUNT=""
if [ -n "$MIRROR_ROOT" ]; then
  # Absolute and not the filesystem root: the same shape SAMPLES_ROOT has.
  # A relative path would be resolved against this script directory and a
  # traversal would mount something nobody chose, both read-only into a
  # sandbox that runs untrusted code.
  case "$MIRROR_ROOT" in
    /|*..*) echo "[!] mirror root must be an absolute path without ..: $MIRROR_ROOT" >&2; exit 1 ;;
    /*) : ;;
    *) echo "[!] mirror root must be an absolute path: $MIRROR_ROOT" >&2; exit 1 ;;
  esac
  [ -d "$MIRROR_ROOT" ] || { echo "[!] mirror root does not exist: $MIRROR_ROOT" >&2; exit 1; }
  MIRROR_MOUNT="-v ${MIRROR_ROOT}:/mirror:ro"
  echo "[*] dependency mirror mounted read-only from $MIRROR_ROOT"
fi
LOGDIR="${LOG_ROOT}/${RUN_ID}"
mkdir -p "$LOGDIR"
# records which package a run was for, instead of just the run id
echo "$PKG" > "$LOGDIR/package.txt"

# The sandbox's visible account and working directory vary by run. The raw
# logs retain these paths; the extractor maps them to /app for its existing
# attribution rules using this explicit per-run record.
SANDBOX_USERNAMES=(ubuntu runner worker developer)
SANDBOX_WORKDIRS=(/workspace /project /code /service)
identity_index=$((RANDOM % ${#SANDBOX_USERNAMES[@]}))
SANDBOX_USER="${SANDBOX_USERNAMES[$identity_index]}"
SANDBOX_HOME="/home/$SANDBOX_USER"
SANDBOX_WORKDIR="${SANDBOX_WORKDIRS[$identity_index]}"
printf '{"username":"%s","home":"%s","workdir":"%s"}\n' \
  "$SANDBOX_USER" "$SANDBOX_HOME" "$SANDBOX_WORKDIR" > "$LOGDIR/sandbox-identity.json"
printf 'root:x:0:0:root:/root:/bin/sh\n%s:x:1000:1000::%s:/bin/sh\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n' \
  "$SANDBOX_USER" "$SANDBOX_HOME" > "$LOGDIR/passwd"
printf 'root:x:0:\n%s:x:1000:\nnogroup:x:65534:\n' "$SANDBOX_USER" > "$LOGDIR/group"

# One line per attempted pipeline step (install, each collector, signal
# extraction, ...) -- read by analysis/extractor's loadStages into
# summary.json's "stages", which hyena_dast.npm_adapter turns into
# ExecutionReport.stages. Exists specifically so a run that hits
# INSTALL_TIMEOUT_S still has a record of what ran (or didn't) *after* that,
# instead of the whole pipeline just stopping there with no trace of why.
STAGE_LOG="$LOGDIR/stages.jsonl"
: > "$STAGE_LOG"
# One required-collector name per line if netsim/dns/gvisor-trace/tcpdump
# fails to start -- read by loadObservabilityFailures. Its presence is what
# lets the adapter tell "genuinely nothing happened" apart from "we simply
# weren't watching," which must never be reported as the former.
OBS_FLAG="$LOGDIR/observability-failed.flag"
: > "$OBS_FLAG"

# run_stage / run_stage_capture (see collectors/stage-log.sh's own header for
# why they exist and what they guarantee under `set -e`).
# shellcheck source=collectors/stage-log.sh
source ./collectors/stage-log.sh
# shellcheck source=collectors/sandbox-hostname.sh
source ./collectors/sandbox-hostname.sh

IMAGE="dast-npm/sandbox"
BASE_IMAGE="dast-npm/base:1"  # sandbox/Dockerfile's FROM; see sandbox/build-base.sh
DNS_IMAGE="dast-npm/dnsmasq"
NETSIM_IMAGE="dast-npm/netsim"
# A dedicated network per run (not one shared "dast-npm-net") is what lets
# concurrent runs coexist at all -- each gets its own IPAM-assigned subnet
# instead of fighting over the same fixed addresses. SUFFIX (digits only,
# from RUN_ID) also names this run's NAT chain (sandbox/dast-sinkhole-nat.sh)
# -- capped at 12 chars so "DAST_SH_<suffix>" always stays under iptables'
# 28-char chain name limit even with a large PID.
SUFFIX="$(printf '%s' "$RUN_ID" | tr -cd '0-9')"
SUFFIX="${SUFFIX: -12}"
NETWORK="dast-npm-${SUFFIX}"
CONTAINER="dast-run-${RUN_ID}"
# Kept in the log directory so a run can be reproduced under the same name
# (NPM_SANDBOX_HOSTNAME). See collectors/sandbox-hostname.sh for why.
SANDBOX_HOSTNAME="$(pick_sandbox_hostname)"
echo "$SANDBOX_HOSTNAME" > "$LOGDIR/hostname.txt"
DNS_SIDECAR="dast-dns-${RUN_ID}"
NETSIM_SIDECAR="dast-netsim-${RUN_ID}"

# Bounds on the target container -- gVisor isolates the syscall boundary, but
# a fork bomb or a memory-bomb doesn't need to escape the sandbox to wreck the
# host: the sentry process backing it still eats real host CPU/RAM/PIDs
# regardless of what's escaping or not. Generous enough for a native-addon
# build (node-gyp); override per-run if a specific package genuinely needs
# more. --pids-limit is the actual fork-bomb defense; --memory/--cpus bound
# crypto-miner-style payloads.
CONTAINER_MEMORY_LIMIT="${CONTAINER_MEMORY_LIMIT:-2g}"
CONTAINER_CPU_LIMIT="${CONTAINER_CPU_LIMIT:-2}"
CONTAINER_PIDS_LIMIT="${CONTAINER_PIDS_LIMIT:-512}"
CONTAINER_NOFILE_LIMIT="${CONTAINER_NOFILE_LIMIT:-1024:2048}"
CONTAINER_FILESIZE_LIMIT="${CONTAINER_FILESIZE_LIMIT:-1073741824:1073741824}"
# tmpfs is otherwise unbounded (Docker's own default caps it at 50% of host
# RAM) -- a disk-bomb payload (e.g. writing gigabytes of junk to fill /app)
# doesn't need to escape the sandbox either, same reasoning as the pid/memory
# limits above. /app gets the larger share since than /tmp since that's where
# npm install/node-gyp actually writes real package content.
CONTAINER_APP_TMPFS_SIZE="${CONTAINER_APP_TMPFS_SIZE:-1g}"
CONTAINER_TMP_TMPFS_SIZE="${CONTAINER_TMP_TMPFS_SIZE:-512m}"

# Populated as each piece comes up; cleanup() below only touches what's
# actually non-empty, so it's safe to call no matter how early a failure
# happens (set -e can jump straight to the EXIT trap from any line).
TRACE_PID=""
TCPDUMP_PID=""
METRICS_PID=""
LOG_PID=""
CONTAINER_IP=""
TRACE_CONTAINER_ID=""
NETWORK_CREATED=""
REGISTRY_FRONT_PID=""
REGISTRY_FRONT_TRIED=""

cleanup() {
  local exit_code=$?
  echo "[*] cleanup..."
  [ -n "$TCPDUMP_PID" ] && ./collectors/tcpdump.sh stop "$TCPDUMP_PID" 2>/dev/null
  [ -n "$METRICS_PID" ] && ./collectors/resource-metrics.sh stop "$METRICS_PID" 2>/dev/null
  docker stop -t 2 "$CONTAINER" >/dev/null 2>&1 || true
  # $LOG_PID belongs to package-log.sh's process tree, not this shell's, so
  # `wait` on it will just fail immediately -- give `docker logs -f` a moment
  # to notice the container stopped and flush instead.
  if [ -n "$LOG_PID" ]; then wait "$LOG_PID" 2>/dev/null || sleep 0.5; fi
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  ./collectors/dns-log.sh stop "$DNS_SIDECAR" 2>/dev/null || true
  ./collectors/netsim.sh stop "$NETSIM_SIDECAR" 2>/dev/null || true
  [ -n "$REGISTRY_FRONT_TRIED" ] && { ./collectors/registry-front.sh stop "$RUN_ID" "$REGISTRY_FRONT_PID" "$CONTAINER_IP" "$GATEWAY" 2>/dev/null || true; }
  [ -n "$TRACE_PID" ] && ./collectors/gvisor-trace.sh stop "$TRACE_PID" 2>/dev/null
  # Both need this run's IP to target the right chain/rule -- never set if the
  # network step itself failed, so nothing to tear down in that case.
  [ -n "$CONTAINER_IP" ] && ./sandbox/dast-sinkhole-nat.sh teardown "$SUFFIX" "$CONTAINER_IP" 2>/dev/null
  if [ -n "$NETWORK_CREATED" ]; then
    for _ in 1 2 3 4 5; do
      if docker network rm "$NETWORK" >/dev/null 2>&1; then break; fi
      sleep 0.2
    done
    if docker network inspect "$NETWORK" >/dev/null 2>&1; then
      echo "[!] cleanup could not remove analysis network $NETWORK" >&2
    fi
  fi
  exit "$exit_code"
}
# EXIT alone is not enough. Bash runs the EXIT trap when the shell exits, but an
# untrapped SIGTERM/SIGHUP/SIGINT kills the shell outright and cleanup() never
# happens -- which is how containers and a metrics poller can keep running long
# after the runs that started them. Naming the signals makes bash run cleanup() for them too.
trap cleanup EXIT INT TERM HUP

# Signals can still be lost (SIGKILL, a VM that stops answering), so a sweep
# before this run starts anything is the backstop: whatever an earlier run
# abandoned is gone before this one allocates a network of its own. It only
# touches resources older than its threshold, so concurrent runs are unaffected.
./sandbox/reap-orphans.sh

# Docker's IPAM allocator only avoids collisions with other *Docker* networks.
# It does not know about this machine's own interfaces, and its default pool
# (172.17.0.0/16 upward) can overlap ranges a hypervisor's default switch hands
# out. If a run's gateway lands on the host's own gateway, the host routes
# host-bound traffic into a container bridge and loses its network for as
# long as that run holds it.
#
# So the subnet is picked here instead, the same way PyPI's sinkhole.py does it:
# from a pool far away from both the Docker default range and typical
# LAN/hypervisor ranges, and only after checking it against this machine's real
# interfaces. Each run still gets its own subnet, so concurrent runs stay
# independent.
SUBNET_POOL_PREFIX="${HYENA_DAST_SUBNET_POOL:-10.86}"
subnet_is_safe() {
  python3 - "$1" <<'PY'
import ipaddress
import subprocess
import sys

candidate = ipaddress.ip_network(sys.argv[1])
listing = subprocess.run(
    ["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True, check=False
).stdout
for line in listing.splitlines():
    fields = line.split()
    if len(fields) < 4:
        continue
    # Docker's own bridges are expected to be there; the point of this check is
    # the interfaces that carry this machine's connectivity.
    if fields[1].startswith(("docker", "br-", "veth")):
        continue
    try:
        existing = ipaddress.ip_interface(fields[3]).network
    except ValueError:
        continue
    if candidate.overlaps(existing):
        sys.exit(1)
sys.exit(0)
PY
}

for octet in $(seq 0 255); do
  candidate="${SUBNET_POOL_PREFIX}.${octet}.0/24"
  subnet_is_safe "$candidate" || continue
  if docker network create --subnet "$candidate" "$NETWORK" >/dev/null 2>&1; then
    NETWORK_CREATED=1
    break
  fi
done
if [ -z "$NETWORK_CREATED" ]; then
  echo "[!] no free analysis subnet in ${SUBNET_POOL_PREFIX}.0.0/16 -- stale docker networks?" >&2
  echo "    check 'docker network ls' on this VM before retrying" >&2
  exit 1
fi
# Read back the gateway/subnet Docker assigned -- containers don't get an address until
# `docker start`, but tcpdump/dnsmasq/the sinkhole NAT chain all need to know
# it before then, so fixed offsets (.3, .4) within *this run's* subnet stand
# in for what would otherwise need a `docker inspect` after the fact.
read -r GATEWAY SUBNET < <(docker network inspect "$NETWORK" --format '{{(index .IPAM.Config 0).Gateway}} {{(index .IPAM.Config 0).Subnet}}')
SUBNET_BASE="${GATEWAY%.*}"
CONTAINER_IP="${SUBNET_BASE}.3"
NETSIM_IP="${SUBNET_BASE}.4"

# Bind-mounted into the target container as /etc/resolv.conf (bypasses
# Docker's embedded DNS proxy, which relies on netns iptables DNAT that
# gVisor's userspace netstack doesn't honor -- see dns-log.sh). Generated
# fresh per run since GATEWAY is no longer the same fixed IP every time.
RESOLV_CONF="$LOGDIR/resolv.conf"
cat >"$RESOLV_CONF" <<EOF
nameserver ${GATEWAY}
options single-request-reopen
EOF

# The extractor reads these per-run addresses when it separates sandbox
# control-plane traffic from actual package destinations.
cat >"$LOGDIR/network-info.json" <<EOF
{"gateway_ip": "${GATEWAY}", "container_ip": "${CONTAINER_IP}", "netsim_ip": "${NETSIM_IP}"}
EOF

echo "[*] installing sinkhole NAT chain for ${CONTAINER_IP}..."
./sandbox/dast-sinkhole-nat.sh install "$SUFFIX" "$CONTAINER_IP" "$NETSIM_IP" "$SUBNET"

# `docker image inspect` alone only checks the image exists, not that it's
# current -- a `git pull` that changes sandbox/entrypoint.sh or Dockerfile
# would silently keep running the stale already-built image forever. Rebuild
# whenever the image doesn't exist yet, or any of its declared source files
# are newer than our own record of when we last built it.
#
# That record has to be a stamp file we touch ourselves, not the image's own
# `docker inspect -f '{{.Created}}'`: Docker's build cache means a rebuild
# from unchanged-content layers reuses the existing image ID verbatim and
# *does not* advance Created, which would make every run after the first
# rebuild look stale again forever, even with nothing left to change.
STAMP_DIR=".build-stamps"
mkdir -p "$STAMP_DIR"

image_needs_build() {
  local image="$1" stamp="$2"; shift 2
  local f
  docker image inspect "$image" >/dev/null 2>&1 || return 0
  [ -f "$stamp" ] || return 0
  for f in "$@"; do
    [ -e "$f" ] && [ "$f" -nt "$stamp" ] && return 0
  done
  return 1
}

# The sandbox trusts netsim's CA (sandbox/Dockerfile bakes it in as
# NODE_EXTRA_CA_CERTS) and netsim mints leaf certs from the same file. That CA
# is generated per checkout and is gitignored, so two checkouts have different
# ones -- while both build into the same daemon-global image tags. Rebuild one
# image without the other and the sandbox ends up trusting a CA netsim no longer
# uses.
#
# The failure is silent and total: every TLS handshake fails, netsim answers
# nothing, and every run reports zero sinkholed requests. It looks like the
# packages simply stopped phoning home. It cuts the sinkholed_request rate sharply
# until the cause is found.
#
# So compare what each image actually carries and rebuild both when they differ.
# Hashes the CA bytes on the host rather than shelling out to openssl inside
# the image: the sandbox image is a Node base with no openssl binary, so an
# in-image openssl call exits 127 and, under `set -e`, takes the whole run with
# it. Only `cat` is assumed.
ca_fingerprint_in_image() {
  docker run --rm --entrypoint cat "$1" "$2" 2>/dev/null | sha256sum 2>/dev/null | cut -d" " -f1
}

# A sandbox image carrying another CA is rebuilt. The provisioning image check
# below rebuilds netsim from the local cache when its CA differs.
verify_sinkhole_ca() {
  local file_ca image_ca
  file_ca="$(sha256sum sandbox/netsim-ca.pem | cut -d" " -f1)"
  if docker image inspect "$NETSIM_IMAGE" >/dev/null 2>&1; then
    image_ca="$(ca_fingerprint_in_image "$NETSIM_IMAGE" /cert.pem || true)"
    if [ -n "$image_ca" ] && [ "$image_ca" != "$file_ca" ]; then
      echo "[!] $NETSIM_IMAGE carries a different sinkhole CA than sandbox/netsim-ca.pem -- re-run sandbox/build-base.sh" >&2
      exit 1
    fi
  fi
  if docker image inspect "$IMAGE" >/dev/null 2>&1; then
    image_ca="$(ca_fingerprint_in_image "$IMAGE" /netsim-ca.pem || true)"
    if [ -n "$image_ca" ] && [ "$image_ca" != "$file_ca" ]; then
      echo "[!] $IMAGE carries a different sinkhole CA -- rebuilding it"
      docker rmi -f "$IMAGE" >/dev/null 2>&1 || true
      rm -f "$STAMP_DIR/sandbox"
    fi
  fi
}

# The provisioning images share daemon-global tags. Serialize the check and
# rebuild across concurrent analyses, then release the lock before running a
# package. --pull=0 uses only cached layers and cannot contact a registry.
exec {base_build_lock}>/tmp/dast-npm-base-images.lock
flock "$base_build_lock"
./sandbox/generate-ca.sh
# dast_common sits beside npm/ on the shared layout and inside it on the flat one
# (see hyena_dast.vm_layout). Either way the netsim image depends on it.
if [ -d ../dast_common ]; then COMMON_DIR=../dast_common; else COMMON_DIR=./dast_common; fi
base_stale=0
image_needs_build "$BASE_IMAGE" "$STAMP_DIR/base" sandbox/base.Dockerfile sandbox/netsim-ca.pem && base_stale=1
image_needs_build "$DNS_IMAGE" "$STAMP_DIR/dnsmasq" sandbox/dnsmasq/Dockerfile sandbox/dnsmasq/entrypoint.sh && base_stale=1
image_needs_build "$NETSIM_IMAGE" "$STAMP_DIR/netsim" sandbox/netsim/Dockerfile sandbox/netsim/Dockerfile.dockerignore sandbox/netsim/netsim.py "$COMMON_DIR"/*.py sandbox/netsim-ca.pem sandbox/netsim-ca-key.pem && base_stale=1
file_ca="$(sha256sum sandbox/netsim-ca.pem | cut -d" " -f1)"
if docker image inspect "$NETSIM_IMAGE" >/dev/null 2>&1; then
  image_ca="$(ca_fingerprint_in_image "$NETSIM_IMAGE" /cert.pem || true)"
  [ "$image_ca" = "$file_ca" ] || base_stale=1
fi
if [ "$base_stale" -eq 1 ]; then
  echo "[*] provisioning image sources changed; rebuilding from local cache"
  DAST_BUILD_PULL=0 ./sandbox/build-base.sh || {
    echo "[!] provisioning image rebuild failed; analysis did not start" >&2
    exit 75
  }
fi
verify_sinkhole_ca
if image_needs_build "$IMAGE" "$STAMP_DIR/sandbox" sandbox/Dockerfile sandbox/entrypoint.sh sandbox/netsim-ca.pem sandbox/instrument/* sandbox/stubs/*.js sandbox/stubs/*/* "$STAMP_DIR/base"; then
  echo "[*] building $IMAGE (source changed or image missing)..."
  docker build --network=none --pull=false -q -t "$IMAGE" sandbox >/dev/null
  touch "$STAMP_DIR/sandbox"
fi
# Keep the lock until this run's sidecars and sandbox have resolved their image
# tags. Another checkout can carry a different CA under the same daemon-global
# tags; rebuilding between our image check and docker create would mix them.

# One required-safety-property name per line if pids-limit/--memory can't be
# confirmed actually enforced under this runtime -- separate from OBS_FLAG
# (which is about whether we can *see* behavior) because this is about
# whether it's *safe* to run untrusted code at all: gVisor's forbidden
# --ignore-cgroups setting silently drops Docker's own
# --memory/--cpus/--pids-limit enforcement without erroring. A
# --pids-limit=8 probe spawned 40+ processes with zero resistance. Verified once
# per RESOURCE_LIMIT_MAX_AGE_S (a real docker run probe, not just a flag
# check) rather than per-package-run, since this is a property of the
# environment, not of any one analysis -- see resource_limits_verified below.
RESOURCE_LIMIT_FLAG="$LOGDIR/resource-limit-unverified.flag"
: > "$RESOURCE_LIMIT_FLAG"
RESOURCE_LIMIT_MAX_AGE_S="${RESOURCE_LIMIT_MAX_AGE_S:-86400}"

# Stamped per runtime (like PyPI's sandbox.verify_resource_limits): the plain
# runsc fallback below must prove the limits hold under runsc itself rather
# than inherit the traced runtime's answer.
resource_limits_verified() {
  local stamp="$STAMP_DIR/resource-limits-verified-$1" stamped_at age
  [ -f "$stamp" ] || return 1
  stamped_at="$(stat -c %Y "$stamp" 2>/dev/null || echo 0)"
  age=$(( $(date +%s) - stamped_at ))
  [ "$age" -ge 0 ] && [ "$age" -le "$RESOURCE_LIMIT_MAX_AGE_S" ]
}

verify_resource_limits() {
  local runtime="$1"
  # Truncated per call so the flag always describes the runtime we are about to use: a
  # traced-runtime failure that sent us to the runsc fallback must not keep gating that fallback.
  : > "$RESOURCE_LIMIT_FLAG"
  if resource_limits_verified "$runtime"; then
    echo "[*] resource-limit enforcement under $runtime already verified within the last ${RESOURCE_LIMIT_MAX_AGE_S}s, skipping re-check..."
    return
  fi
  echo "[*] verifying pids-limit is actually enforced under $runtime (environment safety gate, not a per-run check)..."
  # Shared with PyPI's own sandbox.py.check_runtime() -- see scripts/verify-resource-limits.sh's
  # own header. Not npm-specific: it checks the underlying Docker/runtime environment.
  run_stage "resource_limit_verify" ../scripts/verify-resource-limits.sh "$IMAGE" "$runtime"
  if [ "$LAST_STAGE_STATUS" = "succeeded" ]; then
    # The stamp is a cache of a verification that already passed, so failing to
    # write it must not end the run -- but it cannot be ignored silently either,
    # because an unwritable stamp means every later run re-verifies and the next
    # one fails the same way. An earlier run under sudo leaves this file owned by
    # root, and once the stamp ages past RESOURCE_LIMIT_MAX_AGE_S the non-root
    # run that follows dies here under `set -e` with the gate having *passed*.
    local stamp="$STAMP_DIR/resource-limits-verified-$runtime"
    if ! touch "$stamp" 2>/dev/null; then
      sudo -n rm -f "$stamp" 2>/dev/null || true
      if ! touch "$stamp" 2>/dev/null; then
        echo "[!] resource-limit enforcement verified, but $stamp is not writable" >&2
        echo "    every run will re-verify until its owner is fixed" >&2
      fi
    fi
  else
    echo "resource_limit_verify" >> "$RESOURCE_LIMIT_FLAG"
  fi
}

SANDBOX_RUNTIME=runsc-trace
# Where runsc-trace (and every trace slot) writes its --strace logs; see
# scripts/configure_runsc_trace.py.
RUNSC_LOG_DIR="${NPM_RUNSC_LOG_DIR:-/var/log/runsc}"
verify_resource_limits "$SANDBOX_RUNTIME"

echo "[*] starting netsim sinkhole..."
run_stage "netsim_start" ./collectors/netsim.sh start "$NETSIM_SIDECAR" "$NETWORK" "$NETSIM_IP"
[ "$LAST_STAGE_STATUS" = "succeeded" ] || echo "netsim_start" >> "$OBS_FLAG"
# The sidecar answering is not the same as the sidecar being up: a fast install
# could reach the sinkhole before it was listening, and the traffic went nowhere.
run_stage "netsim_wait" ./collectors/netsim.sh wait "$NETSIM_SIDECAR"
[ "$LAST_STAGE_STATUS" = "succeeded" ] || echo "netsim_wait" >> "$OBS_FLAG"

echo "[*] starting dns sidecar..."
run_stage "dns_start" ./collectors/dns-log.sh start "$DNS_SIDECAR" "$GATEWAY" "$NETSIM_IP"
[ "$LAST_STAGE_STATUS" = "succeeded" ] || echo "dns_start" >> "$OBS_FLAG"

# Dependencies, when the analysis plane handed this run a relay route. npm in the
# sandbox is pointed at a front on this run's gateway address; the front hands its
# registry reads to the relay over the host's one outbound rule (collectors/
# registry-front.py). The token stays on the host: the container gets only the
# front's address. Without a route, or when the front cannot reach the relay, the
# sandbox installs offline exactly as before.
REGISTRY_ENV=()
if [ -n "${NPM_REGISTRY_RELAY_URL:-}" ] && [ -n "${NPM_REGISTRY_RELAY_TOKEN:-}" ] && [ -n "${NPM_REGISTRY_RELAY_KEY:-}" ]; then
  echo "[*] starting npm registry front..."
  REGISTRY_FRONT_TRIED=1
  export NPM_REGISTRY_RELAY_URL NPM_REGISTRY_RELAY_TOKEN NPM_REGISTRY_RELAY_KEY
  run_stage_capture REGISTRY_FRONT_PID "registry_front_start" ./collectors/registry-front.sh start "$RUN_ID" "$GATEWAY" "$CONTAINER_IP" "$LOGDIR/registry-front.jsonl"
  if [ "$LAST_STAGE_STATUS" = "succeeded" ] && [ -n "$REGISTRY_FRONT_PID" ]; then
    REGISTRY_ENV=(-e "HYENA_NPM_REGISTRY=http://${GATEWAY}:8443/")
  else
    REGISTRY_FRONT_PID=""
    touch "$LOGDIR/registry-front-unavailable.flag"
    echo "[!] registry front did not start -- installing without dependencies"
  fi
fi
unset NPM_REGISTRY_RELAY_TOKEN

echo "[*] starting gvisor trace collector..."
# On a machine with several trace slots the collector takes a free one and names the
# traced runtime whose socket it now owns; the container must start on that runtime.
export GVISOR_TRACE_RUNTIME_OUT="$LOGDIR/trace-runtime"
rm -f "$GVISOR_TRACE_RUNTIME_OUT"
run_stage_capture TRACE_PID "gvisor_trace_start" ./collectors/gvisor-trace.sh start "$LOGDIR/gvisor-trace.json"
if [ "$LAST_STAGE_STATUS" = "succeeded" ] && [ -n "$TRACE_PID" ] && [ -s "$GVISOR_TRACE_RUNTIME_OUT" ]; then
  TRACE_RUNTIME="$(head -n 1 "$GVISOR_TRACE_RUNTIME_OUT")"
  if [ "$TRACE_RUNTIME" != "$SANDBOX_RUNTIME" ]; then
    case "$TRACE_RUNTIME" in
      runsc-trace-slot[0-9]*)
        SANDBOX_RUNTIME="$TRACE_RUNTIME"
        # Stamped per runtime: a slot proves the limits hold under itself too.
        verify_resource_limits "$SANDBOX_RUNTIME"
        ;;
      *)
        echo "[!] trace collector named an unexpected runtime: $TRACE_RUNTIME" >&2
        ./collectors/gvisor-trace.sh stop "$TRACE_PID" 2>/dev/null || true
        TRACE_PID=""
        ;;
    esac
  fi
fi
if [ "$LAST_STAGE_STATUS" != "succeeded" ] || [ -z "$TRACE_PID" ]; then
  echo "gvisor_trace_start" >> "$OBS_FLAG"
  # A runsc-trace container always streams to its session's one fixed
  # socket. Without our own collector bound there (typically: another npm or
  # PyPI analysis holds every slot), this run's events would land in *that*
  # analysis's gvisor-trace.json -- and npm's extractor does not filter by
  # container. Run untraced instead, under the same verified-limits gate.
  SANDBOX_RUNTIME=runsc
  verify_resource_limits "$SANDBOX_RUNTIME"
fi

# Two different gates, two different reasons. RESOURCE_LIMIT_FLAG is a safety
# gate: running genuinely untrusted/malicious code without confirmed
# pids/memory/cpu enforcement is not a tradeoff this pipeline makes silently,
# so it still fails closed. OBS_FLAG is an observability gate: netsim/dns/
# gvisor-trace failing to start means process/network evidence is degraded,
# not that it's unsafe to run the package. PyPI's pypi_adapter.py already
# treats these as separate concerns (_pypi_observability_ok never blocks a
# run; only its resource-limit check does) -- npm now matches. Skipping the
# package entirely used to be the only way to avoid reporting a genuinely
# inert package the same as one we simply failed to watch, but that threw
# away real evidence (fs-diff/static-scan/package-json-snapshot don't depend
# on any of netsim/dns/gvisor-trace) every time just one collector hiccuped.
# hyena_dast.npm_adapter now carries the degradation through instead via
# summary.json's observability_ok/observability_failures fields rather than
# discarding the run.
if [ -s "$RESOURCE_LIMIT_FLAG" ]; then
  flock -u "$base_build_lock"
  exec {base_build_lock}>&-
  echo "[!] resource-limit enforcement could not be verified -- skipping package execution"
  echo unknown > "$LOGDIR/exit-code.txt"
else
  if [ -s "$OBS_FLAG" ]; then
    echo "[!] observability collector(s) failed to start: $(tr '\n' ' ' < "$OBS_FLAG")-- continuing with degraded observability"
  fi
  # --read-only + --tmpfs: only the selected work directory, /tmp, and the
  # selected user's home are writable. The work directory and /tmp keep exec
  # (Docker's tmpfs default is noexec) -- process_signals.json's
  # dropped_then_executed signal exists specifically to catch a payload that
  # drops a file and runs it, and noexec here would silently prevent that
  # from ever happening instead of letting us observe it. uid=1000,gid=1000
  # matches the runtime account's numeric identity (the per-run passwd file
  # names it $SANDBOX_USER); a tmpfs mount's own ownership overrides whatever the
  # image build set with `chown`, so without this the non-root container couldn't
  # write to its own tmpfs-mounted work directory.
  #
  # The sample and resolv.conf mounts and the ulimits are this repository's:
  # runs here are driven by HYENA_DAST_SAMPLES_ROOT rather than a fixed
  # directory beside the script. --user/--cap-drop/--security-opt stay explicit
  # rather than relying on the image's own USER line, so an image rebuilt without
  # it cannot quietly hand the package root.
  #
  # runsc-trace is shared with PyPI and registered by scripts/configure_runsc_trace.py.
  # It carries --strace, which the supplementary strace collector below reads; the
  # npm-only runtime this repository used to register had only the pod-init config,
  # so that collector would have had nothing to read.
  run_stage "gvisor_strace_mark" python3 ./collectors/gvisor-strace.py mark "$LOGDIR" --source "$RUNSC_LOG_DIR"
  [ "$LAST_STAGE_STATUS" = "succeeded" ] || echo "gvisor_strace_mark" >> "$OBS_FLAG"
  run_stage "container_create" docker create --runtime="$SANDBOX_RUNTIME" --name "$CONTAINER" --hostname "$SANDBOX_HOSTNAME" \
    --network "$NETWORK" --ip "$CONTAINER_IP" \
    --memory="$CONTAINER_MEMORY_LIMIT" --cpus="$CONTAINER_CPU_LIMIT" --pids-limit="$CONTAINER_PIDS_LIMIT" \
    --ulimit nofile="$CONTAINER_NOFILE_LIMIT" --ulimit fsize="$CONTAINER_FILESIZE_LIMIT" \
    --user 1000:1000 --cap-drop=ALL --security-opt no-new-privileges=true --read-only \
    --workdir "$SANDBOX_WORKDIR" \
    --env "HOME=$SANDBOX_HOME" --env "USER=$SANDBOX_USER" --env "LOGNAME=$SANDBOX_USER" \
    --env "DAST_APP_ROOT=$SANDBOX_WORKDIR" \
    --tmpfs "${SANDBOX_WORKDIR}:rw,exec,nosuid,uid=1000,gid=1000,size=${CONTAINER_APP_TMPFS_SIZE}" \
    --tmpfs "/tmp:rw,exec,nosuid,uid=1000,gid=1000,size=${CONTAINER_TMP_TMPFS_SIZE}" \
    --tmpfs "${SANDBOX_HOME}:rw,noexec,nosuid,size=128m,uid=1000,gid=1000" \
    -v "${LOGDIR}/passwd:/etc/passwd:ro" \
    -v "${LOGDIR}/group:/etc/group:ro" \
    -v "${RESOLV_CONF}:/etc/resolv.conf:ro" \
    ${SAMPLE_MOUNT[@]+"${SAMPLE_MOUNT[@]}"} \
    ${REGISTRY_ENV[@]+"${REGISTRY_ENV[@]}"} \
    $MIRROR_MOUNT \
    "$IMAGE" "$PKG" >/dev/null
  flock -u "$base_build_lock"
  exec {base_build_lock}>&-

  if [ "$LAST_STAGE_STATUS" != "succeeded" ]; then
    echo "sandbox_start_failed" >> "$OBS_FLAG"
    echo unknown > "$LOGDIR/exit-code.txt"
  else
    TRACE_CONTAINER_ID="$(docker inspect --format '{{.Id}}' "$CONTAINER")"
    printf '%s\n' "$TRACE_CONTAINER_ID" > "$LOGDIR/container-id.txt"
    echo "[*] starting packet capture on $CONTAINER_IP..."
    run_stage_capture TCPDUMP_PID "tcpdump_start" ./collectors/tcpdump.sh start "$NETWORK" "$CONTAINER_IP" "$LOGDIR/network.pcap" ${REGISTRY_FRONT_PID:+"$GATEWAY"}
    # Fast installs can finish before tcpdump has attached to the interface,
    # which makes it exit on SIGINT without ever writing a file. Wait for the
    # pcap file to actually appear before starting the timed part of the run.
    for _ in $(seq 1 20); do [ -f "$LOGDIR/network.pcap" ] && break; sleep 0.1; done
    [ -f "$LOGDIR/network.pcap" ] || echo "tcpdump_start" >> "$OBS_FLAG"

    echo "[*] starting resource metrics polling..."
    METRICS_PID="$(./collectors/resource-metrics.sh start "$CONTAINER" "$LOGDIR/resource.json")"

    echo "[*] running npm install $PKG (-> $LOGDIR/package.log)..."
    # Capturing rather than letting `set -e` treat a timed-out/failed install
    # as fatal to run.sh itself is the fix for the old behavior where
    # INSTALL_TIMEOUT_S being hit meant fs-diff.log, require-probe.json,
    # exit-code.txt, dns.log, netsim.json, and summary.json never got
    # produced at all -- discarding every bit of evidence collected before
    # the timeout even though the container (and its tmpfs-resident files)
    # was often still alive.
    run_stage_capture LOG_PID "install" ./collectors/package-log.sh "$CONTAINER" "$LOGDIR/package.log"
    docker exec "$CONTAINER" cat /tmp/.dast-id-output > "$LOGDIR/id-output.txt" 2>/dev/null || true
    docker exec "$CONTAINER" cat /tmp/.dast-uname-output > "$LOGDIR/uname-output.txt" 2>/dev/null || true
    docker exec "$CONTAINER" cat /tmp/.dast-hosts-output > "$LOGDIR/hosts-output.txt" 2>/dev/null || true
    # The front is for npm's install only. Stopped here so nothing the package runs
    # later (the require probe, a lingering process) still has a path to the relay.
    if [ -n "$REGISTRY_FRONT_PID" ]; then
      ./collectors/registry-front.sh stop "$RUN_ID" "$REGISTRY_FRONT_PID" "$CONTAINER_IP" "$GATEWAY" 2>/dev/null || true
      REGISTRY_FRONT_PID=""
    fi

    # The packet capture keeps running through the require probe: the package's own
    # code mostly talks then (an SDK's telemetry on load), and a request is tied to
    # its process through the capture's SYN (analysis/extractor). It stops below,
    # before the logs are collected.
    # Resource polling deliberately keeps running past this point, through
    # entrypoint.sh's post-install linger -- timing_signals.json needs that
    # window to tell "container torn down right after install" apart from
    # "something kept running after npm install finished." It's only stopped
    # in cleanup(), right before the container itself is stopped.

    # entrypoint.sh writes npm's real exit code to /tmp/.dast-exit-code before
    # lingering -- nothing read it before, so an install that failed looked
    # identical to one that succeeded unless you opened package.log yourself.
    # Still attempted even after an install timeout: the container is often
    # still alive (only package-log.sh's own wait loop gave up, not the
    # container), so whatever npm managed to write is still readable.
    #
    # A lifecycle that never returned is recorded as its own reason rather than
    # as a missing exit code: the adapter marks that run PARTIAL-with-evidence
    # instead of a generic failure, which is the difference between "we watched
    # it and it never finished" and "we do not know what happened".
    if [ -f "$LOGDIR/.lifecycle-timeout" ]; then
      echo lifecycle_timeout > "$LOGDIR/exit-code.txt"
    else
      docker exec "$CONTAINER" cat /tmp/.dast-exit-code > "$LOGDIR/exit-code.txt" 2>/dev/null || echo unknown > "$LOGDIR/exit-code.txt"
    fi

    echo "[*] requiring installed package(s) (post-install probe)..."
    # entrypoint.sh only ever runs `npm install` -- lifecycle scripts cover
    # install-time payloads, but not code that only fires once the package is
    # actually require()'d/used/imported. Run before fs-diff/env-code-log
    # collection so whatever this triggers is still captured by both. Always
    # attempted, even if install itself timed out -- node_modules may be
    # partially populated already, and require-probe.js's own timeout/error
    # handling degrades gracefully either way (see its `error` field).
    run_stage "require_probe" ./collectors/require-probe.sh "$CONTAINER" "$LOGDIR/require-probe.json"

    # What the tarball itself carries, so the extractor can tell a file the package
    # wrote from a file npm unpacked. Read from the archive index on the host: the
    # sample is never unpacked or executed here. A tarball outside the samples root,
    # or one that cannot be read, simply leaves the list empty.
    PKG_ON_HOST="${SAMPLES_ROOT}/${PKG#/samples/}"
    case "$PKG_ON_HOST" in
      *..*) PKG_ON_HOST="" ;;
    esac
    if [ -n "$PKG_ON_HOST" ]; then
      run_stage "package_files" ./collectors/package-files.sh "$PKG_ON_HOST" "$LOGDIR/package-files.log"
    fi

    echo "[*] collecting filesystem diff..."
    # Container is still alive here (entrypoint.sh lingers after signaling
    # done, or -- on an install timeout -- simply hasn't been torn down yet)
    # -- this is the window fs-diff.sh/package-json-snapshot.sh/static-scan.sh
    # need to `docker exec` into it.
    run_stage "fs_diff" ./collectors/fs-diff.sh "$CONTAINER" "$LOGDIR/fs-diff.log"

    # sandbox/instrument/hook.cjs (loaded into every Node process via
    # NODE_OPTIONS, see sandbox/Dockerfile) appends here as it observes
    # process.env access and eval/Function/vm/require/base64-decode calls --
    # signals gvisor's syscall trace can't see because none of it crosses a
    # syscall boundary. Includes require-probe.js's own activity, not just the
    # install itself. Missing if the target package never spawned a Node
    # process of its own (rare) or wrote nothing observable.
    docker exec "$CONTAINER" cat /tmp/.dast-env-access.log > "$LOGDIR/env-access.log" 2>/dev/null || true
    docker exec "$CONTAINER" cat /tmp/.dast-code-exec.log > "$LOGDIR/code-exec.log" 2>/dev/null || true
    # Which module opened each connection and lookup, with the connection's local
    # port (hook.cjs): the extractor joins it to netsim's client_port.
    docker exec "$CONTAINER" cat /tmp/.dast-net-access.log > "$LOGDIR/net-access.log" 2>/dev/null || true
    # Written from inside the container: the host stage log records one "install"
    # step for everything the entrypoint does, which puts a mirror's dependency
    # installation and the package's own lifecycle hooks in the same bucket.
    docker exec "$CONTAINER" cat /tmp/.dast-phases.jsonl > "$LOGDIR/phases.jsonl" 2>/dev/null || true
    # How the entrypoint installed: through the registry front or offline, and
    # whether a registry install that failed fell back to the offline one.
    docker exec "$CONTAINER" cat /tmp/.dast-install-mode.json > "$LOGDIR/install-mode.json" 2>/dev/null || true

    # The call probe's own streams (see sandbox/instrument/require-probe.js).
    # call-candidates.jsonl is every function the traversal found; the JSON
    # result on stdout only covers the ones that were reached, so a probe killed
    # partway through leaves this as the only record that the rest existed.
    # call-progress.jsonl carries call_start/call_returned/call_settled with
    # timestamps, which is what makes a hook-log line attributable to a specific
    # call rather than to the run as a whole. Both are useless if they stay
    # inside a container that is about to be destroyed.
    docker exec "$CONTAINER" cat /tmp/.dast-call-candidates.jsonl > "$LOGDIR/call-candidates.jsonl" 2>/dev/null || true
    docker exec "$CONTAINER" cat /tmp/.dast-call-progress.jsonl > "$LOGDIR/call-progress.jsonl" 2>/dev/null || true

    echo "[*] snapshotting installed package.json files..."
    run_stage "package_json_snapshot" ./collectors/package-json-snapshot.sh "$CONTAINER" "$LOGDIR/package-snapshot.json"

    echo "[*] running static scan..."
    run_stage "static_scan" ./collectors/static-scan.sh "$CONTAINER" "$LOGDIR/static-scan.json"
  fi
fi

if [ -n "$TCPDUMP_PID" ]; then
  echo "[*] stopping packet capture..."
  ./collectors/tcpdump.sh stop "$TCPDUMP_PID"
  TCPDUMP_PID=""
fi

echo "[*] collecting dns log..."
run_stage "dns_collect" ./collectors/dns-log.sh collect "$DNS_SIDECAR" "$LOGDIR/dns.log"

echo "[*] collecting netsim log..."
run_stage "netsim_collect" ./collectors/netsim.sh collect "$NETSIM_SIDECAR" "$LOGDIR/netsim.json"

# Finish observation before extraction. Internal files were copied while alive.
if [ -n "$TRACE_CONTAINER_ID" ]; then
  [ -z "$METRICS_PID" ] || ./collectors/resource-metrics.sh stop "$METRICS_PID" || true
  METRICS_PID=""
  run_stage "container_stop" docker stop -t 2 "$CONTAINER"
  if [ "$LAST_STAGE_STATUS" != "succeeded" ]; then
    echo "container_stop" >> "$OBS_FLAG"
  fi
  run_stage "container_remove" docker rm -f "$CONTAINER"
  [ "$LAST_STAGE_STATUS" = "succeeded" ] || echo "container_remove" >> "$OBS_FLAG"
  # The container is removed, so its runsc logs are complete. Once their chmod/sleep
  # records are archived in $LOGDIR they are deleted, as PyPI already does: nothing
  # reads them again, and left in place they fill the disk.
  run_stage "gvisor_strace_collect" python3 ./collectors/gvisor-strace.py collect "$LOGDIR" --source "$RUNSC_LOG_DIR" --container-id "$TRACE_CONTAINER_ID" --remove-sources
  [ "$LAST_STAGE_STATUS" = "succeeded" ] || echo "gvisor_strace_collect" >> "$OBS_FLAG"
fi
if [ -n "$TRACE_PID" ]; then
  run_stage "gvisor_trace_stop" ./collectors/gvisor-trace.sh stop "$TRACE_PID"
  [ "$LAST_STAGE_STATUS" = "succeeded" ] || echo "gvisor_trace_stop" >> "$OBS_FLAG"
  TRACE_PID=""
fi

echo "[*] extracting signals..."
run_stage "signal_extraction" ./analyze.sh "$LOGDIR"
[ "$LAST_STAGE_STATUS" = "succeeded" ] || echo "[!] signal extraction failed -- raw logs are still intact in $LOGDIR"

echo "[+] done: $LOGDIR"
ls -la "$LOGDIR"
# cleanup() runs next via the EXIT trap.
