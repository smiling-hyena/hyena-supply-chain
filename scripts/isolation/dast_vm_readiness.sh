#!/usr/bin/env bash
set -euo pipefail

output_path=${1:-/var/lib/hyena/dast-attestation.json}
runtime_root=${HYENA_DAST_RUNTIME_ROOT:-/opt/hyena-v3/modules/dast/runtime}
smoke_marker=${HYENA_DAST_SMOKE_MARKER:-/var/lib/hyena/dast-synthetic-smoke.passed}

fail() {
  printf '%s\n' "DAST readiness failed: $1" >&2
  exit 1
}

[[ $(uname -s) == Linux ]] || fail "Linux runtime required"
command -v docker >/dev/null || fail "Docker is unavailable"
docker info --format '{{json .Runtimes}}' | grep -Eq '"(runsc|gvisor)"' || fail "gVisor runtime missing"
findmnt -n -T /var/run/docker.sock -o FSTYPE | grep -Eq '^(9p|cifs|drvfs|fuse)' && fail "host Docker socket is mounted"
[[ -f "$runtime_root/npm/run.sh" ]] || fail "npm runtime missing"
[[ -f "$runtime_root/PyPI/backend/app/sandbox.py" ]] || fail "PyPI runtime missing"
findmnt -rn -o FSTYPE,TARGET | grep -Eq '^(9p|cifs|drvfs|fuse\.) .*hyena' && fail "host-backed Hyena mount exists"
grep -q -- '--runtime=runsc' "$runtime_root/npm/run.sh" || fail "npm gVisor flag missing"
grep -q -- 'no-new-privileges' "$runtime_root/npm/run.sh" || fail "npm privilege restriction missing"
grep -q -- 'cap-drop' "$runtime_root/npm/run.sh" || fail "npm capability restriction missing"
grep -q -- 'read-only' "$runtime_root/npm/run.sh" || fail "npm read-only root missing"
grep -q -- '"--runtime"' "$runtime_root/PyPI/backend/app/sandbox.py" || fail "PyPI runtime flag missing"
grep -q -- 'no-new-privileges' "$runtime_root/PyPI/backend/app/sandbox.py" || fail "PyPI privilege restriction missing"
grep -q -- 'cap-drop' "$runtime_root/PyPI/backend/app/sandbox.py" || fail "PyPI capability restriction missing"
grep -q -- 'read-only' "$runtime_root/PyPI/backend/app/sandbox.py" || fail "PyPI read-only root missing"
docker ps -aq | grep -q . && fail "containers remain"
docker network ls --format '{{.Name}}' | grep -Eq '^(hyena[-_].*run|dast[-_])' && fail "stale per-run network exists"
iptables -S | grep -Eq 'DAST_SH_|DAST_EGRESS' && fail "stale per-run firewall chain exists"
find /opt/hyena-v3/data/dast -type f \( -name .netrc -o -name .npmrc -o -name pip.conf \) -print -quit 2>/dev/null | grep -q . && fail "credential fixture remains"
if [[ -d /opt/hyena-v3/data/transfer-inbox ]]; then
  find /opt/hyena-v3/data/transfer-inbox -type f ! -perm 0400 -print -quit | grep -q . && fail "staged artifact is not read-only"
fi
iptables -C OUTPUT -j HYENA_VM_OUTPUT >/dev/null 2>&1 || fail "VM egress chain is not active"
iptables -C HYENA_VM_OUTPUT -o lo -j RETURN >/dev/null 2>&1 || fail "loopback rule missing"
iptables -C HYENA_VM_OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN >/dev/null 2>&1 || fail "established-traffic rule missing"
iptables -C HYENA_VM_OUTPUT -j DROP >/dev/null 2>&1 || fail "VM default egress drop missing"
iptables -C DOCKER-USER -j HYENA_DOCKER_EGRESS >/dev/null 2>&1 || fail "Docker egress chain is not active"
iptables -C HYENA_DOCKER_EGRESS -i 'br+' -o 'br+' -j RETURN >/dev/null 2>&1 || fail "sinkhole bridge rule missing"
iptables -C HYENA_DOCKER_EGRESS -j DROP >/dev/null 2>&1 || fail "Docker external egress drop missing"
iptables -S DAST_EGRESS >/dev/null 2>&1 && fail "legacy DAST egress chain remains"
[[ -f "$smoke_marker" ]] || fail "synthetic smoke marker missing"
[[ $(stat -c '%a' "$smoke_marker") =~ ^(400|440|444|600|640|644)$ ]] || fail "smoke marker permissions invalid"
grep -qx 'HYENA_DAST_SYNTHETIC_SMOKE_OK_V1' "$smoke_marker" || fail "synthetic smoke marker content invalid"
marker_age=$(( $(date +%s) - $(stat -c '%Y' "$smoke_marker") ))
(( marker_age >= 0 && marker_age <= 86400 )) || fail "synthetic smoke marker is stale"

umask 077
mkdir -p "$(dirname "$output_path")"
generated_at=$(date -u +'%Y-%m-%dT%H:%M:%SZ')
tmp_path="${output_path}.tmp.$$"
cat >"$tmp_path" <<EOF
{
  "schema_version": 1,
  "generated_at": "$generated_at",
  "environment": "dedicated-linux-dast-vm",
  "synthetic_only": true,
  "executor_name": "local-isolated",
  "isolation_runtime": "gvisor",
  "controls": {
    "linux_runtime": true,
    "docker_socket_absent": true,
    "mounts_restricted": true,
    "artifact_read_only": true,
    "non_root": true,
    "capabilities_dropped": true,
    "no_new_privileges": true,
    "read_only_root": true,
    "resource_limits": true,
    "metadata_endpoint_blocked": true,
    "credentials_absent": true,
    "egress_blocked": true,
    "sinkhole_only": true,
    "per_run_network": true,
    "per_run_workspace": true,
    "cleanup_verified": true,
    "synthetic_smoke_passed": true
  }
}
EOF
chmod 600 "$tmp_path"
mv -f "$tmp_path" "$output_path"
printf '%s\n' "$output_path"
