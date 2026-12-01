#!/usr/bin/env bash
set -euo pipefail

MAPPER="${HYENA_LUKS_MAPPER:-hyena-quarantine}"
MOUNT_POINT="${HYENA_QUARANTINE_MOUNT:-/var/lib/hyena/quarantine}"
CONTAINER="${HYENA_LUKS_CONTAINER:-/var/lib/hyena-volumes/quarantine.luks}"

fail() {
  printf 'blocked: %s\n' "$1" >&2
  exit 2
}

[[ "$(id -u)" == "0" ]] || fail "root privileges are required"
[[ "$(uname -s)" == "Linux" ]] || fail "Linux is required"
! grep -Eqi '(microsoft|wsl)' /proc/sys/kernel/osrelease || fail "WSL detected"
[[ ! -e /.dockerenv && ! -e /run/.containerenv ]] || fail "container detected"
! findmnt -rn -t 9p,cifs,drvfs,fuseblk,nfs,nfs4,smb3 | grep -q . || fail "shared mount detected"
[[ ! -S /var/run/docker.sock ]] || fail "Docker socket detected"
for unit in docker.service docker.socket containerd.service; do
  state="$(systemctl is-enabled "$unit" 2>/dev/null || true)"
  [[ "$state" == "masked" || "$state" == "not-found" ]] || fail "$unit is not masked"
  ! systemctl is-active --quiet "$unit" || fail "$unit is active"
done
ufw status verbose | grep -Eqi '^Default:[[:space:]]+deny \(incoming\), deny \(outgoing\)' ||
  fail "UFW defaults are not deny/deny"
cryptsetup isLuks --type luks2 "$CONTAINER" || fail "LUKS2 container missing"
cryptsetup status "$MAPPER" >/dev/null 2>&1 || fail "encrypted mapper is locked"
mountpoint -q "$MOUNT_POINT" || fail "quarantine is not mounted"
OPTIONS="$(findmnt -no OPTIONS --target "$MOUNT_POINT")"
for option in nodev noexec nosuid; do
  printf '%s\n' "$OPTIONS" | grep -qw "$option" || fail "$option is missing"
done
[[ "$(stat -c '%U:%G:%a' "$MOUNT_POINT")" == "root:root:700" ]] ||
  fail "quarantine permissions are not 0700 root:root"
for directory in "$MOUNT_POINT/data" "$MOUNT_POINT/data/artifacts" "$MOUNT_POINT/data/results"; do
  [[ "$(stat -c '%U:%G:%a' "$directory")" == "root:root:700" ]] ||
    fail "$directory permissions are not 0700 root:root"
done
if [[ -d /root/hyena-keys ]] && find /root/hyena-keys -type f -print -quit | grep -q .; then
  fail "persistent VM key detected"
fi
if [[ -f /etc/crypttab ]] && grep -Eq "^[[:space:]]*${MAPPER}[[:space:]]" /etc/crypttab; then
  fail "persistent crypttab entry detected"
fi

GENERATED_AT="$(date -u +'%Y-%m-%dT%H:%M:%SZ')"
cat <<JSON
{"schema_version":1,"environment":"dedicated-linux-analysis-vm","generated_at":"$GENERATED_AT","synthetic_only":true,"actual_data_allowed":false,"linux_vm":true,"wsl_absent":true,"container_runtime_absent":true,"host_mounts_absent":true,"docker_socket_absent":true,"docker_services_disabled":true,"firewall_inbound_deny":true,"firewall_outbound_deny":true,"encrypted_volume":{"luks2":true,"mapper_active":true,"mounted":true,"mount_point":"/var/lib/hyena/quarantine","mount_options":["nodev","noexec","nosuid"],"key_residency":"external-ephemeral","persistent_key_absent":true},"quarantine":{"owner":"root","group":"root","mode":"0700"}}
JSON
