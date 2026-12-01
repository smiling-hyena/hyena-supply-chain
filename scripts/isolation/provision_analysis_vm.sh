#!/usr/bin/env bash
set -euo pipefail

KEY_FILE="${1:-/run/hyena-quarantine.key}"
MANAGEMENT_CIDR="${2:-}"
MANAGEMENT_HOST="${3:-}"
CONTAINER="${HYENA_LUKS_CONTAINER:-/var/lib/hyena-volumes/quarantine.luks}"
MAPPER="${HYENA_LUKS_MAPPER:-hyena-quarantine}"
MOUNT_POINT="${HYENA_QUARANTINE_MOUNT:-/var/lib/hyena/quarantine}"
SIZE_MIB="${HYENA_LUKS_SIZE_MIB:-8192}"
CONFIRMATION="PROVISION_SYNTHETIC_ANALYSIS_VM"

fail() {
  printf 'blocked: %s\n' "$1" >&2
  exit 2
}

[[ "$(id -u)" == "0" ]] || fail "root privileges are required"
[[ "${HYENA_PROVISION_CONFIRM:-}" == "$CONFIRMATION" ]] || fail "exact confirmation is required"
[[ -n "$MANAGEMENT_CIDR" ]] || fail "management CIDR is required"
[[ -n "$MANAGEMENT_HOST" ]] || fail "management host address is required"
[[ "$(uname -s)" == "Linux" ]] || fail "Linux is required"
! grep -Eqi '(microsoft|wsl)' /proc/sys/kernel/osrelease || fail "WSL is forbidden"
[[ ! -e /.dockerenv && ! -e /run/.containerenv ]] || fail "container execution is forbidden"
command -v cryptsetup >/dev/null || fail "cryptsetup must already be installed"
command -v ufw >/dev/null || fail "ufw must already be installed"
case "$KEY_FILE" in /run/*) ;; *) fail "key must be injected below /run" ;; esac
[[ -f "$KEY_FILE" && ! -L "$KEY_FILE" ]] || fail "ephemeral key file is missing"
[[ "$(stat -c '%U:%G:%a' "$KEY_FILE")" == "root:root:600" ]] ||
  fail "ephemeral key must be 0600 root:root"
trap 'shred -u "$KEY_FILE" 2>/dev/null || rm -f "$KEY_FILE"' EXIT

if findmnt -rn -t 9p,cifs,drvfs,fuseblk,nfs,nfs4,smb3 | grep -q .; then
  fail "host or network filesystem mount detected"
fi
systemctl mask --now docker.service docker.socket containerd.service >/dev/null 2>&1 || true
if systemctl is-active --quiet docker.service docker.socket containerd.service; then
  fail "container services remain active after masking"
fi
rm -f /var/run/docker.sock
[[ ! -S /var/run/docker.sock ]] || fail "Docker socket must be absent before provisioning"
ufw --force reset >/dev/null
ufw default deny incoming >/dev/null
ufw default deny outgoing >/dev/null
ufw allow from "$MANAGEMENT_CIDR" to any port 22 proto tcp >/dev/null
# Multipass opens a new SSH session for each command. Permit only SSH response traffic back to the
# Default Switch host address; all other VM egress remains denied.
ufw allow out to "$MANAGEMENT_HOST" proto tcp >/dev/null
ufw --force enable >/dev/null

install -d -m 0700 -o root -g root "$(dirname "$CONTAINER")" "$MOUNT_POINT"
created=false
if [[ ! -e "$CONTAINER" ]]; then
  truncate -s "${SIZE_MIB}M" "$CONTAINER"
  chmod 0600 "$CONTAINER"
  cryptsetup luksFormat --type luks2 --batch-mode --key-file "$KEY_FILE" "$CONTAINER"
  created=true
fi
cryptsetup isLuks --type luks2 "$CONTAINER" || fail "container is not LUKS2"
if ! cryptsetup status "$MAPPER" >/dev/null 2>&1; then
  cryptsetup open --type luks2 --key-file "$KEY_FILE" "$CONTAINER" "$MAPPER"
fi
if [[ "$created" == true ]]; then
  mkfs.ext4 -q -L HYENA_QUARANTINE "/dev/mapper/$MAPPER"
fi
if ! blkid "/dev/mapper/$MAPPER" | grep -q 'TYPE="ext4"'; then
  fail "quarantine filesystem must be ext4"
fi

sed -i "\\|^/dev/mapper/${MAPPER}[[:space:]]|d" /etc/fstab
printf '/dev/mapper/%s %s ext4 nosuid,nodev,noexec,noauto 0 2\n' "$MAPPER" "$MOUNT_POINT" >>/etc/fstab
if [[ -f /etc/crypttab ]] && grep -Eq "^[[:space:]]*${MAPPER}[[:space:]]" /etc/crypttab; then
  fail "persistent crypttab entry is forbidden"
fi
mount -o nosuid,nodev,noexec "/dev/mapper/$MAPPER" "$MOUNT_POINT"
chown root:root "$MOUNT_POINT"
chmod 0700 "$MOUNT_POINT"
install -d -m 0700 -o root -g root \
  "$MOUNT_POINT/data" "$MOUNT_POINT/data/artifacts" "$MOUNT_POINT/data/results"
printf 'SYNTHETIC_ONLY\n' >"$MOUNT_POINT/SYNTHETIC_ONLY"
chmod 0400 "$MOUNT_POINT/SYNTHETIC_ONLY"
umount "$MOUNT_POINT"
cryptsetup close "$MAPPER"
printf 'provisioned-and-locked-for-synthetic-only\n'
