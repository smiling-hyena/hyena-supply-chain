#!/usr/bin/env bash
# The encrypted quarantine volume the sandbox VM's attestation describes.
#
#   create   read a key from standard input, make (or remake) a LUKS2 volume with it,
#            open it and mount it at /var/lib/hyena/quarantine (nodev,noexec,nosuid,
#            0700 root:root). The key is never written anywhere: not to disk, not to
#            /run, not to a command line. It lives in this shell and in cryptsetup's
#            memory for the two calls that need it.
#   status   print the facts the attestation asks about, as JSON, read from the machine.
#   lock     unmount and close.
#
# The key comes from outside the VM -- scripts/provision_dast_vm.py generates it and
# streams it over the ssh session -- and is kept nowhere, which is what the attestation's
# key_residency "external-ephemeral" and persistent_key_absent mean. A volume whose key
# is gone cannot be reopened, so after a reboot `create` remakes it empty. That is the
# intended property on a disposable machine: the disk image, a snapshot, or the next
# tenant of the disk sees ciphertext.
#
# Usage (as root):  printf '%s\n' "$KEY" | quarantine-volume.sh create
set -Eeuo pipefail

CONTAINER="${HYENA_LUKS_CONTAINER:-/var/lib/hyena-volumes/quarantine.luks}"
MAPPER="${HYENA_LUKS_MAPPER:-hyena-quarantine}"
MOUNT_POINT=/var/lib/hyena/quarantine
SIZE_MIB="${HYENA_LUKS_SIZE_MIB:-8192}"
OPTIONS=nodev,noexec,nosuid

fail() {
  echo "quarantine-volume: $*" >&2
  exit 2
}

[ "$(id -u)" = 0 ] || fail "must run as root"

opened() { cryptsetup status "$MAPPER" >/dev/null 2>&1; }
mounted() { mountpoint -q "$MOUNT_POINT"; }

create() {
  command -v cryptsetup >/dev/null || fail "cryptsetup is not installed"
  local key
  IFS= read -r key || true
  [ "${#key}" -ge 32 ] || fail "expected a key of at least 32 characters on standard input"

  if opened && mounted; then
    unset key
    echo "already open and mounted"
    return
  fi
  # A container left from before a reboot was sealed with a key nobody kept. It cannot
  # be opened again, and it held nothing that outlives the machine anyway.
  if opened; then cryptsetup close "$MAPPER"; fi
  rm -f "$CONTAINER"

  install -d -m 0700 -o root -g root "$(dirname "$CONTAINER")" "$MOUNT_POINT"
  truncate -s "${SIZE_MIB}M" "$CONTAINER"
  chmod 0600 "$CONTAINER"
  printf '%s' "$key" | cryptsetup luksFormat --type luks2 --batch-mode --key-file=- "$CONTAINER"
  printf '%s' "$key" | cryptsetup open --type luks2 --key-file=- "$CONTAINER" "$MAPPER"
  unset key
  mkfs.ext4 -q -L HYENA_QUARANTINE "/dev/mapper/$MAPPER"
  mount -o "$OPTIONS" "/dev/mapper/$MAPPER" "$MOUNT_POINT"
  chown root:root "$MOUNT_POINT"
  chmod 0700 "$MOUNT_POINT"
  echo "created and mounted $MOUNT_POINT"
}

status() {
  local luks2=false mapper=false is_mounted=false options="" persistent_key_absent=true
  if [ -f "$CONTAINER" ] && cryptsetup isLuks --type luks2 "$CONTAINER" 2>/dev/null; then luks2=true; fi
  if opened; then mapper=true; fi
  if mounted; then
    is_mounted=true
    options="$(findmnt -no OPTIONS --target "$MOUNT_POINT")"
  fi
  # A key that survives a reboot defeats the point: an unlock entry, or a key file.
  if [ -f /etc/crypttab ] && grep -Eq "^[[:space:]]*${MAPPER}[[:space:]]" /etc/crypttab; then
    persistent_key_absent=false
  fi
  if ls /run/hyena-quarantine.key /etc/hyena-quarantine.key "$CONTAINER.key" >/dev/null 2>&1; then
    persistent_key_absent=false
  fi
  local owner group mode
  read -r owner group mode < <(stat -c '%U %G %a' "$MOUNT_POINT")
  printf '{"luks2": %s, "mapper_active": %s, "mounted": %s, "mount_point": "%s", "mount_options": "%s", "persistent_key_absent": %s, "quarantine": {"owner": "%s", "group": "%s", "mode": "0%s"}}\n' \
    "$luks2" "$mapper" "$is_mounted" "$MOUNT_POINT" "$options" "$persistent_key_absent" \
    "$owner" "$group" "$mode"
}

lock() {
  if mounted; then umount "$MOUNT_POINT"; fi
  if opened; then cryptsetup close "$MAPPER"; fi
  echo "locked"
}

case "${1:-}" in
  create) create ;;
  status) status ;;
  lock) lock ;;
  *) fail "usage: quarantine-volume.sh create|status|lock" ;;
esac
