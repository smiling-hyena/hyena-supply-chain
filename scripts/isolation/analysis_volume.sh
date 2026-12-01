#!/usr/bin/env bash
set -euo pipefail

ACTION="${1:-}"
KEY_FILE="${2:-/run/hyena-quarantine.key}"
CONTAINER="${HYENA_LUKS_CONTAINER:-/var/lib/hyena-volumes/quarantine.luks}"
MAPPER="${HYENA_LUKS_MAPPER:-hyena-quarantine}"
MOUNT_POINT="${HYENA_QUARANTINE_MOUNT:-/var/lib/hyena/quarantine}"

fail() {
  printf 'blocked: %s\n' "$1" >&2
  exit 2
}

[[ "$(id -u)" == "0" ]] || fail "root privileges are required"
[[ -f "$CONTAINER" ]] || fail "LUKS container is missing"
cryptsetup isLuks --type luks2 "$CONTAINER" || fail "container is not LUKS2"

case "$ACTION" in
  unlock)
    case "$KEY_FILE" in
      /run/*) ;;
      *) fail "key must be injected below /run" ;;
    esac
    [[ -f "$KEY_FILE" && ! -L "$KEY_FILE" ]] || fail "ephemeral key file is missing"
    [[ "$(stat -c '%U:%G:%a' "$KEY_FILE")" == "root:root:600" ]] ||
      fail "ephemeral key must be 0600 root:root"
    trap 'shred -u "$KEY_FILE" 2>/dev/null || rm -f "$KEY_FILE"' EXIT
    if ! cryptsetup status "$MAPPER" >/dev/null 2>&1; then
      cryptsetup open --type luks2 --key-file "$KEY_FILE" "$CONTAINER" "$MAPPER"
    fi
    mkdir -p "$MOUNT_POINT"
    if ! mountpoint -q "$MOUNT_POINT"; then
      mount -o nosuid,nodev,noexec "/dev/mapper/$MAPPER" "$MOUNT_POINT"
    fi
    findmnt -no OPTIONS --target "$MOUNT_POINT" | grep -qw nosuid || fail "nosuid is missing"
    findmnt -no OPTIONS --target "$MOUNT_POINT" | grep -qw nodev || fail "nodev is missing"
    findmnt -no OPTIONS --target "$MOUNT_POINT" | grep -qw noexec || fail "noexec is missing"
    chown root:root "$MOUNT_POINT"
    chmod 0700 "$MOUNT_POINT"
    install -d -m 0700 -o root -g root \
      "$MOUNT_POINT/data" "$MOUNT_POINT/data/artifacts" "$MOUNT_POINT/data/results"
    printf 'unlocked-for-synthetic-only\n'
    ;;
  lock)
    rm -f "$KEY_FILE"
    if mountpoint -q "$MOUNT_POINT"; then
      umount "$MOUNT_POINT"
    fi
    if cryptsetup status "$MAPPER" >/dev/null 2>&1; then
      cryptsetup close "$MAPPER"
    fi
    printf 'locked\n'
    ;;
  status)
    cryptsetup status "$MAPPER" >/dev/null 2>&1 || fail "mapper is locked"
    mountpoint -q "$MOUNT_POINT" || fail "quarantine is not mounted"
    printf 'unlocked\n'
    ;;
  *) fail "action must be unlock, lock, or status" ;;
esac
