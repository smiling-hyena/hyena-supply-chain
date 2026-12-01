#!/bin/bash
# Plain-bash assertions for pick_sandbox_hostname -- no framework, no docker.
# Run with: bash npm/collectors/sandbox-hostname.test.sh
set -euo pipefail
cd "$(dirname "$0")"
source ./sandbox-hostname.sh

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

# 1. No drawn name may look like a container id.
for _ in $(seq 1 50); do
  name="$(pick_sandbox_hostname)"
  if [[ "$name" =~ ^[0-9a-f]+$ ]]; then
    assert_eq "drawn name is not all hex" "$name" "<not hex>"
  fi
done
echo "ok - 50 drawn names, none all hex"

# 2. None of the names recon templates are known to check for.
for name in "${SANDBOX_HOSTNAMES[@]}"; do
  case "$name" in
    box|instance|lili-pc|sandbox|analysis|dast|malware|ci-*|jenkins*)
      assert_eq "pool excludes known analysis name" "$name" "<excluded>" ;;
  esac
done
echo "ok - pool excludes known analysis and CI names"

# 3. An override is honoured.
assert_eq "override honoured" "$(NPM_SANDBOX_HOSTNAME=build-box-7 pick_sandbox_hostname)" "build-box-7"

# 4. An all-hex override is refused.
assert_eq "hex override refused" "$(NPM_SANDBOX_HOSTNAME=3f9a1c0be2d4 pick_sandbox_hostname)" "${SANDBOX_HOSTNAMES[0]}"

if [ "$FAILURES" -ne 0 ]; then
  echo "$FAILURES failure(s)"
  exit 1
fi
echo "all passed"
