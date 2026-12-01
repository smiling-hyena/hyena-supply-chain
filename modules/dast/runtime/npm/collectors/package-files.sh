#!/bin/bash
# Lists what the package tarball carries, from the archive index alone.
#
# fs-diff.sh lists everything newer than the start marker, and npm unpacks the
# tarball after that marker -- so every file the package ships looks exactly like a
# file the package wrote. The extractor pairs fs-diff with execve to spot a payload
# that is dropped and then run, and without this list that pairing also fires when
# the sandbox simply starts the package's own shipped binary.
#
# Reading an index is not unpacking: nothing is written, nothing is executed, and the
# archive stays where it is. Failure is not fatal -- the extractor treats a missing or
# empty list as "unknown" and keeps every pairing, which is the safe direction.
# Usage: package-files.sh <tarball> <out-file>
set -euo pipefail
TARBALL="${1:?usage: package-files.sh <tarball> <out-file>}"
OUT="${2:?usage: package-files.sh <tarball> <out-file>}"

: > "$OUT"
[ -f "$TARBALL" ] || { echo "[!] no tarball to list: $TARBALL" >&2; exit 0; }
# -t only reads the index. The output is bounded so a tarball with a million
# entries cannot fill the log volume.
tar -tzf "$TARBALL" 2>/dev/null | head -c 4000000 > "$OUT" || true
echo "[*] tarball carries $(wc -l < "$OUT") entries"

# The package's own name, from its manifest, next to the list. Read to stdout
# only -- still nothing written from the archive, nothing run. The extractor
# needs it to tell a failing install script of this package from one of its
# dependencies' (npm error path /app/node_modules/<name>), and when npm rolls a
# failed install back, the name is nowhere inside the container any more.
NAME_OUT="$(dirname "$OUT")/package-name.txt"
: > "$NAME_OUT"
TOP="$(head -n 1 "$OUT" | cut -d/ -f1)"
if [ -n "$TOP" ]; then
  tar -xzOf "$TARBALL" "$TOP/package.json" 2>/dev/null | head -c 1000000 \
    | python3 -c 'import json, sys; name = json.load(sys.stdin).get("name"); print(name if isinstance(name, str) else "")' \
    > "$NAME_OUT" 2>/dev/null || : > "$NAME_OUT"
fi
