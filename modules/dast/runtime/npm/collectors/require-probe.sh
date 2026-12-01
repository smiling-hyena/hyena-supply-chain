#!/bin/bash
# Actually require()s the package(s) npm just installed (see
# sandbox/instrument/require-probe.js) -- lifecycle scripts only cover
# malicious code that fires during install; plenty of real npm malware
# instead waits until its module is actually imported/used. Run from
# run.sh *before* fs-diff.sh, so anything this triggers is still captured
# in the filesystem diff.
#
# Deliberately NOT exempted from NODE_OPTIONS (unlike
# package-json-snapshot.sh/static-scan.sh) -- we want this instrumented.
#
# `timeout` guards a require() that blocks synchronously forever (an
# infinite loop); require-probe.js's own hard-exit timer guards the more
# common case of a required module just leaving something (a timer, a
# listener) that would otherwise keep the process alive. Each package.json
# "bin" entry npm installed gets run too (its own spawnSync timeout, 8s each)
# -- a package with several bin commands can add up. The probe now also loads
# every *other* module in the package (see require-probe.js's sweepModules),
# not just one entry point, so this has to outlast the probe's own
# HARD_EXIT_MS (120s) rather than cut it off mid-sweep and lose the JSON. The exec'd process can outlive `timeout`
# killing our client-side wait (docker exec doesn't propagate that signal
# into the container), but it's cleaned up along with everything else when
# the container itself is torn down at run end.
#
# stderr is dropped, not merged: require-probe.js's own stdout is the one
# thing that must stay valid JSON (it already captures each required
# package's own console output into the JSON itself -- see hook.cjs), and
# Node can print its own incidental warnings straight to stderr before that.
# Usage: require-probe.sh <container-name> <out-file>
set -euo pipefail
exit_code=0
timeout 150 docker exec "$1" node /instrument/require-probe.js > "$2" 2>/dev/null || exit_code=$?
# Preserve structured per-target errors even when node exits nonzero, and say which
# kind of nonzero it was. Overwriting the probe's JSON with a bare error object threw
# its per-target results away, and one "timed out or failed" label covered three
# different facts. A complete probe result whose only problem is that Node could not
# resolve an entry point (no index.js, a "main" pointing nowhere) is the package's own
# shape, not a timeout and not a fault of this sandbox. `timeout` exits 124 when it
# fires, which is what separates a real timeout from any other failure.
python3 - "$2" "$exit_code" <<'PY'
import json
import sys
from pathlib import Path

target = Path(sys.argv[1])
try:
    result = json.loads(target.read_text())
    if not isinstance(result, dict):
        raise ValueError("probe result is not an object")
except (OSError, ValueError):
    result = {"probed": [], "bin_probed": [], "error": "require_probe_missing_or_invalid_output"}
exit_code = int(sys.argv[2])
# "No entry point" is decided from the probe's own classification whatever node's
# exit code was. It used to be decided only on a nonzero exit, and the probe exits 0
# almost always, so a package with no loadable entry point was never labelled as one
# (such packages all came through as target_failed instead).
# The exit code still separates a timeout from any other failure.
if "error" not in result:
    probed = result.get("probed")
    unresolved = (
        isinstance(probed, list)
        and bool(probed)
        and all(
            isinstance(item, dict)
            and item.get("required") is not True
            # Read from the probe's own classification (sandbox/instrument/failure-kind.cjs),
            # not from "Cannot find module" in the message: that string also matches a
            # declared dependency that did not install, which is not "no entry point".
            and item.get("failure_kind") == "entry_unresolved"
            for item in probed
        )
    )
    if unresolved:
        result["error"] = "require_probe_no_entry_point"
    elif exit_code == 124:
        result["error"] = "require_probe_timed_out"
    elif exit_code != 0:
        result["error"] = "require_probe_failed:exit=%d" % exit_code
target.write_text(json.dumps(result) + "\n")
PY
