#!/bin/bash
# Packs the coverage fixtures into artifacts the analyzers can actually take.
#
# The fixtures live as source (npm/test-fixtures/, PyPI/test-fixtures/pypi/)
# rather than as checked-in tarballs and wheels, because a binary in the tree is
# a binary nobody reviews. Building them takes a few seconds and keeps what runs
# inside the sandbox reviewable as text.
#
# Outputs:
#   npm/samples/<name>-<version>.tgz   ->  cd npm && ./run.sh /samples/<file>
#   PyPI/samples/<name>-<version>.whl  ->  cd PyPI && python3 dast analyze --file samples/<file>
#
# Both builders have a fallback, because the analysis VM has neither npm nor
# python3-build on the host: the analyzers run everything inside containers, so
# nothing ever required a host toolchain before this script did. The fallbacks
# use tar and pip, which are present anywhere this repo runs.
#
# Safe to run anywhere: these fixtures only read an env var and write into
# /tmp. Analysing them still executes code, so that part belongs on the VM.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

mkdir -p npm/samples PyPI/samples

manifest_field() {
  python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])" "$1" "$2"
}

echo "[*] packing npm fixtures"
for dir in npm/test-fixtures/*/; do
  name="$(manifest_field "$dir/package.json" name)"
  version="$(manifest_field "$dir/package.json" version)"
  out="npm/samples/${name}-${version}.tgz"
  if command -v npm >/dev/null 2>&1; then
    npm pack "./$dir" --pack-destination npm/samples --silent >/dev/null
  else
    # What `npm pack` produces: a gzipped tar whose every entry sits under a
    # top-level "package/" directory. npm install treats the two identically,
    # so reproducing the layout is enough -- and it keeps this script usable on
    # a host with no Node at all.
    stage="$(mktemp -d)"
    mkdir -p "$stage/package"
    cp -R "$dir"/. "$stage/package/"
    tar -czf "$out" -C "$stage" package
    rm -rf "$stage"
  fi
  echo "    $out"
done

echo "[*] building PyPI fixtures"
for dir in PyPI/test-fixtures/pypi/*/; do
  [ -f "$dir/pyproject.toml" ] || continue
  name="$(basename "$dir")"
  if python3 -m build --version >/dev/null 2>&1; then
    # --no-isolation avoids fetching the build backend on an air-gapped VM.
    python3 -m build --wheel --no-isolation --outdir PyPI/samples "$dir" >/dev/null
  else
    # pip can drive the same PEP 517 backend without the `build` frontend.
    python3 -m pip wheel --no-deps --no-build-isolation \
      --wheel-dir PyPI/samples "$dir" >/dev/null
  fi
  echo "    $name"
done

echo
echo "npm samples:"
ls -1 npm/samples/*.tgz 2>/dev/null | sed 's/^/    /' || echo "    (none)"
echo "PyPI samples:"
ls -1 PyPI/samples/*.whl 2>/dev/null | sed 's/^/    /' || echo "    (none)"
