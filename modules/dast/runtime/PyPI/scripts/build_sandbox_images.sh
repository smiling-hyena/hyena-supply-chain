#!/usr/bin/env bash
set -Eeuo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IMAGE_REPOSITORY="${PYPI_SANDBOX_IMAGE_REPOSITORY:-dast-pypi-sandbox}"
VERSIONS="${PYPI_SANDBOX_PYTHON_VERSIONS:-3.8 3.9 3.10 3.11 3.12 3.13}"

for version in $VERSIONS; do
  image="${IMAGE_REPOSITORY}:${version}"
  echo "[pypi-sandbox] building ${image}"
  docker build \
    --build-arg "PYTHON_VERSION=${version}" \
    --tag "$image" \
    --file "$REPO_ROOT/PyPI/sandbox/Dockerfile" \
    "$REPO_ROOT/PyPI/sandbox"
done
