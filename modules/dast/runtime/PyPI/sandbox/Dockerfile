ARG PYTHON_VERSION=3.12
FROM python:${PYTHON_VERSION}-slim

# Keep package code non-root, but make every supported Python version capable
# of building common sdists. More exotic SDKs remain explicit future tiers.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        cmake \
        git \
        libffi-dev \
        libssl-dev \
        ninja-build \
        pkg-config \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 analyzer \
    && useradd --uid 10001 --gid 10001 --create-home analyzer
# The user is "dev", renamed in its own layer so the apt layer above keeps
# the cache key it had: the DAST VM rebuilds this image offline and can only reuse it.
RUN groupmod -n dev analyzer && usermod -l dev -d /home/dev -m analyzer

WORKDIR /workspace
