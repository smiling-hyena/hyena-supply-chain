# node:20-slim plus the downloader tools (curl, wget, dnsutils, ...), the
# sinkhole CA in the system store and the "dev" user, built once with the
# network by build-base.sh. Everything below is built by run.sh with
# --network=none, so nothing here may fetch anything.
FROM dast-npm/base:1
WORKDIR /
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
# Trust the netsim sinkhole's cert so TLS clients that verify certificates
# (Node's https module does, by default) don't bail out before sending any
# application data -- Node uses its own bundled CA list, not the system
# store, so NODE_EXTRA_CA_CERTS is the only way to add this without
# --insecure-style flags the target package won't be passing anyway.
COPY netsim-ca.pem /netsim-ca.pem
ENV NODE_EXTRA_CA_CERTS=/netsim-ca.pem
# The same CA in the system store, for curl/wget, is installed by
# base.Dockerfile: update-ca-certificates belongs to the provisioning build.

# Node-level instrumentation (process.env access, eval/Function/vm/require,
# base64 decode -- see sandbox/instrument/hook.cjs) that gvisor-trace.json's
# syscall tracing can't see because none of it crosses a syscall boundary.
# NODE_OPTIONS is inherited by every Node process npm spawns for lifecycle
# scripts, not just npm's own process -- hook.cjs suppresses logging for npm
# itself so only the target package's own behavior is recorded.
# The whole directory, not one COPY per file. Listing them by name meant that a
# new module simply never reached the image: require-probe.js was split and now
# requires entry-resolve.cjs, nobody added a line for it, and every npm run
# failed with "Cannot find module './entry-resolve.cjs'" --
# every single npm DAST run. Its own unit tests kept passing the
# whole time, because they run against the checkout, where the file is there.
#
# Tests are then removed rather than never copied: they are the one thing in this
# directory that must not be inside the analysis sandbox, and deleting them in
# the same layer keeps that explicit instead of relying on the next person to
# remember which pattern to exclude.
COPY instrument/ /instrument/
RUN rm -f /instrument/*.test.cjs /instrument/*.test.js
ENV NODE_OPTIONS=--require=/instrument/hook.cjs
# Stand-ins for common modules a package requires without declaring them (sandbox/stubs/README.md).
# NODE_PATH is searched only after the package's own node_modules, so a module the package really
# installed always wins. Outside /instrument on purpose: hook.cjs treats /instrument as the harness
# and would drop a stub's network call; it skips /opt/dast-stubs frames instead, so the call is
# attributed to the package code that made it.
COPY stubs/ /opt/dast-stubs/
RUN rm -f /opt/dast-stubs/*.test.cjs /opt/dast-stubs/README.md
ENV NODE_PATH=/opt/dast-stubs
ENV DAST_STUB_DIR=/opt/dast-stubs
ENV DAST_ENV_ACCESS_LOG=/tmp/.dast-env-access.log
ENV DAST_CODE_EXEC_LOG=/tmp/.dast-code-exec.log
ENV DAST_NET_ACCESS_LOG=/tmp/.dast-net-access.log

# Canary credentials, one per common service. Fake values marked DASTCANARY;
# the extractor looks for these exact strings in sinkholed requests and
# checks whether each went to its own service or somewhere else
# (analysis/extractor/signals_canary.go, which must list the same values --
# TestCanariesMatchDockerfile enforces it). ENV rather than entrypoint.sh so the
# post-install probe, a separate `docker exec`, sees them too.
ENV OPENAI_API_KEY=sk-DASTCANARYopenai0f3a9c2e1b4d6f8a0c2e4f6a \
    ANTHROPIC_API_KEY=sk-ant-DASTCANARYanthropic7c1e3b5d9f2a4c6e8b0d \
    GITHUB_TOKEN=ghp_DASTCANARYgithub4e6a8c0e2b4d6f8a0c2e4f \
    NPM_TOKEN=npm_DASTCANARYnpm1b3d5f7a9c1e3b5d7f9a1c3e5 \
    STRIPE_SECRET_KEY=sk_test_DASTCANARYstripe2c4e6a8b0d2f4a6c8e0b \
    AWS_ACCESS_KEY_ID=AKIADASTCANARY0000AB \
    AWS_SECRET_ACCESS_KEY=dASTCanary/DoNotUse+7f3a9c2e1b4d6f8a0c2e4f6a8b0c2e4f6a8b0c2e

# run.sh mounts the selected workdir and home and provides that run's passwd
# file. Remove the old fixed paths from the visible image so a package cannot
# identify the sandbox by checking whether /app or /home/dev exists.
RUN rm -rf /app /home/dev
USER 1000:1000

ENTRYPOINT ["/entrypoint.sh"]
