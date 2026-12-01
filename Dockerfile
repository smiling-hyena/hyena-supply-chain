FROM ghcr.io/astral-sh/uv:0.11.28 AS uv

FROM python:3.12-slim AS app
COPY --from=uv /uv /uvx /bin/
WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_LINK_MODE=copy \
    PATH="/app/.venv/bin:$PATH"

COPY pyproject.toml uv.lock alembic.ini ./
COPY apps ./apps
COPY packages ./packages
COPY modules ./modules
RUN uv sync --frozen --no-dev --all-packages
COPY scripts/fetch_dashboard_fonts.py ./scripts/fetch_dashboard_fonts.py
RUN python scripts/fetch_dashboard_fonts.py

# One image, several roles. Each is a separate container with its own command,
# because they fail differently: a wedged analysis run must not stop discovery, and
# collection must be stoppable on its own.
#
#   hyena-worker poll     --database-url ...
#   hyena-worker collect  --database-url ... --artifact-store /data/quarantine
#   hyena-worker analyze  --database-url ... --artifact-store /data/quarantine \
#                         --prepared-root /data/prepared --reports-root /data/reports
#   hyena-worker reap     --database-url ...
#   hyena-dashboard-api   --host 0.0.0.0 --port 8000
#   alembic upgrade head
#
# The dashboard page is static HTML served from apps/dashboard by the API; there is
# no front-end build step to run here.
#
# Collection needs HYENA_COLLECTOR_MODE=artifact-fetch and
# HYENA_COLLECTOR_FETCH_CONFIRM=FETCH_APPROVED. Neither is set here: turning on
# continuous collection is a deployment decision, not an image default.
#
# DAST is not run from this image. It needs Linux with Docker and gVisor, which is a
# VM, and this container reaches it over the configured transport.

# The pipeline reads attacker-controlled archives. Nothing it does needs root, and a
# non-root default is one less thing a container escape inherits.
RUN useradd --create-home --uid 10001 hyena && chown -R hyena:hyena /app
USER hyena

# No default role. Starting a container with no command should print how to pick one
# rather than quietly begin collecting or analysing something.
CMD ["hyena-worker", "--help"]

# ---------------------------------------------------------------------------------
# The analysis-plane pod: one container, `hyena-pod`. Live it runs on the GCE analysis
# VM; the same image also runs as a hosted Pod, which is where the one-container shape
# came from -- no Docker inside, so the roles above cannot be separate containers and
# Postgres cannot be a sibling. This stage runs the whole analysis plane from one entry
# point (apps/worker/src/hyena_worker/pod.py): Postgres with its data on the workspace
# volume, the daemons and the dashboard, and the ssh route to the DAST VM (through IAP,
# or its internal address with HYENA_DAST_ROUTE=internal).
#
# It starts as root only to set the machine up -- volume ownership, secret files,
# Postgres as its own user. Every daemon runs as hyena.
#
#   docker build --target pod -t hyena-pod .
FROM app AS pod
USER root
# postgresql-common would create and start a cluster of its own; hyena-pod makes the
# one it uses on the volume. PostgreSQL 16 is the version CI and the compose file run.
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates curl gnupg netcat-openbsd openssh-client openssl; \
    install -d /usr/share/postgresql-common/pgdg /etc/postgresql-common; \
    echo 'create_main_cluster = false' > /etc/postgresql-common/createcluster.conf; \
    curl -fsSL https://www.postgresql.org/media/keys/ACCC4CF8.asc \
      -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc; \
    . /etc/os-release; \
    echo "deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc] https://apt.postgresql.org/pub/repos/apt ${VERSION_CODENAME}-pgdg main" \
      > /etc/apt/sources.list.d/pgdg.list; \
    curl -fsSL https://packages.cloud.google.com/apt/doc/apt-key.gpg \
      | gpg --dearmor -o /usr/share/keyrings/cloud.google.gpg; \
    echo "deb [signed-by=/usr/share/keyrings/cloud.google.gpg] https://packages.cloud.google.com/apt cloud-sdk main" \
      > /etc/apt/sources.list.d/google-cloud-sdk.list; \
    apt-get update; \
    apt-get install -y --no-install-recommends postgresql-16 google-cloud-cli; \
    rm -rf /var/lib/apt/lists/*

# The operator scripts (preflight, provisioning, the cycle runner) run from here too.
COPY --chown=hyena:hyena scripts ./scripts
COPY infra/runpod/hyena-iap-proxy /usr/local/bin/hyena-iap-proxy
RUN chmod 0755 /usr/local/bin/hyena-iap-proxy

EXPOSE 8000
ENTRYPOINT ["hyena-pod"]
CMD []
