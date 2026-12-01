"""Run the analysis plane in one container.

The daemons were written as one process per container, the way the local compose file
runs them. The analysis plane runs them all in a single container instead: ``hyena-pod``
on the GCP analysis VM (the VM startup script), and the same image still
starts on a hosted Pod, which has no Docker inside it. Postgres cannot be a sibling
container there, and neither can each daemon. This is that container's entry point. It
runs as root only long enough to set the machine up, and everything that touches a
package runs as ``hyena``.

In order:

1. **Volume.** ``/workspace`` is the data disk (the LUKS disk on the GCP VM, a network
   volume on a hosted Pod); the queue, the quarantine and the reports live there, so their
   directories are created and owned. Collected bytes go under ``/workspace/data``, the
   only kind of root the stores accept.
2. **Secrets.** The environment carries them as values. They are written to files under
   ``/run/hyena`` that only ``hyena`` can read, and removed from the environment the
   daemons see.
3. **Postgres**, unless ``DATABASE_URL`` names another one. Data on the volume, no
   TCP listener at all, peer authentication over the socket: the database has no
   password because nothing outside this container can reach it.
4. ``alembic upgrade head``, then jobs the previous start left running go back to the queue
   (``hyena-worker recover``) -- only against this container's own database.
5. **The route to the DAST VM**, when ``HYENA_GCP_PROJECT`` is set. Its name and host key
   change every time the instance group recreates it. An ``ssh_config`` alias sends ssh
   through ``hyena-iap-proxy``, which finds the current instance, pins its host key from
   the guest attributes and connects through IAP, or to the internal address with
   ``HYENA_DAST_ROUTE=internal``. The DAST transport runs plain ssh, so nothing in it
   changes.
6. **The sandbox**, when DAST is on for ``analyze``: push the runtime to the VM, rewrite
   the trace-slot sessions, sweep orphans, write the attestation and record the VM's
   boot id (attestation mode ``auto``), then the npm and PyPI pre-flights. A failed
   sync, attestation or pre-flight stops the start rather than analysing without a
   proven sandbox; a failed trace-slot rewrite only alerts.
7. **The daemons**, restarted with a growing delay when they exit; periodic roles
   (``reap``, ``export``, ``prune`` ...) run on a cadence because each is one pass and
   done. ``sandbox-guard`` and an analysis worker exit 75 to restart the whole container.
8. On SIGTERM, the daemons stop first and Postgres last.

``poll`` and ``collect`` touch registries. They start only when named in
``HYENA_POD_ROLES`` *and* both collection keys are set, the same two keys the
collector itself checks: turning on continuous collection is a deployment decision.
"""

from __future__ import annotations

import logging
import math
import os
import shlex
import signal
import subprocess
import sys
import threading
import time
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Protocol

from hyena_worker.notify import NotifyError, post, read_webhook

LOGGER = logging.getLogger("hyena.pod")

WORKSPACE_VARIABLE = "HYENA_POD_WORKSPACE"
ROLES_VARIABLE = "HYENA_POD_ROLES"
DEFAULT_ROLES = ("analyze", "reap", "dashboard")

# The viewer's address-space cap. The analysis VM is small, has no swap, and runs
# several workers beside it; a viewer that grows unchecked can starve the machine.
DASHBOARD_MEMORY_LIMIT_MB = 3584
KNOWN_ROLES = (
    "poll",
    "collect",
    "analyze",
    "reap",
    "export",
    "restore",
    "ingest",
    "backup",
    "notify",
    "prune",
    "dashboard",
)
COLLECTING_ROLES = frozenset({"poll", "collect"})
# Retention windows an operator may shorten when the disk is small for the intake.
RETENTION_ENV = (
    ("flagged_evidence", "HYENA_POD_RETAIN_FLAGGED_EVIDENCE_HOURS"),
    ("flagged_artifact", "HYENA_POD_RETAIN_FLAGGED_ARTIFACT_HOURS"),
    ("other_artifact", "HYENA_POD_RETAIN_OTHER_ARTIFACT_HOURS"),
    # How long a finished report stays plain JSON. Reports gzip to a
    # fraction of their size and the dashboard and the exporter already read and skip .json.gz.
    ("compress_reports_after", "HYENA_POD_COMPRESS_REPORTS_AFTER_HOURS"),
)
# The prune option each RETENTION_ENV key is handed as; the rest are --retain-<key>-hours.
RETENTION_OPTIONS = {"compress_reports_after": "--compress-reports-after-hours"}
# Where prune pauses analysis and where it lets it resume, in percent of the data disk.
# Unset keeps prune's defaults (85 and 80). A threshold may need raising when DAST work
# grows faster than the disk has room for.
# And where it starts warning (default 70); a warning level that sits above the usual
# disk usage says nothing anyone acts on.
DISK_THRESHOLD_ENV = (
    ("warn", "HYENA_POD_DISK_WARN_PERCENT"),
    ("pause", "HYENA_POD_DISK_PAUSE_PERCENT"),
    ("resume", "HYENA_POD_DISK_RESUME_PERCENT"),
)
COLLECTOR_KEYS = {
    "HYENA_COLLECTOR_MODE": "artifact-fetch",
    "HYENA_COLLECTOR_FETCH_CONFIRM": "FETCH_APPROVED",
}

APP_USER = "hyena"
DATABASE_NAME = "hyena"
POSTGRES_USER = "postgres"
# Paths inside the Linux container. Posix even when this module is imported elsewhere.
POSTGRES_SOCKET_DIR = PurePosixPath("/run/postgresql")
POSTGRES_BIN = PurePosixPath(os.environ.get("HYENA_POD_PG_BIN", "/usr/lib/postgresql/16/bin"))
SECRETS_DIR = Path("/run/hyena")
# Where the image puts the repository, and the DAST runtime inside it. The pre-flight
# and the cycle runner are started from the same place.
APP_DIR = PurePosixPath("/app")
RUNTIME_ROOT = APP_DIR / "modules" / "dast" / "runtime"
PREFLIGHT_SCRIPT = APP_DIR / "scripts" / "preflight_dast.py"
ATTEST_SCRIPT = APP_DIR / "scripts" / "attest_dast_vm.py"
SYNC_SCRIPT = APP_DIR / "scripts" / "sync_runtime_to_vm.py"
# How often the Pod checks that the sandbox VM is still the machine it set up
# (hyena_worker.sandbox_guard). A replacement is otherwise noticed only when a worker's
# run fails against the missing VM.
SANDBOX_GUARD_SECONDS = 60.0
SANDBOX_GUARD = "sandbox-guard"
# An analysis worker exits with this when its sandbox plane is gone (cli.HALTED_EXIT_CODE).
HALTED_EXIT_CODE = 75
# The poller exits with this when discovery has failed pass after pass
# (cli.DISCOVERY_STALLED_EXIT_CODE). It ran long enough to settle, so the crash count
# would never reach the alert threshold; this code is reported the first time.
DISCOVERY_STALLED_EXIT_CODE = 69
ATTESTATION_MODES = ("provided", "auto")

# A local socket, peer authentication: the OS user `hyena` is the database role
# `hyena`, and nothing listens on TCP.
LOCAL_DATABASE_URL = f"postgresql+psycopg://{APP_USER}@/{DATABASE_NAME}?host={POSTGRES_SOCKET_DIR}"

# How the proxy reaches the analysis VM. `iap` from outside Google Cloud (a hosted Pod);
# `internal` from a machine in the same VPC, which also takes its credentials from the
# machine rather than from a key file.
DAST_ROUTES = ("iap", "internal")

# How many analysis workers one deployment may run. The sandbox VM registers at most
# eight trace slots, and more workers than slots only queue on the trace sockets.
MAX_ANALYZE_WORKERS = 8

# The ssh_config alias the DAST transport connects to. See hyena-iap-proxy.
DAST_HOST_ALIAS = "hyena-dast"
IAP_PROXY = "/usr/local/bin/hyena-iap-proxy"


@dataclass(frozen=True, slots=True)
class Account:
    uid: int
    gid: int
    home: Path


# The Pod is Linux; the checks and tests of this module also run on Windows hosts.
if sys.platform != "win32":
    import pwd

    def account(name: str) -> Account:
        entry = pwd.getpwnam(name)
        return Account(entry.pw_uid, entry.pw_gid, Path(entry.pw_dir))

    def chown(path: Path, owner: Account) -> None:
        os.chown(path, owner.uid, owner.gid)

    def is_root() -> bool:
        return os.geteuid() == 0

else:

    def account(name: str) -> Account:
        raise OSError("hyena-pod runs in a Linux container")

    def chown(path: Path, owner: Account) -> None:
        raise OSError("hyena-pod runs in a Linux container")

    def is_root() -> bool:
        return False


@dataclass(frozen=True, slots=True)
class Secret:
    """A value the Pod receives in its environment and the daemons receive as a file."""

    source: str
    filename: str
    pointer: str


# The attestation is not secret, but it arrives the same way a secret does: as an
# environment value, because a Pod has no volume a person can put a file on before it
# starts. Without this there is no way to turn DAST on in a Pod at all -- the entry
# point would be asked for a path that nothing could have created.
ATTESTATION_FILE = "attestation.json"

# The host injects its own credential into the Pod's environment -- RUNPOD_API_KEY, which
# can create and terminate Pods on the account. Nothing here
# needs it, so the daemons do not get it. It remains in PID 1's environment, which is
# root-owned and unreadable by the `hyena` user the daemons run as, so reaching it takes a
# root escalation inside the container rather than one bug in an archive parser.
HOST_INJECTED_PREFIX = "RUNPOD_"

SECRETS = (
    Secret("HYENA_POD_ATTESTATION_JSON", ATTESTATION_FILE, "HYENA_POD_ATTESTATION"),
    Secret("HYENA_DAST_SSH_IDENTITY_PEM", "dast-identity", "HYENA_DAST_SSH_IDENTITY"),
    Secret("HYENA_EXPORT_PASSPHRASE", "export-passphrase", "HYENA_EXPORT_PASSPHRASE_FILE"),
    Secret("DASHBOARD_PASSWORD_VALUE", "dashboard-password", "HYENA_DASHBOARD_PASSWORD_FILE"),
    Secret("HYENA_GCP_SA_KEY_JSON", "gcp-service-account.json", "GOOGLE_APPLICATION_CREDENTIALS"),
    # Anyone holding the URL can post to the channel.
    Secret("HYENA_DISCORD_WEBHOOK_URL", "discord-webhook", "HYENA_NOTIFY_WEBHOOK_FILE"),
    # A second channel for the deployment's own health -- disk, stalls, a sandbox VM that
    # could not be attested -- kept apart from verdicts so neither buries the other.
    Secret("HYENA_DISCORD_OPS_WEBHOOK_URL", "discord-ops-webhook", "HYENA_OPS_WEBHOOK_FILE"),
)
VERDICT_WEBHOOK_FILE = "discord-webhook"
OPS_WEBHOOK_FILE = "discord-ops-webhook"


def ops_webhook_file(secrets_dir: Path | None = None) -> Path:
    """Where operational alerts go: the ops channel, or the verdict channel without one.

    Falling back rather than dropping: a deployment that was never given an ops channel
    should still hear that its disk is full.
    """

    directory = secrets_dir or SECRETS_DIR
    ops = directory / OPS_WEBHOOK_FILE
    return ops if ops.exists() else directory / VERDICT_WEBHOOK_FILE


class PodConfigError(ValueError):
    """The Pod's environment does not describe a deployment this can start."""


@dataclass(frozen=True, slots=True)
class PodConfig:
    workspace: Path
    roles: tuple[str, ...]
    dashboard_port: int
    external_database: bool
    gcp_route: bool
    reap_every_seconds: float
    # The analysis worker runs DAST only when it is handed evidence and a budget. Both
    # or neither: an attestation without an approved run count is a worker that would
    # ask the safety profile for permission it cannot have, and a count without an
    # attestation is a number about a machine nobody checked.
    attestation: Path | None = None
    # "auto": the Pod writes the attestation itself from the machine each time it starts
    # (hyena_dast.sandbox_attestation), under the operator's decision.
    attestation_auto: bool = False
    dast_max_runs: int | None = None
    quarantine_quota_bytes: int | None = None
    # Retention overrides in hours, handed to prune. None keeps prune's own defaults.
    # Keys: flagged_evidence, flagged_artifact, other_artifact, compress_reports_after.
    retention_hours: tuple[tuple[str, float], ...] = ()
    # Disk thresholds in percent, handed to prune. Keys: warn, pause, resume.
    disk_thresholds: tuple[tuple[str, float], ...] = ()
    # Where finished reports go. A hosted Pod may have no persistent volume, so without this
    # the Pod's disk is the only copy and it dies with the Pod.
    export_destination: str | None = None
    export_every_seconds: float = 900.0
    # Where the viewer reads cycle bundles from. Separate from the export prefix by
    # default only when the deployment says so: a Pod exports its own results under one
    # prefix, while the reports a dashboard should show are usually the cycles that ran
    # elsewhere -- on the operator PC, against the analysis VM.
    restore_source: str | None = None
    # Where the operator stages sample bundles, and what to call the cycle they belong
    # to. A Pod cannot fetch a kept collection again, so this is how a cycle's input
    # arrives -- over the same ssh route the DAST transport uses.
    ingest_inbox: str | None = None
    ingest_cycle_id: str | None = None
    ingest_every_seconds: float = 600.0
    # How often the viewer looks for cycle bundles it has not unpacked. Slower than the
    # export cadence on purpose: a report appears in the bucket within a quarter hour of
    # being written, and nobody reads a dashboard faster than that.
    restore_every_seconds: float = 1800.0
    # The queue's position, not its results. Hourly by default: losing an hour of queue
    # state costs re-analysis, losing an hour of reports costs the reports.
    backup_every_seconds: float = 3600.0
    # One synthetic package through this deployment's own queue, once, after the daemons
    # start. Off by default: it writes a report, and a Pod taking real work should not
    # keep adding synthetic ones.
    selftest: bool = False
    selftest_timeout_seconds: float = 600.0
    # Analysis workers claiming from the same queue. More than one only helps when the
    # sandbox VM has as many trace slots (scripts/provision_dast_vm.py --trace-slots):
    # otherwise the second worker's run waits for the first one's trace socket.
    analyze_workers: int = 1
    # Reports that need a person, sent to Discord. A minute is soon enough for a
    # malicious verdict and cheap for a pass that only reads the report tree.
    notify_every_seconds: float = 60.0
    # Retention and the disk guard. Ten minutes: the guard has to catch a filling disk
    # before it fills, and a pass that finds nothing to do costs a directory listing.
    prune_every_seconds: float = 600.0
    notify_digest_seconds: float = 3600.0
    # Whether a message says how many installs a week the package gets. It is the only
    # outbound call the notify role makes, so a deployment that must stay silent towards
    # the registries turns it off.
    notify_downloads: bool = True
    # The address people open, linked from each message. The relay's, not this machine's.
    dashboard_url: str | None = None
    # Whether operational alerts have a channel of their own.
    ops_webhook: bool = False
    # How much the poller takes off each registry per pass, and how often. The
    # collector's own defaults are more than the analysis workers finish, so a
    # deployment turns them down here. Zero turns that registry's feed off.
    poll_npm: int = 25
    poll_pypi: int = 25
    poll_every_seconds: float = 300.0
    # HYENA_POD_NPM_TRIAGE=0 goes back to taking the first rows of each npm read, without
    # an image rebuild. The checkpoint fix stays either way.
    npm_triage: bool = True
    # HYENA_POD_NPM_ESTABLISHED_RESERVE: places of each npm pass kept for established
    # packages, where a taken-over maintainer account publishes.
    npm_established_reserve: int = 5
    # HYENA_DASHBOARD_LOGIN=accounts: the page is open, administrator login opens the rest.
    dashboard_login: bool = False

    @property
    def dast_enabled(self) -> bool:
        return self.attestation is not None and self.dast_max_runs is not None

    @classmethod
    def from_env(cls, environ: Mapping[str, str]) -> PodConfig:
        requested = environ.get(ROLES_VARIABLE, " ".join(DEFAULT_ROLES)).replace(",", " ")
        roles = tuple(dict.fromkeys(requested.split()))
        if not roles:
            raise PodConfigError(f"{ROLES_VARIABLE} names no role")
        unknown = [role for role in roles if role not in KNOWN_ROLES]
        if unknown:
            raise PodConfigError(f"unknown role(s) {unknown}; known: {list(KNOWN_ROLES)}")

        collecting = sorted(COLLECTING_ROLES.intersection(roles))
        if collecting:
            unset = [name for name, value in COLLECTOR_KEYS.items() if environ.get(name) != value]
            if unset:
                raise PodConfigError(
                    f"{collecting} collect from registries and need "
                    + ", ".join(f"{name}={COLLECTOR_KEYS[name]}" for name in unset)
                )

        dashboard_login = environ.get("HYENA_DASHBOARD_LOGIN", "").strip() == "accounts"
        if (
            "dashboard" in roles
            and not dashboard_login
            and not (
                environ.get("DASHBOARD_PASSWORD_VALUE")
                or environ.get("HYENA_DASHBOARD_PASSWORD_FILE")
            )
        ):
            # The dashboard is published through a public HTTPS relay. Administrator login
            # (accounts in the database) stands in for the shared password.
            raise PodConfigError(
                "dashboard needs DASHBOARD_PASSWORD_VALUE or HYENA_DASHBOARD_LOGIN=accounts"
            )
        if environ.get("HYENA_DASHBOARD_ALLOW_ANONYMOUS"):
            raise PodConfigError(
                "HYENA_DASHBOARD_ALLOW_ANONYMOUS is for viewing reports on the machine that "
                "wrote them, never on a Pod behind a public proxy"
            )

        gcp_route = bool(environ.get("HYENA_GCP_PROJECT"))
        route = environ.get("HYENA_DAST_ROUTE", "iap")
        if route not in DAST_ROUTES:
            raise PodConfigError(f"HYENA_DAST_ROUTE must be one of {list(DAST_ROUTES)}")
        if gcp_route:
            required = ["HYENA_GCP_ZONE", "HYENA_DAST_SSH_IDENTITY_PEM"]
            # A key file is how a Pod outside Google Cloud proves who it is. On a GCE
            # machine the attached service account answers from the metadata server,
            # and a copied key would be one more secret that outlives the machine.
            if route == "iap":
                required.append("HYENA_GCP_SA_KEY_JSON")
            missing = [name for name in required if not environ.get(name)]
            if missing:
                raise PodConfigError(f"the route to the analysis VM needs {missing}")

        try:
            port = int(environ.get("HYENA_POD_DASHBOARD_PORT", "8000"))
            reap_every = float(environ.get("HYENA_POD_REAP_SECONDS", "600"))
            export_every = float(environ.get("HYENA_POD_EXPORT_SECONDS", "900"))
            restore_every = float(environ.get("HYENA_POD_RESTORE_SECONDS", "1800"))
            restore_source = environ.get("HYENA_POD_RESTORE_SOURCE")
            ingest_inbox = environ.get("HYENA_POD_INGEST_INBOX")
            ingest_cycle_id = environ.get("HYENA_POD_INGEST_CYCLE_ID")
            ingest_every = float(environ.get("HYENA_POD_INGEST_SECONDS", "600"))
            selftest_timeout = float(environ.get("HYENA_POD_SELFTEST_TIMEOUT", "600"))
            backup_every = float(environ.get("HYENA_POD_BACKUP_SECONDS", "3600"))
            analyze_workers = int(environ.get("HYENA_POD_ANALYZE_WORKERS", "1"))
            notify_every = float(environ.get("HYENA_POD_NOTIFY_SECONDS", "60"))
            prune_every = float(environ.get("HYENA_POD_PRUNE_SECONDS", "600"))
            notify_digest = float(environ.get("HYENA_POD_NOTIFY_DIGEST_SECONDS", "3600"))
            notify_downloads = environ.get("HYENA_POD_NOTIFY_DOWNLOADS", "").strip() != "0"
            poll_npm = int(environ.get("HYENA_POD_POLL_NPM", "25"))
            poll_pypi = int(environ.get("HYENA_POD_POLL_PYPI", "25"))
            poll_every = float(environ.get("HYENA_POD_POLL_SECONDS", "300"))
            npm_reserve = int(environ.get("HYENA_POD_NPM_ESTABLISHED_RESERVE", "5"))
            max_runs = environ.get("HYENA_POD_DAST_MAX_RUNS")
            dast_max_runs = int(max_runs) if max_runs else None
            quota = environ.get("HYENA_POD_QUARANTINE_QUOTA_BYTES")
            quarantine_quota_bytes = int(quota) if quota else None
            retention_hours = tuple(
                (key, float(value))
                for key, name in RETENTION_ENV
                if (value := environ.get(name, "").strip())
            )
            disk_thresholds = tuple(
                (key, float(value))
                for key, name in DISK_THRESHOLD_ENV
                if (value := environ.get(name, "").strip())
            )
        except ValueError as error:
            raise PodConfigError(f"not a number: {error}") from error
        # A zero window would delete an archive before its analysis finished reading it.
        if any(not math.isfinite(hours) or hours <= 0 for _, hours in retention_hours):
            raise PodConfigError("retention hours must be positive")
        if any(
            not math.isfinite(percent) or not 0 < percent < 100 for _, percent in disk_thresholds
        ):
            raise PodConfigError("disk thresholds must be between 0 and 100 percent")

        attestation_mode = environ.get("HYENA_POD_ATTESTATION_MODE", "provided").strip()
        if attestation_mode not in ATTESTATION_MODES:
            raise PodConfigError(f"HYENA_POD_ATTESTATION_MODE must be one of {ATTESTATION_MODES}")
        attestation_auto = attestation_mode == "auto"
        attestation_path = environ.get("HYENA_POD_ATTESTATION")
        if attestation_auto:
            if attestation_path or environ.get("HYENA_POD_ATTESTATION_JSON"):
                # Two sources for one fact is how a stale file ends up describing a new
                # machine; the automatic mode writes its own.
                raise PodConfigError(
                    "HYENA_POD_ATTESTATION_MODE=auto writes the attestation itself; "
                    "do not also pass HYENA_POD_ATTESTATION or HYENA_POD_ATTESTATION_JSON"
                )
            attestation_path = str(SECRETS_DIR / ATTESTATION_FILE)
        elif not attestation_path and environ.get("HYENA_POD_ATTESTATION_JSON"):
            # Materialized from the environment before the daemons start, like the
            # secrets, so a Pod can be handed an approved attestation at deploy time.
            attestation_path = str(SECRETS_DIR / ATTESTATION_FILE)
        attestation = Path(attestation_path) if attestation_path else None
        if (attestation is None) != (dast_max_runs is None):
            raise PodConfigError(
                "HYENA_POD_ATTESTATION and HYENA_POD_DAST_MAX_RUNS go together: evidence "
                "without an approved run count, or a count about a machine nobody checked"
            )
        if dast_max_runs is not None and dast_max_runs <= 0:
            raise PodConfigError("HYENA_POD_DAST_MAX_RUNS must be positive")
        if not 1 <= analyze_workers <= MAX_ANALYZE_WORKERS:
            raise PodConfigError(
                f"HYENA_POD_ANALYZE_WORKERS must be between 1 and {MAX_ANALYZE_WORKERS}"
            )
        if dast_max_runs is not None and dast_max_runs < analyze_workers:
            # Each worker counts its own runs against its share; a share of zero is a
            # worker that would refuse every sandbox run.
            raise PodConfigError(
                "HYENA_POD_DAST_MAX_RUNS must be at least HYENA_POD_ANALYZE_WORKERS"
            )
        if attestation is not None and not gcp_route:
            # The attestation describes the sandbox VM; without the route there is no
            # way to reach it, so DAST would fail once per package instead of never
            # starting.
            raise PodConfigError(
                "HYENA_POD_ATTESTATION needs the route to the analysis VM "
                "(HYENA_GCP_PROJECT and the rest)"
            )

        if poll_npm < 0 or poll_pypi < 0:
            raise PodConfigError("HYENA_POD_POLL_NPM and HYENA_POD_POLL_PYPI must not be negative")
        npm_triage = environ.get("HYENA_POD_NPM_TRIAGE", "1").strip() != "0"
        if npm_reserve < 0:
            raise PodConfigError("HYENA_POD_NPM_ESTABLISHED_RESERVE must not be negative")
        if poll_every <= 0:
            raise PodConfigError("HYENA_POD_POLL_SECONDS must be positive")
        if "poll" in roles and poll_npm == 0 and poll_pypi == 0:
            # A poller that reads nothing would still look like collection was on.
            raise PodConfigError(
                "poll with HYENA_POD_POLL_NPM=0 and HYENA_POD_POLL_PYPI=0 collects nothing; "
                "leave poll out of HYENA_POD_ROLES instead"
            )

        if "ingest" in roles:
            if not (ingest_inbox and ingest_cycle_id):
                raise PodConfigError(
                    "ingest needs HYENA_POD_INGEST_INBOX and HYENA_POD_INGEST_CYCLE_ID"
                )
            if not environ.get("HYENA_EXPORT_PASSPHRASE"):
                # The bundle is encrypted with the same passphrase the export uses.
                raise PodConfigError("ingest needs HYENA_EXPORT_PASSPHRASE")
            if ":" in ingest_inbox and not gcp_route:
                # An inbox on the analysis VM is reached by the ssh route, and that route
                # is what HYENA_GCP_PROJECT and the rest build.
                raise PodConfigError(
                    "ingest from an ssh inbox needs the route to the analysis VM "
                    "(HYENA_GCP_PROJECT and the rest)"
                )

        dashboard_url = environ.get("HYENA_POD_DASHBOARD_URL") or None
        if dashboard_url is not None and not dashboard_url.startswith("https://"):
            raise PodConfigError("HYENA_POD_DASHBOARD_URL must be an https address")
        if "notify" in roles:
            if not environ.get("HYENA_DISCORD_WEBHOOK_URL"):
                raise PodConfigError("notify needs HYENA_DISCORD_WEBHOOK_URL")
            if notify_every <= 0 or notify_digest <= 0:
                raise PodConfigError("notify cadences must be positive")

        export_destination = environ.get("HYENA_POD_EXPORT_DESTINATION")
        restore_from = environ.get("HYENA_POD_RESTORE_SOURCE") or export_destination
        # `restore` reads a bucket prefix the way the other two write one, so it needs
        # the same two settings -- a prefix and the passphrase -- and nothing else.
        uploading = sorted({"export", "backup", "restore"}.intersection(roles))
        if uploading:
            prefix = restore_from if uploading == ["restore"] else export_destination
            if not prefix:
                raise PodConfigError(
                    f"{uploading} need HYENA_POD_EXPORT_DESTINATION (a gs:// prefix)"
                )
            if not prefix.startswith("gs://"):
                raise PodConfigError("HYENA_POD_EXPORT_DESTINATION must be a gs:// URI")
            if restore_from and not restore_from.startswith("gs://"):
                raise PodConfigError("HYENA_POD_RESTORE_SOURCE must be a gs:// URI")
            if not environ.get("HYENA_EXPORT_PASSPHRASE"):
                # Reports quote attack code and the queue names packages under analysis.
                # An unencrypted upload puts both in a bucket an abuse scanner reads and
                # an operator without the key can open.
                raise PodConfigError(f"{uploading} need HYENA_EXPORT_PASSPHRASE")
            if not gcp_route:
                raise PodConfigError(f"{uploading} upload with gcloud and need the GCP credentials")

        return cls(
            workspace=Path(environ.get(WORKSPACE_VARIABLE, "/workspace")),
            roles=roles,
            dashboard_port=port,
            external_database=bool(environ.get("DATABASE_URL")),
            gcp_route=gcp_route,
            reap_every_seconds=reap_every,
            attestation=attestation,
            attestation_auto=attestation_auto,
            dast_max_runs=dast_max_runs,
            quarantine_quota_bytes=quarantine_quota_bytes,
            retention_hours=retention_hours,
            disk_thresholds=disk_thresholds,
            export_destination=export_destination,
            export_every_seconds=export_every,
            restore_source=restore_source,
            restore_every_seconds=restore_every,
            ingest_inbox=ingest_inbox,
            ingest_cycle_id=ingest_cycle_id,
            ingest_every_seconds=ingest_every,
            backup_every_seconds=backup_every,
            selftest=environ.get("HYENA_POD_SELFTEST", "") == "1",
            selftest_timeout_seconds=selftest_timeout,
            analyze_workers=analyze_workers,
            notify_every_seconds=notify_every,
            ops_webhook=bool(environ.get("HYENA_DISCORD_OPS_WEBHOOK_URL")),
            prune_every_seconds=prune_every,
            notify_digest_seconds=notify_digest,
            notify_downloads=notify_downloads,
            dashboard_url=dashboard_url,
            poll_npm=poll_npm,
            poll_pypi=poll_pypi,
            poll_every_seconds=poll_every,
            npm_triage=npm_triage,
            npm_established_reserve=npm_reserve,
            dashboard_login=dashboard_login,
        )

    # Below a `data/` directory: the artifact store, the DAST work root and the
    # OpenSSF draft writer all refuse a root that is not, so collected bytes cannot be
    # pointed at an arbitrary path. The volume layout follows that rule rather than
    # the other way round.
    @property
    def data(self) -> Path:
        return self.workspace / "data"

    @property
    def quarantine(self) -> Path:
        return self.data / "quarantine"

    @property
    def prepared(self) -> Path:
        return self.data / "prepared"

    @property
    def extracted(self) -> Path:
        """Where a carried extraction lands, for the packages whose bytes cannot be opened."""

        return self.data / "extracted"

    @property
    def reports(self) -> Path:
        return self.data / "reports"

    @property
    def logs(self) -> Path:
        return self.workspace / "logs"

    @property
    def preflight_root(self) -> Path:
        """Where the pre-flight fixture runs and leaves its report.

        Under ``data/`` because the pre-flight opens an artifact store of its own, and
        that refuses any other root.
        """

        return self.data / "preflight"

    @property
    def dast_work_root(self) -> Path:
        return self.data / "dast-work"

    @property
    def pause_file(self) -> Path:
        return self.workspace / "paused"

    @property
    def postgres_data(self) -> Path:
        return self.workspace / "postgres" / "data"

    def app_directories(self) -> tuple[Path, ...]:
        return (
            self.data,
            self.quarantine,
            self.prepared,
            self.extracted,
            self.reports,
            self.logs,
            self.preflight_root,
            self.dast_work_root,
            self.workspace / "backups",
        )


@dataclass(frozen=True, slots=True)
class Daemon:
    name: str
    command: tuple[str, ...]
    # One pass and done, repeated on this cadence, instead of kept running.
    every_seconds: float | None = None


def dast_run_share(config: PodConfig) -> int | None:
    """The sandbox runs one worker may make.

    The approval is for the deployment, and each worker counts only its own runs, so the
    budget is divided rather than handed to every worker whole: N workers each allowed
    the full count could together run N times what was approved. The remainder of the
    division is left unused rather than given to one worker.
    """

    if config.dast_max_runs is None:
        return None
    return config.dast_max_runs // config.analyze_workers


def _analyze_command(config: PodConfig) -> tuple[str, ...]:
    """The analysis worker's argv, with the sandbox attached when there is one.

    Without the DAST flags the worker analyses statically and says so at startup. That
    was the Pod's only behaviour until now -- the image had no way to hand the worker an
    attestation, a pre-flight report or a run budget, so a Pod deployment produced
    verdicts with no execution behind them while the cycle runner produced observed
    ones.
    """

    command = [
        "hyena-worker",
        "analyze",
        "--artifact-store",
        str(config.quarantine),
        "--prepared-root",
        str(config.prepared),
        "--reports-root",
        str(config.reports),
        # The same path an operator or the budget automation touches to stop
        # the queue from draining into verdicts no sandbox informed.
        "--pause-file",
        str(config.pause_file),
    ]
    if config.quarantine_quota_bytes is not None:
        command += ["--artifact-store-quota-bytes", str(config.quarantine_quota_bytes)]
    if config.dast_enabled:
        assert config.attestation is not None and config.dast_max_runs is not None
        command += [
            "--attestation",
            str(config.attestation),
            "--preflight-report",
            str(config.preflight_root / "preflight-npm.json"),
            "--dast-runtime-root",
            str(RUNTIME_ROOT),
            "--dast-work-root",
            str(config.dast_work_root),
            "--dast-max-runs",
            str(dast_run_share(config)),
        ]
    return tuple(command)


def _export_command(config: PodConfig) -> tuple[str, ...]:
    """One export pass, repeated on a cadence like ``reap``.

    ``--artifact-store`` is passed so the exporter knows which tree is the quarantine
    and can refuse anything inside it. It does not read from it.
    """

    assert config.export_destination is not None
    return (
        "hyena-worker",
        "export",
        "--reports-root",
        str(config.reports),
        "--export-destination",
        config.export_destination,
        "--export-state",
        str(config.workspace / "export-state.json"),
        "--export-passphrase-file",
        str(SECRETS_DIR / "export-passphrase"),
        "--preflight-root",
        str(config.preflight_root),
        # The daemons' logs leave with the reports. The host's API may serve no logs and the
        # Pod has no shell, so this is the only way to read a deployment that goes quiet.
        "--log-root",
        str(config.logs),
        "--artifact-store",
        str(config.quarantine),
    )


def _ingest_command(config: PodConfig) -> tuple[str, ...]:
    """One import pass. Repeated on a cadence so bundles staged later are picked up.

    The alternative was a one-shot at start-up, which would mean restarting the Pod every
    time the operator stages another batch -- and a restart is what loses the container
    disk.
    """

    assert config.ingest_inbox is not None and config.ingest_cycle_id is not None
    return (
        "hyena-worker",
        "ingest",
        "--ingest-inbox",
        config.ingest_inbox,
        "--ingest-cycle-id",
        config.ingest_cycle_id,
        "--ingest-state",
        str(config.workspace / "ingest-state.json"),
        # Below data/, next to the quarantine: the preparer refuses to adopt a tree
        # outside the approved boundary.
        "--extracted-root",
        str(config.extracted),
        "--export-passphrase-file",
        str(SECRETS_DIR / "export-passphrase"),
        "--artifact-store",
        str(config.quarantine),
    )


def _restore_command(config: PodConfig) -> tuple[str, ...]:
    """One restore pass. Brings exported cycle reports onto this Pod's report tree.

    A Pod has no way in -- no shell, no ssh, no reachable database -- so this is how a
    dashboard here comes to hold the reports of a cycle that ran somewhere else. It is
    also what makes the viewer survive its own disk: the container disk is not durable,
    and a reclaimed Pod would otherwise come back empty.

    The report tree is the same one the analysis worker writes and the exporter reads.
    That is deliberate: a restored report and a locally produced one are the same kind of
    file, and the dashboard should not have to know which is which.
    """

    source = config.restore_source or config.export_destination
    assert source is not None
    return (
        "hyena-worker",
        "restore",
        "--reports-root",
        str(config.reports),
        "--export-destination",
        source,
        "--export-passphrase-file",
        str(SECRETS_DIR / "export-passphrase"),
        "--restore-state",
        str(config.workspace / "restore-state.json"),
    )


def _notify_command(config: PodConfig) -> tuple[str, ...]:
    """One notification pass. Reads the report tree; writes only its own state file."""

    command = [
        "hyena-worker",
        "notify",
        "--reports-root",
        str(config.reports),
        "--notify-state",
        str(config.workspace / "notify-state.json"),
        "--notify-webhook-file",
        str(SECRETS_DIR / "discord-webhook"),
        "--notify-digest-seconds",
        str(config.notify_digest_seconds),
    ]
    if not config.notify_downloads:
        command.append("--no-download-counts")
    if config.dashboard_url:
        command += ["--dashboard-url", config.dashboard_url]
    return tuple(command)


def _prune_command(config: PodConfig) -> tuple[str, ...]:
    """One retention pass over this volume. Reports are compressed, never deleted."""

    command = [
        "hyena-worker",
        "prune",
        "--workspace",
        str(config.workspace),
        "--reports-root",
        str(config.reports),
        "--prepared-root",
        str(config.prepared),
        "--extracted-root",
        str(config.extracted),
        "--dast-work-root",
        str(config.dast_work_root),
        "--artifact-store",
        str(config.quarantine),
        "--pause-file",
        str(config.pause_file),
        "--export-state",
        str(config.workspace / "export-state.json"),
        # Disk and stall alerts go to the ops channel when this deployment has one.
        "--alert-webhook-file",
        str(SECRETS_DIR / (OPS_WEBHOOK_FILE if config.ops_webhook else VERDICT_WEBHOOK_FILE)),
        # The container's root sits on the host's boot disk, next to the images.
        "--system-disk-path",
        "/",
        # Where the relay role keeps its downloads (prepare_relay); absent is skipped.
        "--pypi-relay-cache",
        str(config.data / "pypi-relay" / "cache"),
    ]
    if "notify" in config.roles:
        command += ["--notify-state", str(config.workspace / "notify-state.json")]
    for key, hours in config.retention_hours:
        option = RETENTION_OPTIONS.get(key, f"--retain-{key.replace('_', '-')}-hours")
        command += [option, str(hours)]
    for key, percent in config.disk_thresholds:
        command += [f"--disk-{key}-percent", str(percent)]
    return tuple(command)


def _collect_command(config: PodConfig) -> tuple[str, ...]:
    """The fetch worker. It writes into the same store the analysis worker reads."""

    command = ["hyena-worker", "collect"]
    # The same ceiling as the analysis worker. Without it the collector kept the store's
    # 10GB default and would have refused every download once the store reached it,
    # while the disk still had room.
    if config.quarantine_quota_bytes is not None:
        command += ["--artifact-store-quota-bytes", str(config.quarantine_quota_bytes)]
    command += ["--artifact-store", str(config.quarantine)]
    return tuple(command)


def recovery_command(config: PodConfig) -> tuple[str, ...] | None:
    """Return the jobs a restart interrupted to the queue, before any worker starts.

    Only against this Pod's own database: every job still running there belonged to a
    worker of the previous start. An external database may be shared with workers that
    are alive, and taking their jobs back would run each package twice.
    """

    if config.external_database:
        return None
    return ("hyena-worker", "recover")


def selftest_command(config: PodConfig) -> tuple[str, ...]:
    """One synthetic package through this deployment's queue.

    The same stores and roots the analysis worker was given, because the point is to
    exercise this deployment rather than a copy of it.
    """

    return (
        "hyena-worker",
        "selftest",
        "--artifact-store",
        str(config.quarantine),
        "--prepared-root",
        str(config.prepared),
        "--reports-root",
        str(config.reports),
        "--selftest-timeout-seconds",
        str(config.selftest_timeout_seconds),
    )


def _poll_command(config: PodConfig) -> tuple[str, ...]:
    """The discovery loop. It sleeps between passes itself, so it is kept alive, not
    run on a cadence."""

    command = [
        "hyena-worker",
        "poll",
        "--npm",
        str(config.poll_npm),
        "--pypi",
        str(config.poll_pypi),
        "--interval-seconds",
        f"{config.poll_every_seconds:g}",
        "--passed-over-dir",
        str(config.workspace / "collector-passed-over"),
    ]
    if not config.npm_triage:
        command.append("--npm-feed-order")
    elif config.npm_established_reserve != 5:
        command += ["--npm-established-reserve", str(config.npm_established_reserve)]
    return tuple(command)


def _backup_command(config: PodConfig) -> tuple[str, ...]:
    """The queue dump. Same destination and passphrase as the report export."""

    assert config.export_destination is not None
    command = [
        "hyena-worker",
        "backup",
        "--export-destination",
        config.export_destination,
        "--export-passphrase-file",
        str(SECRETS_DIR / "export-passphrase"),
    ]
    if not config.external_database:
        command += [
            "--backup-socket-dir",
            str(POSTGRES_SOCKET_DIR),
            "--backup-database",
            DATABASE_NAME,
        ]
    # An external database's DSN carries its credential, so it is left in the daemon's
    # environment (DATABASE_URL) and never put on the command line, where every other
    # process on the machine could read it.
    return tuple(command)


def daemons(config: PodConfig) -> list[Daemon]:
    """What each role runs, in the order the roles were named."""

    # Built per requested role, not all at once: a role's command may need settings the
    # deployment only supplies when that role is named -- export needs a destination,
    # and building it for a Pod that does not export asserted on a missing one.
    by_role: dict[str, Callable[[], Daemon]] = {
        "poll": lambda: Daemon("poll", _poll_command(config)),
        "collect": lambda: Daemon("collect", _collect_command(config)),
        "analyze": lambda: Daemon("analyze", _analyze_command(config)),
        "reap": lambda: Daemon(
            "reap", ("hyena-worker", "reap"), every_seconds=config.reap_every_seconds
        ),
        "export": lambda: Daemon(
            "export", _export_command(config), every_seconds=config.export_every_seconds
        ),
        "restore": lambda: Daemon(
            "restore", _restore_command(config), every_seconds=config.restore_every_seconds
        ),
        "ingest": lambda: Daemon(
            "ingest", _ingest_command(config), every_seconds=config.ingest_every_seconds
        ),
        "backup": lambda: Daemon(
            "backup", _backup_command(config), every_seconds=config.backup_every_seconds
        ),
        "notify": lambda: Daemon(
            "notify", _notify_command(config), every_seconds=config.notify_every_seconds
        ),
        "prune": lambda: Daemon(
            "prune", _prune_command(config), every_seconds=config.prune_every_seconds
        ),
        "dashboard": lambda: Daemon(
            "dashboard",
            (
                "hyena-dashboard-api",
                "--host",
                "0.0.0.0",
                "--port",
                str(config.dashboard_port),
                "--memory-limit-mb",
                str(DASHBOARD_MEMORY_LIMIT_MB),
            ),
        ),
    }
    started: list[Daemon] = []
    if sandbox_guard_wanted(config):
        started.append(
            Daemon(
                SANDBOX_GUARD,
                (
                    sys.executable,
                    "-m",
                    "hyena_worker.sandbox_guard",
                    "--identity-file",
                    str(sandbox_identity_file(config)),
                ),
                every_seconds=SANDBOX_GUARD_SECONDS,
            )
        )
    for role in config.roles:
        if role == "analyze":
            # Workers share the queue (claims skip rows another worker holds) and the
            # pause file; each gets its own process, lease identity and model thread.
            command = _analyze_command(config)
            started += [
                Daemon("analyze" if index == 0 else f"analyze-{index + 1}", command)
                for index in range(config.analyze_workers)
            ]
        else:
            started.append(by_role[role]())
    return started


RELAY_VARIABLE = "HYENA_PYPI_RELAY"
_METADATA_IP_URL = "http://169.254.169.254/computeMetadata/v1/instance/network-interfaces/0/ip"


def relay_wanted(config: PodConfig, environ: Mapping[str, str]) -> bool:
    """The PyPI relay runs next to DAST-enabled analysis workers unless turned off."""

    return (
        config.dast_enabled
        and "analyze" in config.roles
        and environ.get(RELAY_VARIABLE, "1") != "0"
    )


def own_internal_address(opener: Callable[..., object] = urllib.request.urlopen) -> str | None:
    """This machine's VPC address, which the DAST VM's sinkhole dials to reach the relay."""

    request = urllib.request.Request(_METADATA_IP_URL, headers={"Metadata-Flavor": "Google"})
    try:
        with opener(request, timeout=2) as response:  # type: ignore[attr-defined]
            address = response.read(64).decode("ascii").strip()
    except (OSError, ValueError):
        return None
    parts = address.split(".")
    if len(parts) != 4 or not all(part.isdigit() and 0 <= int(part) <= 255 for part in parts):
        return None
    return address


def prepare_relay(
    config: PodConfig,
    env: dict[str, str],
    owner: Account | None,
    address: str | None,
) -> bool:
    """Write the relay's token, point the workers and the relay at it; False when not run.

    Only the sinkhole on the DAST VM is meant to call the relay, and the VPC and the DAST
    VM's firewall are what keep everything else out; the token makes a request that is not
    from a run this Pod started useless all the same. It is a new random value each start.
    """

    from hyena_dast import pypi_relay

    if address is None:
        LOGGER.warning("PyPI relay not started: this machine's internal address is unknown")
        return False
    root = config.data / "pypi-relay"
    root.mkdir(parents=True, exist_ok=True)
    token_file = SECRETS_DIR / "pypi-relay.token"
    SECRETS_DIR.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(token_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(pypi_relay.new_token() + "\n")
    if owner is not None:
        chown(token_file, owner)
        chown(root, owner)
    env[pypi_relay.URL_VARIABLE] = f"http://{address}:{pypi_relay.RELAY_PORT}"
    env[pypi_relay.TOKEN_FILE_VARIABLE] = str(token_file)
    env[pypi_relay.DIR_VARIABLE] = str(root)
    env[pypi_relay.PORT_VARIABLE] = str(pypi_relay.RELAY_PORT)
    return True


def materialize_secrets(
    environ: Mapping[str, str],
    directory: Path,
    *,
    owner: Account | None = None,
) -> dict[str, str]:
    """Write each secret the environment carries to a file; return the pointers."""

    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    if owner is not None:
        chown(directory, owner)
    pointers: dict[str, str] = {}
    for secret in SECRETS:
        value = environ.get(secret.source)
        if not value:
            continue
        path = directory / secret.filename
        # Created with the final mode, so the value is never readable by anyone else,
        # not even for the moment between writing and chmod.
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(value if value.endswith("\n") else value + "\n")
        os.chmod(path, 0o600)
        if owner is not None:
            chown(path, owner)
        pointers[secret.pointer] = str(path)
    return pointers


def child_environment(
    environ: Mapping[str, str], config: PodConfig, pointers: Mapping[str, str], home: Path
) -> dict[str, str]:
    """What the daemons see: the Pod's environment without the secret values."""

    sources = {secret.source for secret in SECRETS}
    child = {
        name: value
        for name, value in environ.items()
        if name not in sources and not name.startswith(HOST_INJECTED_PREFIX)
    }
    child.update(pointers)
    child["HOME"] = str(home)
    child["USER"] = APP_USER
    child["HYENA_REPORTS_DIR"] = str(config.reports)
    # Outside the report tree, so nothing that lists reports mistakes it for one. A
    # restart reads it instead of every report written since the run began.
    child["HYENA_DASHBOARD_SUMMARY_CACHE"] = str(config.workspace / "dashboard-summary-cache.json")
    # Reports carry only the digest of the analyzer that judged them; the dashboard keeps
    # each analyzer it starts with here so the rule view survives the next image.
    child.setdefault("HYENA_RULE_SNAPSHOT_DIR", str(config.workspace / "rule-sources"))
    if not config.external_database:
        child["DATABASE_URL"] = LOCAL_DATABASE_URL
    if "dashboard" in config.roles and "HYENA_DASHBOARD_PASSWORD_FILE" in child:
        child.setdefault("HYENA_DASHBOARD_USER", APP_USER)
    if "dashboard" in config.roles and config.dashboard_login:
        # A login from an address the account has not used goes to the operations channel.
        webhook = pointers.get("HYENA_OPS_WEBHOOK_FILE") or pointers.get(
            "HYENA_NOTIFY_WEBHOOK_FILE"
        )
        if webhook:
            child.setdefault("HYENA_DASHBOARD_ALERT_WEBHOOK_FILE", webhook)
    if config.gcp_route:
        # What the DAST executors read. An operator's explicit value wins.
        child.setdefault("HYENA_DAST_TRANSPORT", "ssh")
        child.setdefault("HYENA_DAST_SSH_DESTINATION", f"{APP_USER}@{DAST_HOST_ALIAS}")
        child.setdefault("HYENA_DAST_VM_NAME", DAST_HOST_ALIAS)
        child.setdefault("HYENA_DAST_VM_LAYOUT", "shared")
        child.setdefault("HYENA_DAST_VM_HOME", f"/home/{APP_USER}")
        child.setdefault("HYENA_GCP_INSTANCE_GROUP", "hyena-dast")
    return child


def ssh_config(identity: str, known_hosts: Path) -> str:
    """The alias the DAST transport's plain ``ssh``/``scp`` resolve.

    Host-key checking stays strict. The key is not learned on first use: the proxy
    writes it from the instance's guest attributes before the connection is made, so
    a machine that is not the group's instance cannot answer for it.
    """

    return (
        "# Written by hyena-pod at start; see hyena_worker.pod.\n"
        f"Host {DAST_HOST_ALIAS}\n"
        f"    HostKeyAlias {DAST_HOST_ALIAS}\n"
        f"    UserKnownHostsFile {known_hosts}\n"
        "    StrictHostKeyChecking yes\n"
        f"    IdentityFile {identity}\n"
        "    IdentitiesOnly yes\n"
        f"    ProxyCommand {IAP_PROXY}\n"
        "    ServerAliveInterval 30\n"
        "    ServerAliveCountMax 4\n"
        # One DAST run is a dozen ssh and scp calls. Without a shared connection each
        # would look the instance up and open its own IAP tunnel.
        "    ControlMaster auto\n"
        f"    ControlPath {known_hosts.parent}/cm-%C\n"
        "    ControlPersist 10m\n"
    )


def initdb_command(data: Path) -> list[str]:
    return [
        str(POSTGRES_BIN / "initdb"),
        "-D",
        str(data),
        "--username",
        POSTGRES_USER,
        "--encoding",
        "UTF8",
        "--no-locale",
        # Over the socket, the OS user is the role. Over TCP, nobody: there is no
        # TCP listener, and this makes sure there never is an accepted TCP login.
        "--auth-local",
        "peer",
        "--auth-host",
        "reject",
    ]


def postgres_command(data: Path) -> list[str]:
    return [
        str(POSTGRES_BIN / "postgres"),
        "-D",
        str(data),
        "-c",
        "listen_addresses=",
        "-c",
        f"unix_socket_directories={POSTGRES_SOCKET_DIR}",
    ]


class Process(Protocol):
    pid: int

    def poll(self) -> int | None: ...

    def terminate(self) -> None: ...

    def kill(self) -> None: ...

    def wait(self, timeout: float | None = None) -> int: ...


Spawn = Callable[[Daemon], Process]


@dataclass(slots=True)
class _Slot:
    daemon: Daemon
    process: Process | None = None
    started_at: float = 0.0
    due_at: float = 0.0
    delay: float = 0.0
    # Consecutive non-zero exits of a periodic daemon. Reset by a pass that works.
    failures: int = 0


@dataclass(slots=True)
class Supervisor:
    """Keeps the daemons running.

    A daemon that exits is started again after a delay that doubles with each quick
    exit, up to ``max_delay``, and resets once it has stayed up for ``settle``. A
    daemon crashing in a loop would otherwise spin, writing the same traceback to the
    volume as fast as it can.
    """

    spawn: Spawn
    clock: Callable[[], float] = time.monotonic
    first_delay: float = 5.0
    max_delay: float = 300.0
    settle: float = 600.0
    # A daemon in trouble is told about: a periodic pass that keeps failing, or a
    # long-running role that keeps dying before it settles. Called with (name, exit
    # code, consecutive failures, periodic) from this many failures on; the caller
    # throttles.
    on_repeated_failure: Callable[[str, int, int, bool], None] | None = None
    failures_before_alert: int = 3
    _slots: list[_Slot] = field(default_factory=list)
    # The first analysis worker that stopped because its sandbox is gone.
    halted: str | None = None

    def add(self, daemon: Daemon) -> None:
        self._slots.append(_Slot(daemon=daemon, due_at=self.clock()))

    def step(self) -> None:
        now = self.clock()
        for slot in self._slots:
            if slot.process is not None:
                code = slot.process.poll()
                if code is None:
                    continue
                self._exited(slot, code, now)
            if now >= slot.due_at:
                slot.process = self.spawn(slot.daemon)
                slot.started_at = now
                LOGGER.info("started %s (pid %d)", slot.daemon.name, slot.process.pid)

    def _exited(self, slot: _Slot, code: int, now: float) -> None:
        slot.process = None
        if code == HALTED_EXIT_CODE and (
            slot.daemon.name.startswith("analyze") or slot.daemon.name == SANDBOX_GUARD
        ):
            self.halted = self.halted or slot.daemon.name
        if slot.daemon.every_seconds is not None:
            slot.due_at = slot.started_at + slot.daemon.every_seconds
            if code == 0:
                slot.failures = 0
                LOGGER.info("%s finished (exit %d)", slot.daemon.name, code)
                return
            # A pass that fails every time is how an export can stop without anyone
            # noticing: the volume keeps its reports, the bucket gets none of them, and
            # the only trace is one line among the healthy ones.
            slot.failures += 1
            LOGGER.warning(
                "%s finished (exit %d), %d in a row", slot.daemon.name, code, slot.failures
            )
            self._report(slot, code, periodic=True)
            return
        ran_for = now - slot.started_at
        # A role that is supposed to stay up has no good reason to exit, whatever the
        # code. Staying up for the settle window is what says the last restart worked.
        # A poller that stopped because discovery keeps failing did stay up -- that
        # is the trouble -- so its stalls are counted and never cleared by the window.
        if code == DISCOVERY_STALLED_EXIT_CODE:
            slot.failures += 1
        elif ran_for >= self.settle:
            slot.failures = 0
        else:
            slot.failures += 1
        slot.delay = (
            self.first_delay
            if ran_for >= self.settle or slot.delay == 0
            else min(slot.delay * 2, self.max_delay)
        )
        slot.due_at = now + slot.delay
        self._report(slot, code, periodic=False)
        LOGGER.warning(
            "%s exited (code %d) after %.0fs; restarting in %.0fs",
            slot.daemon.name,
            code,
            ran_for,
            slot.delay,
        )

    def _report(self, slot: _Slot, code: int, *, periodic: bool) -> None:
        if self.on_repeated_failure is None:
            return
        # A stalled poller already failed many passes before it exited.
        stalled = code == DISCOVERY_STALLED_EXIT_CODE and not periodic
        if not stalled and slot.failures < self.failures_before_alert:
            return
        self.on_repeated_failure(slot.daemon.name, code, slot.failures, periodic)

    def stop(self, grace: float = 30.0) -> None:
        running = [slot.process for slot in self._slots if slot.process is not None]
        for process in running:
            process.terminate()
        deadline = self.clock() + grace
        for process in running:
            try:
                process.wait(timeout=max(0.0, deadline - self.clock()))
            except subprocess.TimeoutExpired:
                process.kill()
        for slot in self._slots:
            slot.process = None


# --- what only happens inside the Pod ------------------------------------------------


def _run(command: Sequence[str], *, user: str, **kwargs: object) -> None:
    LOGGER.info("run as %s: %s", user, " ".join(command))
    subprocess.run(list(command), user=user, check=True, **kwargs)  # type: ignore[call-overload]


def _prepare_volume(config: PodConfig, app: Account, db: Account) -> None:
    config.workspace.mkdir(parents=True, exist_ok=True)
    # The volume root itself, not only the directories below it. The daemons write their
    # own state files here -- what has been exported, restored, ingested -- and a
    # root-owned root turns every one of those writes into PermissionError, and the export
    # would keep re-uploading the same report because it could never record that it had
    # sent it.
    chown(config.workspace, app)
    for directory in config.app_directories():
        directory.mkdir(parents=True, exist_ok=True)
        chown(directory, app)
    if not config.external_database:
        config.postgres_data.mkdir(parents=True, exist_ok=True)
        chown(config.postgres_data.parent, db)
        chown(config.postgres_data, db)
        os.chmod(config.postgres_data, 0o700)
        socket_dir = Path(POSTGRES_SOCKET_DIR)
        socket_dir.mkdir(parents=True, exist_ok=True)
        chown(socket_dir, db)
        os.chmod(socket_dir, 0o2775)


def _start_postgres(config: PodConfig) -> subprocess.Popen[bytes]:
    data = config.postgres_data
    if not (data / "PG_VERSION").exists():
        _run(initdb_command(data), user=POSTGRES_USER)
    log = open(config.logs / "postgres.log", "ab")  # noqa: SIM115 - lives as long as the Pod
    process = subprocess.Popen(
        postgres_command(data), user=POSTGRES_USER, stdout=log, stderr=subprocess.STDOUT
    )
    for _ in range(60):
        ready = subprocess.run(
            [str(POSTGRES_BIN / "pg_isready"), "-h", str(POSTGRES_SOCKET_DIR), "-t", "1"],
            capture_output=True,
        )
        if ready.returncode == 0:
            break
        if process.poll() is not None:
            raise RuntimeError(f"postgres exited ({process.returncode}); see postgres.log")
        time.sleep(1)
    else:
        raise RuntimeError("postgres did not accept connections within 60s")

    psql = [str(POSTGRES_BIN / "psql"), "-h", str(POSTGRES_SOCKET_DIR), "-tAq", "-d", "postgres"]

    def scalar(sql: str) -> str:
        result = subprocess.run(
            [*psql, "-c", sql], user=POSTGRES_USER, capture_output=True, text=True, check=True
        )
        return result.stdout.strip()

    if scalar(f"SELECT 1 FROM pg_roles WHERE rolname = '{APP_USER}'") != "1":
        _run([*psql, "-c", f"CREATE ROLE {APP_USER} LOGIN"], user=POSTGRES_USER)
    if scalar(f"SELECT 1 FROM pg_database WHERE datname = '{DATABASE_NAME}'") != "1":
        _run(
            [
                str(POSTGRES_BIN / "createdb"),
                "-h",
                str(POSTGRES_SOCKET_DIR),
                "-O",
                APP_USER,
                DATABASE_NAME,
            ],
            user=POSTGRES_USER,
        )
    return process


def _prepare_route(env: Mapping[str, str], app: Account) -> None:
    home = app.home
    ssh = home / ".ssh"
    ssh.mkdir(mode=0o700, exist_ok=True)
    chown(ssh, app)
    config_path = ssh / "config"
    config_path.write_text(
        ssh_config(env["HYENA_DAST_SSH_IDENTITY"], ssh / "known_hosts_hyena_dast"),
        encoding="utf-8",
    )
    os.chmod(config_path, 0o600)
    chown(config_path, app)
    key_file = env.get("GOOGLE_APPLICATION_CREDENTIALS")
    if not key_file:
        # On a GCE machine gcloud finds the attached service account on its own.
        LOGGER.info("no service account key: gcloud uses the machine's own credentials")
        return
    _run(
        [
            "gcloud",
            "auth",
            "activate-service-account",
            "--key-file",
            key_file,
            "--quiet",
        ],
        user=APP_USER,
        env=dict(env),
    )


def preflight_command(config: PodConfig, ecosystem: str) -> list[str]:
    """One ecosystem's pre-flight, as the Pod runs it."""

    assert config.attestation is not None
    return [
        sys.executable,
        str(PREFLIGHT_SCRIPT),
        "--vm",
        DAST_HOST_ALIAS,
        "--work-root",
        str(config.preflight_root / ecosystem),
        "--json",
        str(config.preflight_root / f"preflight-{ecosystem}.json"),
        "--attestation",
        str(config.attestation),
        "--ecosystem",
        ecosystem,
    ]


def attest_command(config: PodConfig) -> list[str]:
    """Write the sandbox VM's attestation from the machine, as the Pod runs it."""

    assert config.attestation is not None
    return [
        sys.executable,
        str(ATTEST_SCRIPT),
        "--vm",
        DAST_HOST_ALIAS,
        "--json",
        str(config.attestation),
    ]


def reap_command(env: Mapping[str, str]) -> list[str]:
    """Sweep what dead runs left on the sandbox VM, the way every npm run does first.

    A run whose Pod was replaced mid-run never reaches its own cleanup, and its DNS
    sidecar's INPUT rules stay open. The attestation reads those as a hole and refuses
    the VM -- and the sweep that would remove them only runs at the start of a run,
    which never comes while the attestation refuses. So the Pod sweeps once before it attests.
    """

    return _sweep_over_ssh(env, _npm_root(env), "sandbox/reap-orphans.sh")


def pypi_reap_command(env: Mapping[str, str]) -> list[str]:
    """The same sweep for the PyPI runtime, which needs its own.

    Its sinkhole opens four INPUT rules per analysis so the DNAT can reach the listener,
    and an analysis that never reaches its own teardown leaves them. The attestation
    reads them as a hole, so the sweep has to run before it -- an abandoned container
    can hold those rules for hours. The npm sweep only knows its own names.
    """

    home = env.get("HYENA_DAST_VM_HOME", f"/home/{APP_USER}").rstrip("/")
    shared = env.get("HYENA_DAST_VM_LAYOUT", "shared").strip().casefold() == "shared"
    root = f"{home}/dast" if shared else f"{home}/dast-pypi-fresh"
    return _sweep_over_ssh(env, root, "PyPI/scripts/reap-orphans.sh")


def _npm_root(env: Mapping[str, str]) -> str:
    home = env.get("HYENA_DAST_VM_HOME", f"/home/{APP_USER}").rstrip("/")
    shared = env.get("HYENA_DAST_VM_LAYOUT", "shared").strip().casefold() == "shared"
    return f"{home}/dast/npm" if shared else f"{home}/dast-npm-fresh"


def _sweep_over_ssh(env: Mapping[str, str], root: str, relative: str) -> list[str]:
    destination = env.get("HYENA_DAST_SSH_DESTINATION", f"{APP_USER}@{DAST_HOST_ALIAS}")
    script = shlex.quote(f"{root}/{relative}")
    return ["ssh", "-o", "BatchMode=yes", destination, f"bash {script}"]


def _reap_sandbox_orphans(env: Mapping[str, str]) -> None:
    """Best effort: the attestation that follows is what decides whether analysis starts.

    Both runtimes, because each sweeps only its own names and either one's leftovers
    refuse the VM.
    """

    for command in (reap_command(env), pypi_reap_command(env)):
        try:
            _run(command, user=APP_USER, env=dict(env), cwd=str(APP_DIR), timeout=120)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as error:
            LOGGER.warning("sandbox orphan sweep before attestation failed: %s", error)


def runtime_sync_command(env: Mapping[str, str]) -> list[str]:
    """Push this image's DAST runtime onto the sandbox VM, changing only what differs.

    The VM boots from the `hyena-dast` image family, which carries the runtime it was
    baked with. Anything installed on the VM after the bake is lost when the VM is
    recreated, and the Pod would go on analysing against the older runtime without a
    word. The image is the version of record, so the Pod brings the VM up to it on every
    start -- including the start that follows a recreation.
    The script refuses rather than guesses when a root it compares is missing, and it
    never deletes a file that exists only on the VM.
    """

    destination = env.get("HYENA_DAST_SSH_DESTINATION", f"{APP_USER}@{DAST_HOST_ALIAS}")
    return [sys.executable, str(SYNC_SCRIPT), "--ssh", destination, "--apply"]


def trace_sessions_command(env: Mapping[str, str]) -> list[str]:
    """Rewrite the per-slot gVisor trace sessions from the session the sync just pushed.

    runsc reads a traced runtime's pod-init session each time a container starts. Slot 0
    names the synchronised `npm/sandbox/session.json` itself, but slots 1..N-1 name
    copies that `configure_runsc_trace.py` derives into `/etc/hyena-dast` -- and only
    provisioning ran it. A change to the session (for example new bind and listen subscriptions) can
    reach only some workers, and a preempted VM brings back the copies it
    was baked with. The slot count is the machine's own table, not a number the Pod
    asserts. `changed` means the runtimes in daemon.json moved too; dockerd picks those
    up on a reload, which leaves running containers alone.
    """

    destination = env.get("HYENA_DAST_SSH_DESTINATION", f"{APP_USER}@{DAST_HOST_ALIAS}")
    npm = _npm_root(env)
    script = shlex.quote(f"{npm}/../scripts/configure_runsc_trace.py")
    session = shlex.quote(f"{npm}/sandbox/session.json")
    remote = (
        "slots=$(wc -l < /etc/hyena-dast/trace-slots 2>/dev/null); "
        '[ "${slots:-0}" -ge 1 ] 2>/dev/null || slots=1; '
        f'out=$(sudo -n python3 {script} --session {session} --slots "$slots") || exit $?; '
        'echo "trace sessions: $out ($slots slots)"; '
        '[ "$out" = unchanged ] || sudo -n systemctl reload docker'
    )
    return ["ssh", "-o", "BatchMode=yes", destination, remote]


def _refresh_trace_sessions(config: PodConfig, env: Mapping[str, str]) -> None:
    """Warned, not refused: a slot on the older session only lacks the listener record,
    and without it the policy exempts nothing -- the analysis stays as strict as before."""

    try:
        _run(
            trace_sessions_command(env), user=APP_USER, env=dict(env), cwd=str(APP_DIR), timeout=120
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as error:
        LOGGER.warning("rewriting the sandbox VM's trace slot sessions failed: %s", error)
        alert_once_an_hour(
            config,
            "trace-sessions",
            "⚠️ **Sandbox VM trace session refresh failed** · Analysis continues. Slots 1 and "
            "above run on the previous trace session (check the log)",
        )


def sandbox_guard_wanted(config: PodConfig) -> bool:
    """Only where a restart re-attests: an attestation the Pod writes itself, over the
    route to a cloud sandbox VM, for a Pod that analyses."""

    return (
        config.dast_enabled
        and config.attestation_auto
        and config.gcp_route
        and "analyze" in config.roles
    )


def sandbox_identity_file(config: PodConfig) -> Path:
    return config.data / "sandbox-vm-boot-id"


def _sync_sandbox_runtime(config: PodConfig, env: Mapping[str, str]) -> None:
    LOGGER.info("pushing this image's DAST runtime onto the sandbox VM")
    try:
        _run(
            runtime_sync_command(env),
            user=APP_USER,
            env=dict(env),
            cwd=str(APP_DIR),
            timeout=600,
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        # Refused, not warned: analysing on a runtime nobody checked is the failure this
        # step exists for. The container restarts and tries again.
        detail = getattr(error, "returncode", "timed out")
        alert_once_an_hour(
            config,
            "runtime-sync",
            f"⛔ **Sandbox VM runtime sync failed** · Analysis is stopped. Could not bring the "
            f"VM runtime to the image version (exit code {detail}, check the log)",
        )
        raise


def _record_sandbox_identity(config: PodConfig, env: Mapping[str, str]) -> None:
    """Best effort: without it the guard adopts the id it first sees, which is this VM."""

    from hyena_worker.sandbox_guard import read_boot_id

    destination = env.get("HYENA_DAST_SSH_DESTINATION", f"{APP_USER}@{DAST_HOST_ALIAS}")

    def as_app_user(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.run(command, user=APP_USER, env=dict(env), **kwargs)  # type: ignore[call-overload,no-any-return]

    boot_id = read_boot_id(destination, as_app_user)
    path = sandbox_identity_file(config)
    if boot_id is None:
        LOGGER.warning("could not read the sandbox VM's boot id; the guard will record it")
        path.unlink(missing_ok=True)
        return
    path.write_text(boot_id + "\n", encoding="utf-8")
    try:
        chown(path, account(APP_USER))
    except (KeyError, OSError) as error:
        LOGGER.warning("could not hand %s to %s: %s", path, APP_USER, error)
    LOGGER.info("sandbox VM boot id %s", boot_id)


def _run_attestation(config: PodConfig, env: Mapping[str, str]) -> None:
    if config.gcp_route:
        _sync_sandbox_runtime(config, env)
        _refresh_trace_sessions(config, env)
        _reap_sandbox_orphans(env)
    LOGGER.info("attesting the sandbox VM from the machine")
    try:
        _run(attest_command(config), user=APP_USER, env=dict(env), cwd=str(APP_DIR))
    except subprocess.CalledProcessError as error:
        alert_once_an_hour(
            config,
            "attestation",
            f"⛔ **Sandbox VM automatic attestation failed** · Analysis is stopped. The VM may "
            f"still be starting, or the isolation setup differs from what is expected (exit "
            f"code {error.returncode}, check the log)",
        )
        raise
    if config.gcp_route:
        _record_sandbox_identity(config, env)


def _run_preflights(config: PodConfig, env: Mapping[str, str]) -> None:
    """Put one harmless fixture through each runtime before any package is claimed.

    Both ecosystems, because the worker takes whatever the queue hands it and a silent
    channel in either one is a set of reports whose evidence is missing for a machine
    reason. Failing here stops the Pod: the alternative is a queue draining against a
    runtime whose observations nobody checked, which is the failure the cycle runner's
    own pre-flight gate exists to prevent.
    """

    for ecosystem in ("npm", "pypi"):
        LOGGER.info("pre-flight: %s", ecosystem)
        try:
            _run(
                preflight_command(config, ecosystem),
                user=APP_USER,
                env=dict(env),
                cwd=str(APP_DIR),
            )
        except subprocess.CalledProcessError as error:
            alert_once_an_hour(
                config,
                "preflight",
                f"⛔ **Preflight check failed ({ecosystem})** · Analysis is stopped. The sandbox"
                f" VM may have been replaced or is not ready (exit code {error.returncode})",
            )
            raise


# The container restarts after a failed start, with Docker's own back-off. One message
# an hour is enough to get a person to look; one per restart is a flood.
ALERT_INTERVAL_SECONDS = 3_600.0

# What a person loses while each periodic role is failing. The daemon name alone does
# not say whether to get up now or read it in the morning.
DAEMON_TROUBLE = {
    "export": (
        "Reports are not reaching the bucket. If this machine is lost, the results so far are lost"
    ),
    "backup": "Queue and DB backups are not being created",
    "notify": "Verdict alerts are not going out",
    "prune": "Retention cleanup is not running. The disk is filling up",
    "poll": "No new packages are coming in",
    "ingest": "Received samples are not entering the queue",
    "restore": "Results cannot be restored from the bucket",
    # Always-on roles. The worker names carry a number ("analyze-2"), so the lookup is
    # on the part before the dash.
    "analyze": "Package analysis is not progressing, so the queue is building up",
    "dashboard": "The dashboard does not open",
    "collect": "Collected samples are not coming in",
    "reap": "Finished sandbox runs are not being cleaned up",
}


def daemon_alert_text(name: str, code: int, failures: int, *, periodic: bool, logs: Path) -> str:
    """What the operations channel is told about a daemon in trouble.

    The role name and the exit code do not say whether to get up now, so the message
    says what stops while this role is down. A pass that keeps failing and a role that
    keeps dying are different troubles and read as such.
    """

    # Analysis workers are numbered ("analyze-2"); the trouble is the same for each.
    trouble = DAEMON_TROUBLE.get(name.split("-")[0], "The work this role does is stuck")
    if code == DISCOVERY_STALLED_EXIT_CODE and not periodic:
        headline = (
            f"⛔ **{name} consecutive collection round failures** · Every round failed, so it "
            f"stopped itself (cumulative count {failures}). It was restarted, but it will stop "
            f"again if the cause remains."
        )
    elif periodic:
        headline = f"⛔ **{name} failing repeatedly** · Exit code {code} {failures} times in a row."
    else:
        headline = (
            f"⛔ **{name} keeps crashing** · Exited {failures} times in a row before settling "
            f"(code {code}), restart interval is growing."
        )
    return f"{headline} {trouble} (log: {logs / f'{name}.log'})"


def alert_once_an_hour(
    config: PodConfig,
    key: str,
    text: str,
    *,
    poster: Callable[[str, str], None] | None = None,
    now: Callable[[], float] = time.time,
    webhook_file: Path | None = None,
) -> bool:
    """Tell the ops channel -- or the verdict channel without one -- that the Pod is in trouble.

    Best effort: a missing webhook or an unreachable Discord is logged, never raised,
    because the failure being reported is the one that matters.
    """

    LOGGER.error("%s", text)
    marker = config.workspace / f".alert-{key}"
    moment = now()
    try:
        if moment - marker.stat().st_mtime < ALERT_INTERVAL_SECONDS:
            return False
    except OSError:
        pass
    try:
        webhook = read_webhook(webhook_file or ops_webhook_file())
        (poster or post)(webhook, text)
    except (OSError, ValueError, NotifyError) as error:
        LOGGER.error("alert not delivered: %s", error)
        return False
    try:
        marker.touch()
        os.utime(marker, (moment, moment))
    except OSError:
        pass
    return True


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s hyena-pod %(levelname)s %(message)s"
    )
    try:
        config = PodConfig.from_env(os.environ)
    except PodConfigError as error:
        print(f"[!] {error}", file=sys.stderr)
        return 2
    if not is_root():
        print("[!] hyena-pod sets the machine up and must start as root", file=sys.stderr)
        return 2

    app = account(APP_USER)
    db = account(POSTGRES_USER) if not config.external_database else app
    _prepare_volume(config, app, db)
    pointers = materialize_secrets(os.environ, SECRETS_DIR, owner=app)
    env = child_environment(os.environ, config, pointers, app.home)

    postgres = None if config.external_database else _start_postgres(config)
    _run(["alembic", "upgrade", "head"], user=APP_USER, env=env, cwd="/app")
    if (recover := recovery_command(config)) is not None:
        _run(list(recover), user=APP_USER, env=env, cwd="/app")
    if config.gcp_route:
        _prepare_route(env, app)
    else:
        LOGGER.warning("HYENA_GCP_PROJECT is not set: no route to the analysis VM")
    if config.dast_enabled and "analyze" in config.roles:
        if config.attestation_auto:
            _run_attestation(config, env)
        _run_preflights(config, env)
    elif "analyze" in config.roles:
        LOGGER.warning(
            "This pod's analysis workers run without DAST (HYENA_POD_ATTESTATION and "
            "HYENA_POD_DAST_MAX_RUNS are not set). Verdicts have no execution observations"
        )

    def spawn(daemon: Daemon) -> Process:
        log = open(config.logs / f"{daemon.name}.log", "ab")  # noqa: SIM115
        return subprocess.Popen(
            list(daemon.command),
            user=APP_USER,
            group=APP_USER,
            extra_groups=[],
            env=env,
            cwd="/app",
            stdout=log,
            stderr=subprocess.STDOUT,
        )

    def report_failure(name: str, code: int, failures: int, periodic: bool) -> None:
        alert_once_an_hour(
            config,
            f"daemon-{name}",
            daemon_alert_text(name, code, failures, periodic=periodic, logs=config.logs),
        )

    supervisor = Supervisor(spawn=spawn, on_repeated_failure=report_failure)
    for daemon in daemons(config):
        supervisor.add(daemon)
    if relay_wanted(config, os.environ) and prepare_relay(config, env, app, own_internal_address()):
        supervisor.add(Daemon("pypi-relay", ("hyena-worker", "pypi-relay")))
    supervisor.step()  # the daemons are up before anything asks them for work

    if config.selftest:
        # In a thread, not inline: the selftest waits for the analysis worker to finish a
        # package, and the supervisor has to keep restarting daemons and watching
        # Postgres while it waits.
        def run_selftest() -> None:
            LOGGER.info("selftest: one synthetic package through this deployment's queue")
            result = subprocess.run(
                list(selftest_command(config)),
                user=APP_USER,
                group=APP_USER,
                extra_groups=[],
                env=env,
                cwd="/app",
                capture_output=True,
            )
            output = (result.stdout + result.stderr).decode("utf-8", "replace").strip()
            if result.returncode == 0:
                LOGGER.info("selftest passed\n%s", output)
            else:
                # Left running rather than killed: the operator needs the daemons and the
                # dashboard up to see why, and a flaky model endpoint is not a reason to
                # tear down a Pod. It is logged as an error because a deployment that
                # cannot finish one synthetic package must not be handed real ones.
                LOGGER.error("selftest FAILED (exit %s)\n%s", result.returncode, output)

        threading.Thread(target=run_selftest, name="selftest", daemon=True).start()

    stopping = False

    def request_stop(signum: int, _frame: object) -> None:
        nonlocal stopping
        LOGGER.info("signal %d: stopping", signum)
        stopping = True

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)

    code = 0
    while not stopping:
        supervisor.step()
        if supervisor.halted is not None:
            # Restarting only the worker would keep the attestation and pre-flight of a
            # machine that may no longer exist. The container restarts instead, and the
            # start does both again against whatever machine the group has now.
            alert_once_an_hour(
                config,
                "halted",
                "⚠️ **The sandbox VM was replaced, so the pod is restarting** · It will match "
                "the runtime to the image version, attest and preflight-check the new VM, then"
                " continue analysis"
                if supervisor.halted == SANDBOX_GUARD
                else f"⚠️ **{supervisor.halted} lost the sandbox, restarting the pod** · Analysis "
                f"resumes after the new sandbox VM is attested and passes the preflight check",
            )
            code = HALTED_EXIT_CODE
            break
        if postgres is not None and postgres.poll() is not None:
            LOGGER.error("postgres exited (%s); stopping the Pod", postgres.returncode)
            code = 1
            break
        time.sleep(1)

    supervisor.stop()
    if postgres is not None and postgres.poll() is None:
        postgres.send_signal(signal.SIGINT)  # fast shutdown
        postgres.wait(timeout=60)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
