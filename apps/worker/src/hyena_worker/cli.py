"""Start one daemon, or run one pass of a housekeeping job.

One role per process, because they fail differently: ``poll`` only reads change
feeds, ``collect`` downloads, and ``analyze`` drives the sandbox VM. Running them
separately means a wedged DAST run does not stop discovery, and the collect worker can
be stopped on its own.

The other roles:

* ``reap`` returns jobs whose worker went away. The workers reap on a cadence too, so
  this exists for the case where every worker is gone and the queue still holds leases
  pointing at them. ``recover`` returns interrupted jobs at deployment start, before
  any worker runs.
* ``export``, ``restore`` and ``backup`` move encrypted reports and the queue dump to
  and from the bucket; ``prune`` keeps the data disk from filling.
* ``ingest`` brings an encrypted bundle of already-collected packages onto the queue
  without a registry fetch; ``selftest`` puts one harmless synthetic package through it.
* ``notify`` posts reports that need a person to Discord.
* ``pypi-relay`` serves the allowlisted dependency closure to PyPI DAST runs.

The Pod entrypoint (``hyena-pod``, ``hyena_worker.pod``) decides which of these run and
restarts them.

**The poller and the collect worker touch registries.** ``poll`` reads change feeds
and release metadata; ``collect`` downloads artifacts, and only with
``HYENA_COLLECTOR_MODE=artifact-fetch`` and
``HYENA_COLLECTOR_FETCH_CONFIRM=FETCH_APPROVED`` set. Starting either is the decision
to collect continuously.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import socket
import sys
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path, PurePosixPath

from hyena_collector import PinnedHttpsTransport, SystemAddressResolver
from hyena_contracts import JobType
from hyena_dast.plane import NPM_EXECUTOR_NAME, PYPI_EXECUTOR_NAME, DastPlane
from hyena_dast.preconditions import (
    build_profile,
    gather,
    require_collected_artifact_attestation,
    require_environment,
)
from hyena_pipeline import LocalArtifactStore, requeue_interrupted_jobs
from hyena_pipeline.db import create_engine_from_url, session_factory
from hyena_pipeline.models import Job
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from hyena_worker.analyze import AnalyzeHandler
from hyena_worker.backup import BackupConfig, backup_once
from hyena_worker.collect import CollectHandler
from hyena_worker.export import ExportConfig, ExportRefused, export_once
from hyena_worker.gate import PauseFile
from hyena_worker.ingest import IngestConfig, IngestRefused, ingest_once
from hyena_worker.loop import WorkerLoop, WorkerSettings
from hyena_worker.notify import NotifyConfig, NotifyError, notify_once
from hyena_worker.passed_over import PassedOverLog
from hyena_worker.poller import Poller
from hyena_worker.prune import PruneConfig, prune_once
from hyena_worker.queue_source import QueueJobSource
from hyena_worker.registry_adapter import (
    DatabaseCheckpointStore,
    RegistryDiscoverySource,
    registry_resolver,
)
from hyena_worker.restore import RestoreConfig, RestoreRefused, restore_once
from hyena_worker.selftest import await_report, enqueue_selftest

LOGGER = logging.getLogger("hyena.worker")


def _worker_id(role: str) -> str:
    """Identifies the lease holder. The host name is what makes a stuck lease
    traceable to a machine after the fact."""

    return f"{role}@{socket.gethostname()}:{os.getpid()}"


# The analysis loop stopped because its sandbox plane is gone (EX_TEMPFAIL).
HALTED_EXIT_CODE = 75
# The poller gave up after this many discovery passes failed in a row (EX_UNAVAILABLE).
# It catches each failure so one bad feed read cannot end it -- which is also why it can
# fail every pass for hours without a single alert: the Pod only
# hears about a role that exits. Exiting with this code is how it says so; the Pod
# restarts it and tells the ops channel.
DISCOVERY_STALLED_EXIT_CODE = 69


def _sessions(database_url: str | None) -> sessionmaker[Session]:
    return session_factory(create_engine_from_url(database_url))


def _run_poller(args: argparse.Namespace, sessions: sessionmaker[Session]) -> int:
    poller = Poller(
        sessions=sessions,
        source=RegistryDiscoverySource(
            npm_limit=args.npm,
            pypi_limit=args.pypi,
            # The daemon resumes across restarts. The in-memory default would
            # re-read the newest window and skip whatever was published while it
            # was down.
            checkpoints=DatabaseCheckpointStore(sessions=sessions),
            npm_triage=not getattr(args, "npm_feed_order", False),
            npm_established_reserve=getattr(args, "npm_established_reserve", 5),
            passed_over_log=(
                PassedOverLog(directory)
                if (directory := getattr(args, "passed_over_dir", None))
                else None
            ),
        ),
    )
    passes = 0
    failed_in_a_row = 0
    pypi_unchanged = 0
    last_pypi_head: tuple[str, ...] = ()
    while args.max_iterations is None or passes < args.max_iterations:
        passes += 1
        try:
            enqueued, duplicates = poller.poll_once()
        except Exception:
            # A feed that is down must not end the daemon: the next pass re-reads it.
            LOGGER.exception("discovery pass failed")
            failed_in_a_row += 1
            if failed_in_a_row >= args.max_failed_passes:
                LOGGER.error(
                    "%d discovery passes failed in a row; stopping so the Pod reports it",
                    failed_in_a_row,
                )
                return DISCOVERY_STALLED_EXIT_CODE
        else:
            failed_in_a_row = 0
            LOGGER.info("enqueued %d, already queued %d", enqueued, duplicates)
            # Which names were skipped, so the next stall can be traced to a package
            # (a stall is hard to trace when nothing recorded the name).
            skipped = getattr(poller.source, "unresolved", None)
            if skipped:
                LOGGER.warning(
                    "skipped %d: %s",
                    len(skipped),
                    "; ".join(f"{name} ({reason})" for name, reason in skipped),
                )
            _log_npm_pass(poller.source)
            pypi_unchanged, last_pypi_head = _log_pypi_pass(
                poller.source, pypi_unchanged, last_pypi_head
            )
        if args.max_iterations is not None and passes >= args.max_iterations:
            break
        time.sleep(args.interval_seconds)
    return 0


def _log_npm_pass(source: object) -> None:
    """Log how much of the npm stream this pass read, picked and passed over."""

    ledger = getattr(source, "npm_ledger", None)
    if not ledger:
        return
    LOGGER.info(
        "npm stream: read %s from %s to %s, skipped %s, triage %s",
        ledger.get("rows_read"),
        ledger.get("read_from"),
        (ledger.get("checkpoint") or {}).get("seq"),
        ledger.get("skipped"),
        ledger.get("triage"),
    )


# Six passes at the default five minutes: half an hour of a feed whose head never moved.
PYPI_UNCHANGED_WARN_PASSES = 6


def _log_pypi_pass(
    source: object, unchanged: int, last_head: tuple[str, ...]
) -> tuple[int, tuple[str, ...]]:
    """Log what the PyPI feeds gave this pass and warn when their head stops moving.

    Returns the updated count of passes in a row whose head was the same as the one
    before, and the head to compare the next pass against.
    """

    ledger = getattr(source, "pypi_ledger", None)
    if not ledger:
        return unchanged, last_head
    LOGGER.info(
        "pypi feeds: read %s, taken %s, skipped %s",
        ledger.get("rows_per_feed"),
        ledger.get("taken_per_feed"),
        ledger.get("skipped"),
    )
    head = tuple(getattr(source, "pypi_head", ()) or ())
    unchanged = unchanged + 1 if head and head == last_head else 0
    if unchanged and unchanged % PYPI_UNCHANGED_WARN_PASSES == 0:
        LOGGER.warning(
            "pypi feeds: the same %d names at the head for %d passes in a row; "
            "new PyPI releases are not reaching the queue",
            len(head),
            unchanged + 1,
        )
    return unchanged, head


def _run_notify(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """One notification pass over the report tree. The Pod repeats it on a cadence."""

    required = ("reports_root", "notify_state", "notify_webhook_file")
    missing = [name for name in required if getattr(args, name) is None]
    if missing:
        parser.error("notify needs " + ", ".join(f"--{name.replace('_', '-')}" for name in missing))
    try:
        config = NotifyConfig(
            reports_root=args.reports_root,
            state_path=args.notify_state,
            webhook_file=args.notify_webhook_file,
            dashboard_url=args.dashboard_url,
            digest_every_seconds=args.notify_digest_seconds,
            downloads=not args.no_download_counts,
        )
        notify_once(config)
    except ValueError as error:
        parser.error(str(error))
    except NotifyError as error:
        # Not a crash: the reports stay unsent and the next pass tries again.
        LOGGER.error("%s", error)
        return 1
    return 0


def _retention(args: argparse.Namespace) -> dict[str, float]:
    """Retention windows the command line overrides; the rest keep PruneConfig's defaults."""

    windows: dict[str, float] = {}
    for option, field, unit in (
        ("retain_flagged_evidence_hours", "flagged_evidence_seconds", 3600.0),
        ("retain_flagged_artifact_hours", "flagged_artifact_seconds", 3600.0),
        ("retain_other_artifact_hours", "other_artifact_seconds", 3600.0),
        ("compress_reports_after_hours", "compress_after_seconds", 3600.0),
    ):
        value = getattr(args, option)
        if value is not None:
            windows[field] = value * unit
    return windows


def _disk_thresholds(args: argparse.Namespace) -> dict[str, float]:
    """Disk thresholds the command line overrides, as fractions; the rest keep the defaults."""

    thresholds: dict[str, float] = {}
    for option, field in (
        ("disk_warn_percent", "disk_warn"),
        ("disk_pause_percent", "disk_pause"),
        ("disk_resume_percent", "disk_resume"),
    ):
        value = getattr(args, option, None)
        if value is not None:
            thresholds[field] = value / 100.0
    return thresholds


def _run_prune(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """One retention pass. The Pod repeats it on a cadence."""

    required = (
        "workspace",
        "reports_root",
        "prepared_root",
        "extracted_root",
        "dast_work_root",
        "artifact_store",
        "pause_file",
    )
    missing = [name for name in required if getattr(args, name) is None]
    if missing:
        parser.error("prune needs " + ", ".join(f"--{name.replace('_', '-')}" for name in missing))
    workspace: Path = args.workspace
    try:
        config = PruneConfig(
            workspace=workspace,
            reports_root=args.reports_root,
            prepared_root=args.prepared_root,
            extracted_root=args.extracted_root,
            dast_work_root=args.dast_work_root,
            # LocalArtifactStore keeps content one level down, one file per digest.
            quarantine_root=args.artifact_store / "quarantine",
            state_path=workspace / "prune-state.json",
            pause_file=args.pause_file,
            export_state=args.export_state,
            notify_state=args.notify_state,
            webhook_file=args.alert_webhook_file or args.notify_webhook_file,
            system_disk_path=args.system_disk_path,
            relay_cache_root=args.pypi_relay_cache,
            **_retention(args),
            **_disk_thresholds(args),
        )
    except ValueError as error:
        parser.error(str(error))

    pending: Callable[[], int] | None = None
    if args.database_url or os.environ.get("DATABASE_URL"):
        sessions = _sessions(args.database_url)

        def waiting() -> int:
            # Waiting work only; a queue that is empty is quiet, not stalled.
            try:
                with sessions() as session:
                    return int(
                        session.execute(
                            select(func.count())
                            .select_from(Job)
                            .where(Job.status.in_(("pending", "running", "retry_wait")))
                        ).scalar_one()
                    )
            except SQLAlchemyError as error:
                LOGGER.warning("could not read the queue for the stall check: %s", error)
                return 0

        pending = waiting

    prune_once(config, pending_jobs=pending)
    return 0


def _run_export(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """Archive and upload whatever the analysis worker has finished since last time.

    One pass per invocation. The Pod repeats it on a cadence the way it repeats ``reap``,
    which keeps the failure mode simple: a pass that fails leaves the state file alone,
    so the next pass re-exports the same reports rather than recording them as safe.
    """

    required = ("reports_root", "export_destination", "export_state", "export_passphrase_file")
    missing = [name for name in required if getattr(args, name) is None]
    if missing:
        parser.error("export needs " + ", ".join(f"--{name.replace('_', '-')}" for name in missing))
    try:
        config = ExportConfig(
            reports_root=args.reports_root,
            state_path=args.export_state,
            destination=args.export_destination,
            passphrase_file=args.export_passphrase_file,
            run_index=args.run_index,
            preflight_root=args.preflight_root,
            log_root=args.log_root,
            quarantine_root=args.artifact_store,
        )
    except ValueError as error:
        parser.error(str(error))
    try:
        result = export_once(config)
    except ExportRefused as error:
        # A refusal is a deployment mistake, not a crash: say what was found and stop.
        # The daemon exits non-zero, the supervisor retries, and it keeps refusing until
        # someone moves the file -- which is the intended noise.
        print(f"Export refused: {error}", file=sys.stderr)
        return 2
    if result.reports == 0:
        LOGGER.info("nothing new to export")
    else:
        print(f"uploaded {result.reports} report(s) as {result.object_name}")
    return 0


def _run_restore(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """Bring exported reports back onto a disk a dashboard can read.

    One pass per invocation, like export. A pass that fails leaves the state file alone,
    so the next one tries the same bundles again rather than recording them as done.
    """

    required = ("reports_root", "export_destination", "export_passphrase_file")
    missing = [name for name in required if getattr(args, name) is None]
    if missing:
        parser.error(
            "restore needs " + ", ".join(f"--{name.replace('_', '-')}" for name in missing)
        )
    try:
        config = RestoreConfig(
            source=args.export_destination,
            reports_root=args.reports_root,
            passphrase_file=args.export_passphrase_file,
            label=args.restore_label,
            state_path=args.restore_state,
        )
    except ValueError as error:
        parser.error(str(error))
    try:
        result = restore_once(config)
    except RestoreRefused as error:
        # Same shape as export's refusal: a bundle carrying something a report tree must
        # not receive is a deployment mistake, and the right answer is to stop loudly.
        print(f"Restore refused: {error}", file=sys.stderr)
        return 2
    if result.reports == 0:
        LOGGER.info("nothing new to restore")
    else:
        print(f"restored {result.reports} report(s) from {len(result.objects)} bundle(s)")
    return 0


def _run_backup(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """Dump the queue and upload it. One pass, repeated by whatever schedules it.

    The reports say what was decided; the queue says where the run is. A Pod that comes
    back without it re-analyses everything or skips work nobody did.
    """

    if args.export_destination is None or args.export_passphrase_file is None:
        parser.error("backup needs --export-destination and --export-passphrase-file")
    # A DSN read from the environment rather than argv: on the command line it would be
    # visible to every process on the machine. The socket path wins when both are given,
    # because the Pod's own DATABASE_URL is a SQLAlchemy URL that pg_dump cannot parse.
    dsn = args.database_url or os.getenv("DATABASE_URL")
    if args.backup_socket_dir is None and dsn is None:
        parser.error("backup needs --backup-socket-dir, --database-url or DATABASE_URL")
    try:
        config = BackupConfig(
            destination=args.export_destination,
            passphrase_file=args.export_passphrase_file,
            database=args.backup_database,
            socket_dir=PurePosixPath(args.backup_socket_dir) if args.backup_socket_dir else None,
            dsn=None if args.backup_socket_dir else dsn,
        )
    except ValueError as error:
        parser.error(str(error))
    result = backup_once(config)
    print(f"uploaded a {result.bytes_written} byte queue dump as {result.object_name}")
    return 0


def _run_ingest(
    args: argparse.Namespace,
    parser: argparse.ArgumentParser,
    sessions: sessionmaker[Session],
    store: LocalArtifactStore,
) -> int:
    """Import staged sample bundles into the quarantine and queue a job for each.

    One pass per invocation, the way export and restore work. Nothing is fetched: the
    bytes are the ones the bundle carries, and each one is checked against the digest the
    manifest declares before it is stored.
    """

    required = ("ingest_inbox", "ingest_cycle_id", "export_passphrase_file")
    missing = [name for name in required if getattr(args, name) is None]
    if missing:
        parser.error("ingest needs " + ", ".join("--" + name.replace("_", "-") for name in missing))
    config = IngestConfig(
        inbox=args.ingest_inbox,
        passphrase_file=args.export_passphrase_file,
        cycle_id=args.ingest_cycle_id,
        state_path=args.ingest_state or (args.artifact_store.parent / "ingest-state.json"),
        extracted_root=args.extracted_root or (args.artifact_store.parent / "extracted"),
        origin=args.ingest_origin,
    )
    try:
        result = ingest_once(config, sessions=sessions, store=store)
    except IngestRefused as error:
        # Refusing is the point: a bundle carrying something the quarantine must not hold
        # is a mistake upstream of here, and importing the rest of it would hide that.
        print("Load refused: " + str(error), file=sys.stderr)
        return 2
    if result.artifacts == 0:
        LOGGER.info("nothing new to ingest")
    else:
        print(
            f"imported {result.artifacts} package(s) from {len(result.bundles)} bundle(s), "
            f"{result.queued} newly queued"
        )
    return 0


def _run_selftest(
    args: argparse.Namespace,
    parser: argparse.ArgumentParser,
    sessions: sessionmaker[Session],
    store: LocalArtifactStore,
) -> int:
    """Queue one synthetic package and wait for the report the analysis worker writes.

    Nothing is fetched: the archive is built in memory. This is the only way to exercise
    the deployment's own queue -- the Pod has no shell and no exposed database -- and it
    exercises the real one, not a double.
    """

    if args.reports_root is None:
        parser.error("selftest needs --reports-root")
    manifest, job_id = enqueue_selftest(sessions=sessions, store=store)
    print(f"queued {job_id} for artifact {manifest.artifact_id}")
    report = await_report(
        args.reports_root, manifest.artifact_id, timeout_seconds=args.selftest_timeout_seconds
    )
    if report is None:
        print(
            f"no report after {args.selftest_timeout_seconds:.0f}s. The analysis worker either "
            "is not running or could not finish this job; its log is the next place to look.",
            file=sys.stderr,
        )
        return 1
    payload = json.loads(report.read_text(encoding="utf-8"))
    print(f"report {report.name}")
    print(f"  final verdict : {(payload.get('final_verdict') or {}).get('label')}")
    print(f"  sast          : {(payload.get('sast_signals') or {}).get('outcome')}")
    print(f"  dast          : {(payload.get('dast_signals') or {}).get('outcome')}")
    print(f"  timings       : {json.dumps(payload.get('stage_timings_seconds') or {})}")
    errors = payload.get("errors") or []
    if errors:
        # A report can be written with a stage missing; saying so here is the point of
        # the check. Silence about it would make a degraded deployment look healthy.
        print(f"  errors        : {json.dumps(errors, ensure_ascii=False)[:400]}")
    limitations = payload.get("limitations") or []
    if limitations:
        print(f"  limitations   : {json.dumps(limitations, ensure_ascii=False)[:400]}")
    return 0


# Every flag the sandbox needs. Named together because a subset is the dangerous case:
# a worker started with an attestation but no run budget, or with a work root but no
# pre-flight, would otherwise decide for itself what to do without.
_DAST_FLAGS = (
    "attestation",
    "preflight_report",
    "dast_runtime_root",
    "dast_work_root",
    "dast_max_runs",
)


def _dast_plane(
    args: argparse.Namespace, parser: argparse.ArgumentParser, store: LocalArtifactStore
) -> DastPlane | None:
    """Build the sandbox from evidence, or return None and say DAST is off.

    The same three sources the cycle runner uses -- attestation, runtime probe,
    pre-flight -- and the same refusal: a profile field that cannot be established stops
    the worker here instead of being assumed once per package. Asking for DAST and not
    getting it is an error; not asking for it is a static-only worker, which is a
    legitimate thing to run and is logged as what it is.
    """

    given = [name for name in _DAST_FLAGS if getattr(args, name) is not None]
    if not given:
        LOGGER.warning(
            "Starting without DAST. This worker's verdicts have no execution observations "
            "(pass --attestation, --preflight-report, --dast-runtime-root, --dast-work-root "
            "and --dast-max-runs together to enable it)"
        )
        return None
    missing = [name for name in _DAST_FLAGS if getattr(args, name) is None]
    if missing:
        parser.error(
            "DAST also requires: " + ", ".join(f"--{name.replace('_', '-')}" for name in missing)
        )
    if args.dast_max_runs <= 0:
        parser.error("--dast-max-runs must be positive")

    require_environment()
    require_collected_artifact_attestation(args.attestation)
    preconditions = gather(
        attestation_path=args.attestation,
        preflight_report_path=args.preflight_report,
        # Same allowance the cycle runner makes, for the same field: npm mounts the
        # sample tree read-only and PyPI copies it into a writable per-run workspace,
        # so ``artifact_read_only`` has no evidence that covers both. Recorded next to
        # the reports so a verdict produced this way is not mistaken for a verified one.
        accept_unproven=True,
    )
    for note in preconditions.notes:
        LOGGER.info("precondition: %s", note)
    profiles = {
        name: build_profile(preconditions, executor_name=name, max_runs=args.dast_max_runs)
        for name in (NPM_EXECUTOR_NAME, PYPI_EXECUTOR_NAME)
    }
    evidence = args.preflight_report.with_name("preconditions.json")
    evidence.write_text(
        json.dumps(preconditions.as_report(), ensure_ascii=False, indent=2), encoding="utf-8"
    )
    LOGGER.info(
        "DAST ready: %d approved runs, %d preconditions, evidence: %s",
        args.dast_max_runs,
        len(preconditions.facts),
        evidence,
    )
    return DastPlane(
        runtime_root=args.dast_runtime_root,
        work_root=args.dast_work_root,
        profiles=profiles,
        max_runs=args.dast_max_runs,
        artifact_store=store,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "role",
        choices=(
            "poll",
            "collect",
            "analyze",
            "reap",
            "recover",
            "export",
            "restore",
            "backup",
            "ingest",
            "selftest",
            "notify",
            "prune",
            "pypi-relay",
        ),
    )
    parser.add_argument("--workspace", type=Path, default=None, help="the deployment volume root")
    parser.add_argument("--database-url", default=None)
    parser.add_argument("--artifact-store", type=Path)
    parser.add_argument("--prepared-root", type=Path)
    parser.add_argument("--reports-root", type=Path)
    parser.add_argument("--npm", type=int, default=25, help="npm names per poll pass")
    parser.add_argument("--pypi", type=int, default=25, help="PyPI names per poll pass")
    parser.add_argument("--interval-seconds", type=float, default=300.0, help="poll cadence")
    parser.add_argument(
        "--passed-over-dir",
        type=Path,
        default=None,
        help="poll: keep the names read and not queued here, one gzip file per day",
    )
    parser.add_argument(
        "--npm-feed-order",
        action="store_true",
        help="poll: take the first npm rows of each read instead of picking by shape",
    )
    parser.add_argument(
        "--npm-established-reserve",
        type=int,
        default=5,
        help="poll: places of each npm pass kept for established packages (default 5)",
    )
    parser.add_argument(
        "--stage-timeout-seconds",
        type=float,
        default=1800.0,
        help="how long one job may take before its lease is considered lost",
    )
    parser.add_argument(
        "--pause-file",
        type=Path,
        default=None,
        help=(
            "while this file exists the worker claims no new work. Point the "
            "automation that stops the sandbox VM at the same path"
        ),
    )
    parser.add_argument("--max-iterations", type=int, default=None)
    parser.add_argument(
        "--max-failed-passes",
        type=int,
        default=6,
        help="poll: exit after this many discovery passes fail in a row (default 6)",
    )
    parser.add_argument(
        "--attestation",
        type=Path,
        default=None,
        help=(
            "the sandbox VM's readiness attestation. Required to run DAST: without it "
            "the analysis worker analyses statically and says so"
        ),
    )
    parser.add_argument(
        "--preflight-report",
        type=Path,
        default=None,
        help=(
            "the pre-flight report for this machine (scripts/preflight_dast.py --json). "
            "The pod entrypoint runs the pre-flight before starting this worker; the "
            "safety profile is built from what it measured"
        ),
    )
    parser.add_argument(
        "--dast-runtime-root",
        type=Path,
        default=None,
        help="the repository's modules/dast/runtime directory",
    )
    parser.add_argument(
        "--dast-work-root",
        type=Path,
        default=None,
        help="per-run DAST working directory. Must be under a data/ directory",
    )
    parser.add_argument(
        "--dast-max-runs",
        type=int,
        default=None,
        help=(
            "how many sandbox runs this worker is approved for. The safety profile "
            "refuses a run past this count, and the worker stops claiming work rather "
            "than draining the queue with the sandbox off"
        ),
    )
    parser.add_argument("--export-destination", default=None, help="gs:// prefix to upload into")
    parser.add_argument(
        "--export-state",
        type=Path,
        default=None,
        help="which reports have already been uploaded. Written only after an upload returns",
    )
    parser.add_argument(
        "--export-passphrase-file",
        type=Path,
        default=None,
        help="the archive passphrase. A file, so the value never appears in a process list",
    )
    parser.add_argument("--run-index", type=Path, default=None, help="run-index.jsonl to include")
    parser.add_argument(
        "--backup-socket-dir",
        default=None,
        help="the Pod Postgres socket directory. Peer authentication, no password",
    )
    parser.add_argument("--backup-database", default="hyena", help="database to dump")
    parser.add_argument(
        "--selftest-timeout-seconds",
        type=float,
        default=900.0,
        help="how long to wait for the analysis worker to write the report",
    )
    parser.add_argument(
        "--preflight-root", type=Path, default=None, help="pre-flight reports to include"
    )
    parser.add_argument(
        "--log-root",
        type=Path,
        default=None,
        help="daemon logs whose tails travel with the reports, so a quiet Pod can be read",
    )
    parser.add_argument(
        "--ingest-inbox",
        default=None,
        help="where sample bundles are staged: <ssh alias>:<directory>, or a local directory",
    )
    parser.add_argument(
        "--ingest-cycle-id",
        default=None,
        help="namespaces the derived artifact ids so two cycles cannot collide on one package",
    )
    parser.add_argument(
        "--ingest-state",
        type=Path,
        default=None,
        help="bundles already imported, so a restart does not re-import a cycle",
    )
    parser.add_argument(
        "--extracted-root",
        type=Path,
        default=None,
        help=(
            "where a carried extraction is written and later adopted. Must sit below a "
            "data/ directory; defaults to <artifact store>/../extracted"
        ),
    )
    parser.add_argument(
        "--ingest-origin",
        default="kept-collection-replay",
        help="recorded on each artifact so a report says where the bytes came from",
    )
    parser.add_argument(
        "--no-llm-overlap",
        action="store_true",
        help=(
            "run each package's model call before taking the next package. By default the "
            "call overlaps the next package's sandbox run, which is where the time goes"
        ),
    )
    parser.add_argument(
        "--restore-label",
        default="reports",
        help="which exported bundles carry reports (default: reports)",
    )
    parser.add_argument(
        "--restore-state",
        type=Path,
        default=None,
        help="bundles already unpacked, so a restart does not redo every cycle",
    )
    parser.add_argument(
        "--artifact-store-quota-bytes",
        type=int,
        default=None,
        help=(
            "quarantine storage ceiling. The default is small enough that a long "
            "collect run fills it before the volume does"
        ),
    )
    parser.add_argument(
        "--notify-state",
        type=Path,
        default=None,
        help="which reports have been notified. Written only after Discord accepts a message",
    )
    parser.add_argument(
        "--notify-webhook-file",
        type=Path,
        default=None,
        help="the Discord webhook URL. A file, so the credential never appears in a process list",
    )
    parser.add_argument(
        "--alert-webhook-file",
        type=Path,
        default=None,
        help="the Discord webhook for the deployment's own alerts (disk, stalls)",
    )
    parser.add_argument(
        "--system-disk-path",
        type=Path,
        default=None,
        help="a path on the machine's own disk (where images live) to warn about; prune only",
    )
    parser.add_argument(
        "--pypi-relay-cache",
        type=Path,
        default=None,
        help="prune only: the PyPI relay's cache; files unused for an hour are removed",
    )
    parser.add_argument(
        "--retain-flagged-evidence-hours",
        type=float,
        default=None,
        help="prune only: hours to keep sandbox evidence of flagged reports (default 72)",
    )
    parser.add_argument(
        "--retain-flagged-artifact-hours",
        type=float,
        default=None,
        help="prune only: hours to keep original archives of flagged reports (default 720)",
    )
    parser.add_argument(
        "--retain-other-artifact-hours",
        type=float,
        default=None,
        help="prune only: hours to keep other original archives after the report (default 72)",
    )
    parser.add_argument(
        "--compress-reports-after-hours",
        type=float,
        default=None,
        help="prune only: hours a report stays plain JSON before it is gzipped (default 24); "
        "it is gzipped only once exported and, with --notify-state, notified",
    )
    parser.add_argument(
        "--disk-warn-percent",
        type=float,
        default=None,
        help="prune only: warn about the data disk from this percent (default 70)",
    )
    parser.add_argument(
        "--disk-pause-percent",
        type=float,
        default=None,
        help="prune only: pause analysis when the data disk reaches this percent (default 85)",
    )
    parser.add_argument(
        "--disk-resume-percent",
        type=float,
        default=None,
        help="prune only: lift prune's own pause below this percent (default 80)",
    )
    parser.add_argument(
        "--dashboard-url",
        default=None,
        help="the dashboard's public https address, linked from each message",
    )
    parser.add_argument(
        "--notify-digest-seconds",
        type=float,
        default=3600.0,
        help="how often suspicious reports are sent as one digest",
    )
    parser.add_argument(
        "--no-download-counts",
        action="store_true",
        help="notify only: do not ask the registry how often a package is installed",
    )
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    # Neither of these touches the queue through SQLAlchemy, so no engine is built.
    if args.role == "export":
        return _run_export(args, parser)
    if args.role == "restore":
        return _run_restore(args, parser)
    if args.role == "backup":
        return _run_backup(args, parser)
    if args.role == "notify":
        return _run_notify(args, parser)
    if args.role == "prune":
        return _run_prune(args, parser)
    if args.role == "pypi-relay":
        # Configured entirely by the Pod's environment (hyena_dast.pypi_relay).
        from hyena_dast import pypi_relay

        return pypi_relay.run_from_env(os.environ)

    sessions = _sessions(args.database_url)
    lease_for = timedelta(seconds=args.stage_timeout_seconds * 2)

    if args.role == "recover":
        # At deployment start only, before any worker: see requeue_interrupted_jobs.
        with sessions() as session, session.begin():
            recovered = requeue_interrupted_jobs(session)
        print(f"returned {recovered} interrupted job(s) to the queue")
        return 0

    if args.role == "reap":
        source = QueueJobSource(
            sessions=sessions,
            worker_id=_worker_id("reaper"),
            job_types=(),
            lease_for=lease_for,
        )
        print(f"requeued {source.requeue_expired()} job(s)")
        return 0

    if args.role == "poll":
        if args.interval_seconds <= 0:
            parser.error("--interval-seconds must be positive")
        return _run_poller(args, sessions)

    if args.artifact_store is None:
        parser.error(f"{args.role} needs --artifact-store")
    store_limits = (
        {"quota_bytes": args.artifact_store_quota_bytes}
        if args.artifact_store_quota_bytes is not None
        else {}
    )
    store = LocalArtifactStore(args.artifact_store, **store_limits)

    if args.role == "ingest":
        return _run_ingest(args, parser, sessions, store)

    if args.role == "selftest":
        return _run_selftest(args, parser, sessions, store)

    if args.role == "collect":
        handler = CollectHandler(
            sessions=sessions,
            store=store,
            resolver=registry_resolver,
            address_resolver=SystemAddressResolver(),
            transport=PinnedHttpsTransport(),
            # So a refused download is visible where a package is looked for. Optional
            # on purpose: the collect role has never required a reports directory, and a
            # deployment that does not pass one keeps the refusal in the job row alone.
            reports_root=args.reports_root,
        )
        job_types = (JobType.FETCH,)
    else:
        if args.prepared_root is None or args.reports_root is None:
            parser.error("analyze needs --prepared-root and --reports-root")
        handler = AnalyzeHandler(
            prepared_root=args.prepared_root,
            reports_root=args.reports_root,
            store=store,
            dast_plane=_dast_plane(args, parser, store),
            # The boundary an adopted extraction must sit below. The artifact store
            # already refuses a root that is not under a data/ directory, so its parent
            # is that directory.
            data_root=args.artifact_store.parent,
            llm_executor=(
                None
                if args.no_llm_overlap
                else ThreadPoolExecutor(max_workers=1, thread_name_prefix="hyena-llm")
            ),
        )
        job_types = (JobType.PREPARE,)

    loop = WorkerLoop(
        source=QueueJobSource(
            sessions=sessions,
            worker_id=_worker_id(args.role),
            job_types=job_types,
            lease_for=lease_for,
        ),
        handler=handler,
        settings=WorkerSettings(),
        paused=PauseFile(args.pause_file),
        recycle_rss_mb=_recycle_rss_mb(),
    )
    loop.install_signal_handlers()
    print(f"finished {loop.run_forever(max_iterations=args.max_iterations)} job(s)")
    # A halt is the sandbox going away, not work finishing. The Pod restarts itself on
    # this code so a replaced sandbox VM is attested and pre-flighted before any more
    # packages are claimed; restarting only this worker would skip both.
    return HALTED_EXIT_CODE if loop.halted else 0


# A worker leaves after a job once it holds more than this, and the Pod starts a fresh one
# (hyena_worker.loop.WorkerLoop.recycle_rss_mb). The analysis workers at this size, the
# dashboard's cap and the relay still fit the analysis VM. 0 turns it off.
RECYCLE_RSS_MB_DEFAULT = 1200


def _recycle_rss_mb() -> int | None:
    raw = os.environ.get("HYENA_WORKER_RECYCLE_RSS_MB", "").strip()
    try:
        value = int(raw) if raw else RECYCLE_RSS_MB_DEFAULT
    except ValueError:
        value = RECYCLE_RSS_MB_DEFAULT
    return value if value > 0 else None


if __name__ == "__main__":
    raise SystemExit(main())
