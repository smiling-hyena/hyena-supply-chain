"""Keep a 24-hour deployment's disk from filling without losing a report anyone looks at.

One analysis leaves a good deal behind: the unpacked package, a copy of the sample sent
to the sandbox, the raw sandbox logs with a packet capture, the report, and the
original archive in quarantine. At a steady intake that fills the data disk quickly, so
something has to go. What goes is decided by what each
thing is for:

* **Reports are never deleted.** The dashboard reads them, and every one must stay
  viewable for the length of the run. A report a day old is compressed instead -- they
  shrink a great deal -- and only once it has been exported to the bucket and the
  notifier has seen it, so neither misses it.
* **Analysis inputs go as soon as the report exists.** The unpacked tree and the
  extraction a replayed sample carried are inputs; the archive they came from is still
  in quarantine.
* **Sandbox evidence is kept by verdict.** A malicious or suspicious package keeps its
  raw logs and packet capture for three days, because that is what a reviewer or an
  investigation opens. Anything else loses them at once: its signals are in the report.
* **Quarantined archives are kept by verdict.** Thirty days for malicious or suspicious,
  three for the rest. An archive no report names yet is still in the queue and is kept.
* **The PyPI relay's cache is a convenience.** Every file in it was checked against its
  sha256 and can be fetched again, and nothing ever asked for it to stay: left alone it
  grows without limit. A file nobody has asked for in an hour goes.
* **The disk is watched.** At 70% a warning goes to Discord; at 85% analysis is paused
  through the same pause file an operator uses, and resumed below 80% -- but only a
  pause this pass wrote itself is lifted.

Nothing outside the configured roots is touched, only names this deployment creates
(artifact UUIDs, sha256 digests) are removed, and links are removed as links, never
followed.
"""

from __future__ import annotations

import contextlib
import gzip
import json
import logging
import os
import re
import shutil
import stat
import statistics
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, NamedTuple

from hyena_worker.notify import NotifyError, post, read_webhook

LOGGER = logging.getLogger("hyena.worker.prune")

FLAGGED_LABELS = frozenset({"malicious", "suspicious"})
UUID_NAME = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
SHA256_NAME = re.compile(r"^[0-9a-f]{64}$")
# hyena_dast.npm_relay's tarballs in the same cache, named by the digest npm checks.
NPM_RELAY_NAME = re.compile(r"^npm-(?:sha512-[0-9a-f]{128}|sha1-[0-9a-f]{40})$")
# The flat layout every sandbox run used before each analysis got its own directory.
LEGACY_WORK_DIRS = ("logs", "repack", "results", "samples", "transfer-inbox")
PAUSE_MARKER = "paused by prune: data disk"
DAY = 86_400.0
COLLECTION_LAG_MIN_REPORTS = 20


class DiskUsage(NamedTuple):
    total: int
    used: int
    free: int


@dataclass(frozen=True, slots=True)
class PruneConfig:
    workspace: Path
    reports_root: Path
    prepared_root: Path
    extracted_root: Path
    dast_work_root: Path
    # The store's content directory: one file per sha256.
    quarantine_root: Path
    state_path: Path
    pause_file: Path
    export_state: Path | None = None
    # hyena_dast.pypi_relay's cache: one file per sha256, touched on every hit.
    relay_cache_root: Path | None = None
    notify_state: Path | None = None
    webhook_file: Path | None = None
    compress_after_seconds: float = DAY
    flagged_evidence_seconds: float = 3 * DAY
    flagged_artifact_seconds: float = 30 * DAY
    other_artifact_seconds: float = 3 * DAY
    # A work directory no report names after this long belongs to an analysis that
    # failed or was abandoned; nothing will ever claim it.
    abandoned_work_seconds: float = DAY
    # How recently a work directory has to have been touched to count as in use.
    # A report for an artifact does not mean nothing is using its directory: the same
    # artifact can be analysed again, and the second run writes into the same place.
    # Removing it would pull the directory out from under a running adapter.
    work_in_use_seconds: float = 1_800.0
    relay_cache_seconds: float = 3_600.0
    disk_warn: float = 0.70
    disk_pause: float = 0.85
    disk_resume: float = 0.80
    # The machine's own disk, where the container images live. Nothing on it is this
    # role's to delete, and pausing analysis frees none of it, so it only warns. It
    # can fill up with stale pod images and no alert.
    system_disk_path: Path | None = None
    system_disk_warn: float = 0.80
    stall_seconds: float = 1_800.0
    alert_every_seconds: float = 3_600.0
    # How long after a registry published a version this deployment may take to collect
    # it before someone is told. Collection can fall far behind
    # publication -- the poller reads npm's change stream in order at a fixed pace -- with
    # the analysis side idle and every other alert quiet.
    collection_lag_seconds: float = DAY
    # The reports whose lag is measured: those written this recently, per ecosystem, and
    # only when there are COLLECTION_LAG_MIN_REPORTS of them for a median to mean something.
    collection_lag_window_seconds: float = 3 * 3_600.0
    # A backlog takes days to drain; an hourly reminder of it would be noise.
    collection_lag_alert_every_seconds: float = 6 * 3_600.0

    def __post_init__(self) -> None:
        if not 0 < self.disk_warn <= self.disk_pause < 1:
            raise ValueError("disk thresholds must satisfy 0 < warn <= pause < 1")
        if not 0 < self.disk_resume < self.disk_pause:
            raise ValueError("disk resume threshold must be below the pause threshold")
        if not 0 < self.system_disk_warn < 1:
            raise ValueError("system disk warning threshold must be between 0 and 1")
        for name in (
            "compress_after_seconds",
            "work_in_use_seconds",
            "relay_cache_seconds",
            "flagged_evidence_seconds",
            "flagged_artifact_seconds",
            "other_artifact_seconds",
            "abandoned_work_seconds",
            "stall_seconds",
            "alert_every_seconds",
            "collection_lag_seconds",
            "collection_lag_window_seconds",
            "collection_lag_alert_every_seconds",
        ):
            if getattr(self, name) <= 0:
                raise ValueError(f"{name} must be positive")


@dataclass(slots=True)
class PruneState:
    # Report key (file name without .json / .json.gz) -> what retention needs from it.
    reports: dict[str, dict[str, Any]] = field(default_factory=dict)
    # Alert key -> when it was last delivered.
    alerts: dict[str, float] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class PruneResult:
    indexed: int
    compressed: int
    removed: int
    freed_bytes: int
    disk_fraction: float
    paused: bool
    alerts: tuple[str, ...]


def load_state(path: Path) -> PruneState:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return PruneState()
    if not isinstance(raw, dict):
        return PruneState()
    reports = raw.get("reports")
    alerts = raw.get("alerts")
    return PruneState(
        reports={str(k): v for k, v in reports.items() if isinstance(v, dict)}
        if isinstance(reports, dict)
        else {},
        alerts={str(k): float(v) for k, v in alerts.items() if isinstance(v, int | float)}
        if isinstance(alerts, dict)
        else {},
    )


def save_state(path: Path, state: PruneState) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    scratch = path.with_name(f".{path.name}.tmp")
    scratch.write_text(
        json.dumps({"reports": state.reports, "alerts": state.alerts}, sort_keys=True),
        encoding="utf-8",
    )
    os.replace(scratch, path)


def report_key(name: str) -> str | None:
    if name.startswith("."):
        return None
    if name.endswith(".json.gz"):
        return name.removesuffix(".json.gz")
    if name.endswith(".json"):
        return name.removesuffix(".json")
    return None


def read_report(path: Path) -> dict[str, Any]:
    """A report as JSON, whether it has been compressed yet or not."""

    if path.name.endswith(".gz"):
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            value = json.load(handle)
    else:
        value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path.name} is not a report")
    return value


def _entry(report: dict[str, Any], fallback_time: float) -> dict[str, Any] | None:
    artifact = report.get("artifact")
    final = report.get("final_verdict")
    if not isinstance(artifact, dict) or not isinstance(final, dict):
        return None
    created = fallback_time
    raw_created = report.get("created_at")
    if isinstance(raw_created, str):
        with contextlib.suppress(ValueError):
            created = datetime.fromisoformat(raw_created.replace("Z", "+00:00")).timestamp()
    metadata = artifact.get("metadata")
    adoption = metadata.get("adopted_extraction") if isinstance(metadata, dict) else None
    package = artifact.get("package")
    published = _epoch(artifact.get("published_at"))
    collected = _epoch(artifact.get("collected_at"))
    return {
        "artifact_id": str(artifact.get("artifact_id") or ""),
        "sha256": str(artifact.get("sha256") or "").lower(),
        "label": str(final.get("label") or ""),
        "created": created,
        "adopted_root": str(adoption.get("root"))
        if isinstance(adoption, dict) and adoption.get("root")
        else None,
        "ecosystem": str(package.get("ecosystem") or "") if isinstance(package, dict) else "",
        # Seconds from registry publication to collection; absent when either is unknown.
        "lag": collected - published if published is not None and collected is not None else None,
    }


def _epoch(value: object) -> float | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def collection_lags(state: PruneState, config: PruneConfig, now: float) -> dict[str, float]:
    """Median publication-to-collection lag per ecosystem over the recent window."""

    samples: dict[str, list[float]] = {}
    for entry in state.reports.values():
        lag = entry.get("lag")
        ecosystem = entry.get("ecosystem")
        created = entry.get("created")
        if (
            not isinstance(lag, int | float)
            or not ecosystem
            or not isinstance(created, int | float)
        ):
            continue
        if now - created > config.collection_lag_window_seconds:
            continue
        samples.setdefault(str(ecosystem), []).append(float(lag))
    return {
        ecosystem: statistics.median(values)
        for ecosystem, values in samples.items()
        if len(values) >= COLLECTION_LAG_MIN_REPORTS
    }


def _size(path: Path) -> int:
    if path.is_symlink() or path.is_file():
        try:
            return path.lstat().st_size
        except OSError:
            return 0
    total = 0
    for root, _, files in os.walk(path, followlinks=False):
        for name in files:
            try:
                total += (Path(root) / name).lstat().st_size
            except OSError:
                continue
    return total


def _make_writable(function: Callable[..., Any], path: str, _error: BaseException) -> None:
    # The store and the preparer leave files and directories read-only; the owner may
    # still remove them once the parent directory is writable again.
    parent = os.path.dirname(path)
    for target in (parent, path):
        try:
            mode = os.lstat(target).st_mode
            if not stat.S_ISLNK(mode):
                os.chmod(target, mode | stat.S_IWUSR | stat.S_IXUSR)
        except OSError:
            pass
    function(path)


def _remove(path: Path, root: Path) -> int:
    """Remove one entry directly below ``root``. Returns the bytes freed."""

    if path.parent.resolve() != root.resolve():
        raise ValueError(f"refusing to remove {path}: not directly below {root}")
    freed = _size(path)
    if path.is_symlink() or not path.is_dir():
        try:
            path.unlink(missing_ok=True)
        except PermissionError:
            # The store keeps archives 0400. Linux lets the owner unlink that from a
            # writable directory; Windows refuses until the file itself is writable.
            if path.is_symlink():
                raise
            path.chmod(path.stat().st_mode | stat.S_IWUSR)
            path.unlink(missing_ok=True)
    else:
        shutil.rmtree(path, onexc=_make_writable)
    return freed


def _age(path: Path, now: float) -> float:
    try:
        return now - path.lstat().st_mtime
    except OSError:
        return 0.0


class _Pass:
    def __init__(self, config: PruneConfig, state: PruneState, now: float) -> None:
        self.config = config
        self.state = state
        self.now = now
        self.removed = 0
        self.freed = 0

    def drop(self, path: Path, root: Path, why: str) -> None:
        try:
            self.freed += _remove(path, root)
            self.removed += 1
            LOGGER.debug("removed %s (%s)", path, why)
        except (OSError, ValueError) as error:
            LOGGER.warning("could not remove %s: %s", path, error)

    def index_reports(self) -> int:
        root = self.config.reports_root
        if not root.is_dir():
            return 0
        added = 0
        for path in root.iterdir():
            key = report_key(path.name)
            if key is None or key in self.state.reports:
                continue
            try:
                entry = _entry(read_report(path), path.stat().st_mtime)
            except (OSError, ValueError, EOFError) as error:
                LOGGER.debug("not indexed yet: %s (%s)", path.name, error)
                continue
            if entry is not None:
                self.state.reports[key] = entry
                added += 1
        return added

    def by_artifact(self) -> dict[str, dict[str, Any]]:
        found: dict[str, dict[str, Any]] = {}
        for entry in self.state.reports.values():
            artifact_id = entry.get("artifact_id")
            if not artifact_id:
                continue
            known = found.get(artifact_id)
            # The most cautious verdict and the newest report decide: a package analysed
            # twice keeps its evidence if either run flagged it.
            if known is None:
                found[artifact_id] = dict(entry)
            else:
                known["created"] = max(known["created"], entry["created"])
                if entry["label"] in FLAGGED_LABELS:
                    known["label"] = entry["label"]
        return found

    def analysis_inputs(self, artifacts: dict[str, dict[str, Any]]) -> None:
        prepared = self.config.prepared_root
        if prepared.is_dir():
            for path in prepared.iterdir():
                name = path.name
                if UUID_NAME.match(name) and name in artifacts:
                    self.drop(path, prepared, "report written")
                elif (
                    UUID_NAME.match(name) or (name.startswith(".") and UUID_NAME.match(name[1:37]))
                ) and _age(path, self.now) > self.config.abandoned_work_seconds:
                    self.drop(path, prepared, "abandoned")
            # Archive copies the preparer stages for one attempt. A worker stopped before
            # it removed its copy leaves one here that no later attempt will use.
            staging = prepared / ".source"
            if staging.is_dir() and not staging.is_symlink():
                for path in staging.iterdir():
                    if _age(path, self.now) > self.config.abandoned_work_seconds:
                        self.drop(path, staging, "abandoned staging copy")

        extracted = self.config.extracted_root
        if extracted.is_dir():
            adopted = {
                Path(entry["adopted_root"]).name
                for entry in self.state.reports.values()
                if entry.get("adopted_root")
                and Path(entry["adopted_root"]).parent.resolve() == extracted.resolve()
            }
            for path in extracted.iterdir():
                if path.name in adopted:
                    self.drop(path, extracted, "report written")

    def sandbox_evidence(self, artifacts: dict[str, dict[str, Any]]) -> None:
        work = self.config.dast_work_root
        if not work.is_dir():
            return
        for path in work.iterdir():
            name = path.name
            if UUID_NAME.match(name):
                entry = artifacts.get(name)
                # A directory written to in the last half hour belongs to a run that is
                # still going, whatever its earlier report says.
                if _age(path, self.now) < self.config.work_in_use_seconds:
                    continue
                if entry is None:
                    if _age(path, self.now) > self.config.abandoned_work_seconds:
                        self.drop(path, work, "abandoned")
                elif entry["label"] not in FLAGGED_LABELS:
                    self.drop(path, work, "not flagged")
                elif self.now - entry["created"] > self.config.flagged_evidence_seconds:
                    self.drop(path, work, "flagged evidence expired")
            elif name in LEGACY_WORK_DIRS and path.is_dir() and not path.is_symlink():
                for child in path.iterdir():
                    if _age(child, self.now) > self.config.abandoned_work_seconds:
                        self.drop(child, path, "legacy layout")

    def quarantine(self) -> None:
        root = self.config.quarantine_root
        if not root.is_dir():
            return
        keep_until: dict[str, float] = {}
        for entry in self.state.reports.values():
            digest = entry.get("sha256")
            if not digest:
                continue
            window = (
                self.config.flagged_artifact_seconds
                if entry["label"] in FLAGGED_LABELS
                else self.config.other_artifact_seconds
            )
            keep_until[digest] = max(keep_until.get(digest, 0.0), entry["created"] + window)
        for path in root.iterdir():
            if not SHA256_NAME.match(path.name):
                continue
            until = keep_until.get(path.name)
            if until is None:
                # No report yet: the archive is still waiting for, or in, analysis.
                if _age(path, self.now) > self.config.flagged_artifact_seconds:
                    self.drop(path, root, "never analysed")
            elif self.now > until:
                self.drop(path, root, "retention ended")

    def relay_cache(self) -> None:
        root = self.config.relay_cache_root
        if root is None or not root.is_dir() or root.is_symlink():
            return
        for path in root.iterdir():
            name = path.name
            # Finished downloads, and the partial ones a relay stopped mid-write left.
            if not (
                SHA256_NAME.match(name)
                or NPM_RELAY_NAME.match(name)
                or (name.startswith(".") and name.endswith(".tmp"))
            ):
                continue
            if _age(path, self.now) > self.config.relay_cache_seconds:
                self.drop(path, root, "relay cache unused")

    def compress_reports(self) -> int:
        root = self.config.reports_root
        if not root.is_dir():
            return 0
        exported = _json_map(self.config.export_state)
        # Without a notifier there is nothing to wait for; with one, a report it has not
        # read yet stays a plain file it can read.
        notify_path = self.config.notify_state
        notify = _json_map(notify_path) if notify_path and notify_path.exists() else None
        seen = notify.get("seen") if isinstance(notify, dict) else None
        compressed = 0
        for path in sorted(root.glob("*.json")):
            if path.name.startswith("."):
                continue
            try:
                info = path.stat()
            except OSError:
                continue
            if self.now - info.st_mtime < self.config.compress_after_seconds:
                continue
            if exported.get(path.name) != [info.st_size, info.st_mtime_ns]:
                continue  # not in the bucket yet, or rewritten since
            if notify is not None and (not isinstance(seen, dict) or path.name not in seen):
                continue
            target = path.with_name(path.name + ".gz")
            if target.exists():
                continue  # a restore wrote the plain file back; leave both
            if _compress(path, target, info):
                compressed += 1
        return compressed


def _json_map(path: Path | None) -> dict[str, Any]:
    if path is None:
        return {}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _compress(source: Path, target: Path, info: os.stat_result) -> bool:
    scratch = target.with_name(f".{target.name}.tmp")
    try:
        with source.open("rb") as reader, scratch.open("wb") as raw:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw, compresslevel=6, mtime=0) as gz:
                shutil.copyfileobj(reader, gz)
            raw.flush()
            os.fsync(raw.fileno())
        # The dashboard orders by the report's own time, but a person listing the
        # directory should still see when it was written.
        os.utime(scratch, ns=(info.st_atime_ns, info.st_mtime_ns))
        os.replace(scratch, target)
        _fsync_directory(target.parent)
        source.unlink()
        return True
    except OSError as error:
        LOGGER.warning("could not compress %s: %s", source.name, error)
        scratch.unlink(missing_ok=True)
        return False


def _fsync_directory(directory: Path) -> None:
    if os.name != "posix":
        return
    descriptor = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _gigabytes(value: int) -> str:
    return f"{value / 1024**3:.1f}GB"


def prune_once(
    config: PruneConfig,
    *,
    now: Callable[[], float] = time.time,
    poster: Callable[[str, str], None] | None = None,
    disk_usage: Callable[[Path], DiskUsage] | None = None,
    pending_jobs: Callable[[], int] | None = None,
) -> PruneResult:
    """One pass: index new reports, remove what retention allows, watch the disk."""

    moment = now()
    state = load_state(config.state_path)
    work = _Pass(config, state, moment)
    indexed = work.index_reports()
    artifacts = work.by_artifact()
    work.analysis_inputs(artifacts)
    work.sandbox_evidence(artifacts)
    work.quarantine()
    work.relay_cache()
    compressed = work.compress_reports()

    measure = disk_usage or (lambda path: DiskUsage(*shutil.disk_usage(path)))
    usage = measure(config.workspace)
    fraction = usage.used / usage.total if usage.total else 0.0
    alerts: list[str] = []

    def alert(key: str, text: str, *, every: float | None = None) -> None:
        last = state.alerts.get(key)
        if every is not None and last is not None and moment - last < every:
            return
        if _send(config, text, poster):
            state.alerts[key] = moment
            alerts.append(key)

    paused_by_us = _paused_by_prune(config.pause_file)
    summary = f"{_gigabytes(usage.used)} of {_gigabytes(usage.total)} used"
    if fraction >= config.disk_pause and not config.pause_file.exists():
        config.pause_file.write_text(f"{PAUSE_MARKER} {fraction:.0%}\n", encoding="utf-8")
        paused_by_us = True
        alert(
            "disk-pause",
            f"⛔ **Disk {fraction:.0%}: analysis paused** · still {summary} after cleanup",
        )
    elif paused_by_us and fraction < config.disk_resume:
        config.pause_file.unlink(missing_ok=True)
        paused_by_us = False
        state.alerts.pop("disk-pause", None)
        alert("disk-resume", f"✅ **Disk {fraction:.0%}: analysis resumed** · {summary}")
    elif fraction >= config.disk_warn:
        alert(
            "disk-warn",
            f"⚠️ **Disk {fraction:.0%}** · analysis VM data disk {summary}",
            every=config.alert_every_seconds,
        )

    if config.system_disk_path is not None:
        system = measure(config.system_disk_path)
        system_fraction = system.used / system.total if system.total else 0.0
        if system_fraction >= config.system_disk_warn:
            alert(
                "system-disk-warn",
                f"⚠️ **Boot disk {system_fraction:.0%}** · {_gigabytes(system.used)} of "
                f"{_gigabytes(system.total)} used. Unused container images must be removed "
                f"(`docker image ls`)",
                every=config.alert_every_seconds,
            )

    if pending_jobs is not None and not config.pause_file.exists():
        waiting = pending_jobs()
        newest = _newest_report_time(config.reports_root)
        idle_for = moment - newest if newest is not None else None
        if waiting > 0 and idle_for is not None and idle_for > config.stall_seconds:
            alert(
                "stall",
                (
                    f"⚠️ **Analysis stalled** · {waiting} jobs waiting, last report "
                    f"{idle_for / 60:.0f} minutes ago"
                ),
                every=config.alert_every_seconds,
            )

    for ecosystem, lag in sorted(collection_lags(state, config, moment).items()):
        if lag > config.collection_lag_seconds:
            alert(
                f"collection-lag-{ecosystem}",
                f"⚠️ **{ecosystem} collection lag {lag / 3_600:.0f} hours** · Median "
                f"publish-to-collect time of reports in the last "
                f"{config.collection_lag_window_seconds / 3_600:.0f} h. Collection speed "
                f"(`HYENA_POD_POLL_*`) cannot keep up with the registry publish rate",
                every=config.collection_lag_alert_every_seconds,
            )

    save_state(config.state_path, state)
    result = PruneResult(
        indexed=indexed,
        compressed=compressed,
        removed=work.removed,
        freed_bytes=work.freed,
        disk_fraction=fraction,
        paused=paused_by_us,
        alerts=tuple(alerts),
    )
    if indexed or compressed or work.removed or alerts:
        LOGGER.info(
            "indexed %d report(s), compressed %d, removed %d entr(ies) freeing %s, disk %.0f%%",
            indexed,
            compressed,
            work.removed,
            _gigabytes(work.freed),
            fraction * 100,
        )
    return result


def _paused_by_prune(pause_file: Path) -> bool:
    try:
        return pause_file.read_text(encoding="utf-8").startswith(PAUSE_MARKER)
    except OSError:
        return False


def _newest_report_time(root: Path) -> float | None:
    newest: float | None = None
    if not root.is_dir():
        return None
    for path in root.glob("*.json"):
        try:
            mtime = path.stat().st_mtime
        except OSError:
            continue
        newest = mtime if newest is None else max(newest, mtime)
    return newest


def _send(config: PruneConfig, text: str, poster: Callable[[str, str], None] | None) -> bool:
    LOGGER.warning("%s", text)
    if config.webhook_file is None:
        return False
    try:
        webhook = read_webhook(config.webhook_file)
        (poster or (lambda url, content: post(url, content)))(webhook, text)
    except (OSError, ValueError, NotifyError) as error:
        LOGGER.error("alert not delivered: %s", error)
        return False
    return True
