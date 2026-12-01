"""Read bounded DAST detail from a report snapshot or its retained source artifact."""

from __future__ import annotations

import errno
import json
import os
import re
import stat
from pathlib import Path
from typing import Any
from uuid import UUID

from hyena_contracts import (
    DAST_DETAIL_SECTIONS,
    DAST_DETAILS_KEY,
    DastDetailsSnapshot,
    Ecosystem,
    bounded_dast_snapshot,
)

_NPM_RUN_ID = re.compile(r"^\d{8}-\d{6}-\d+$")
_NPM_SECTION_FILES = {
    "process": "process_signals.json",
    "filesystem": "filesystem_signals.json",
    "network": "network_signals.json",
    "env": "env_signals.json",
    "code": "code_signals.json",
    "timing": "timing_signals.json",
    "evasion": "evasion_signals.json",
    "reputation": "reputation_context.json",
    "correlations": "correlations.json",
}
_NPM_COVERAGE_FIELDS = (
    "require_probe",
    "entry_point",
    "entry_point_kind",
    "entry_point_attempts",
    "called_functions",
    "module_sweep",
    "module_sweep_budget_exhausted",
    "fallback_used",
    "fallback_loaded",
    "install_succeeded",
    "require_or_import_succeeded",
    "stages",
)
_NPM_SECTION_BYTES = 8 * 1024 * 1024
_NPM_TOTAL_BYTES = 32 * 1024 * 1024
_PYPI_REPORT_BYTES = 32 * 1024 * 1024
_SNAPSHOT_BYTES = 1024 * 1024
_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


class _ReadIssue(Exception):
    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(reason)


def _uuid(value: object) -> UUID | None:
    if isinstance(value, UUID):
        return value
    if not isinstance(value, str):
        return None
    try:
        return UUID(value)
    except (ValueError, AttributeError):
        return None


def _object(value: object) -> dict[str, Any] | None:
    return value if isinstance(value, dict) else None


def _summary_signal(report: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]] | None:
    bundle = _object(report.get("dast_signals"))
    if bundle is None:
        return None
    signals = bundle.get("signals")
    if not isinstance(signals, list):
        return None
    matches = [
        signal
        for raw in signals
        if (signal := _object(raw)) is not None and signal.get("signal_type") == "dast-summary"
    ]
    if len(matches) != 1:
        return None
    payload = _object(matches[0].get("payload"))
    return (bundle, payload) if payload is not None else None


def _identity(report: dict[str, Any]) -> tuple[UUID, Ecosystem, UUID, dict[str, Any]] | None:
    artifact = _object(report.get("artifact"))
    package = _object(artifact.get("package")) if artifact else None
    bundle = _object(report.get("dast_signals"))
    if not artifact or not package or not bundle:
        return None
    artifact_id = _uuid(artifact.get("artifact_id"))
    bundle_artifact_id = _uuid(bundle.get("artifact_id"))
    bundle_run_id = _uuid(bundle.get("run_id"))
    if artifact_id is None or bundle_artifact_id != artifact_id or bundle_run_id is None:
        return None
    ecosystem_value = package.get("ecosystem")
    try:
        ecosystem = Ecosystem(ecosystem_value)
    except (ValueError, TypeError):
        return None
    if ecosystem not in {Ecosystem.NPM, Ecosystem.PYPI}:
        return None
    summary = _summary_signal(report)
    if summary is None or summary[0] is not bundle:
        return None
    return artifact_id, ecosystem, bundle_run_id, summary[1]


def _response(
    *,
    source: str,
    snapshot: DastDetailsSnapshot | None,
    reason: str | None = None,
) -> dict[str, Any]:
    if snapshot is None:
        return {
            "status": "unavailable",
            "source": "unavailable",
            "snapshot": None,
            "reason": reason,
        }
    statuses = [section.status for section in snapshot.sections.values()]
    if not statuses or all(status == "unavailable" for status in statuses):
        status = "unavailable"
    elif all(status == "available" for status in statuses):
        status = "available"
    else:
        status = "partial"
    if status == "available":
        reason = None
    elif reason is None:
        reason = next(
            (
                section.reason
                for section in snapshot.sections.values()
                if section.status != "available" and section.reason
            ),
            "details_incomplete" if status == "partial" else "details_unavailable",
        )
    if status == "unavailable":
        source = "unavailable"
    return {
        "status": status,
        "source": source,
        "snapshot": snapshot.model_dump(mode="json"),
        "reason": reason,
    }


def _empty_snapshot(
    artifact_id: UUID,
    ecosystem: Ecosystem,
    bundle_run_id: UUID,
    source_run_id: str | None,
    reason: str,
) -> DastDetailsSnapshot:
    return bounded_dast_snapshot(
        artifact_id=artifact_id,
        ecosystem=ecosystem,
        source_run_id=source_run_id,
        bundle_run_id=bundle_run_id,
        sections={},
        unavailable={name: reason for name in DAST_DETAIL_SECTIONS},
    )


def _open_absolute_directory(path: Path) -> int:
    """Open every path component without following symlinks."""
    absolute = Path(os.path.abspath(os.fspath(path)))
    fd = os.open(absolute.anchor or os.sep, _DIR_FLAGS | _NOFOLLOW)
    try:
        for part in absolute.parts[1:]:
            child = os.open(part, _DIR_FLAGS | _NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
            if not stat.S_ISDIR(os.fstat(fd).st_mode):
                raise _ReadIssue("unsafe_path")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _read_beneath(root_fd: int, directories: tuple[str, ...], filename: str, limit: int) -> bytes:
    """Read one fixed-name regular file via dirfds; reject symlinks and races."""
    parent_fd = os.dup(root_fd)
    file_fd: int | None = None
    try:
        for part in directories:
            child_fd = os.open(part, _DIR_FLAGS | _NOFOLLOW, dir_fd=parent_fd)
            os.close(parent_fd)
            parent_fd = child_fd
            if not stat.S_ISDIR(os.fstat(parent_fd).st_mode):
                raise _ReadIssue("unsafe_path")
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0) | _NOFOLLOW
        file_fd = os.open(filename, flags, dir_fd=parent_fd)
        info = os.fstat(file_fd)
        if not stat.S_ISREG(info.st_mode):
            raise _ReadIssue("not_regular_file")
        if info.st_size > limit:
            raise _ReadIssue("file_too_large")
        chunks: list[bytes] = []
        size = 0
        while size <= limit:
            chunk = os.read(file_fd, min(64 * 1024, limit + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        if size > limit:
            raise _ReadIssue("file_too_large")
        return b"".join(chunks)
    except _ReadIssue:
        raise
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise _ReadIssue("symlink_rejected") from None
        if error.errno == errno.ENOENT:
            raise _ReadIssue("file_missing") from None
        if error.errno in {errno.ENOTDIR, errno.EISDIR}:
            raise _ReadIssue("unsafe_path") from None
        raise _ReadIssue("read_failed") from None
    finally:
        if file_fd is not None:
            os.close(file_fd)
        os.close(parent_fd)


def _read_json(
    root_fd: int, directories: tuple[str, ...], filename: str, limit: int
) -> tuple[dict[str, Any] | None, int, str | None]:
    try:
        raw = _read_beneath(root_fd, directories, filename, limit)
    except _ReadIssue as issue:
        return None, 0, issue.reason
    try:
        value = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return None, len(raw), "invalid_json"
    if not isinstance(value, dict):
        return None, len(raw), "invalid_shape"
    return value, len(raw), None


def _unavailable_snapshot(
    artifact_id: UUID,
    ecosystem: Ecosystem,
    bundle_run_id: UUID,
    source_run_id: str | None,
    reason: str,
) -> dict[str, Any]:
    return _response(
        source="unavailable",
        snapshot=_empty_snapshot(artifact_id, ecosystem, bundle_run_id, source_run_id, reason),
        reason=reason,
    )


def _validate_embedded_snapshot(
    raw: object,
    *,
    artifact_id: UUID,
    ecosystem: Ecosystem,
    bundle_run_id: UUID,
    summary_payload: dict[str, Any],
) -> DastDetailsSnapshot | None:
    if not isinstance(raw, dict):
        return None
    try:
        snapshot = DastDetailsSnapshot.model_validate(raw)
        encoded = json.dumps(
            snapshot.model_dump(mode="json"), ensure_ascii=False, separators=(",", ":")
        )
        if len(encoded.encode("utf-8")) > 1024 * 1024:
            return None
    except (ValueError, TypeError, UnicodeEncodeError):
        return None
    if snapshot.artifact_id != artifact_id or snapshot.ecosystem != ecosystem:
        return None
    if snapshot.bundle_run_id != bundle_run_id:
        return None
    if set(snapshot.sections) != set(DAST_DETAIL_SECTIONS):
        return None
    if ecosystem is Ecosystem.NPM:
        npm_run_id = summary_payload.get("run_id")
        if not isinstance(npm_run_id, str) or not _NPM_RUN_ID.fullmatch(npm_run_id):
            return None
        if snapshot.source_run_id != npm_run_id:
            return None
    else:
        native_id = summary_payload.get("analysis_id") or summary_payload.get("native_analysis_id")
        if native_id is not None and snapshot.source_run_id != str(native_id):
            return None
    return snapshot


def _pypi_name(value: object) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    return re.sub(r"[-_.]+", "-", value.strip()).lower()


def _event_key(event: object) -> str | None:
    if not isinstance(event, dict):
        return None
    timestamp = event.get("timestamp")
    if not isinstance(timestamp, str) or not timestamp:
        return None
    for key in ("type", "source", "category", "stage"):
        if not isinstance(event.get(key), str) or not event[key]:
            return None
    data = event.get("data")
    if not isinstance(data, dict):
        return None
    identity = {
        key: event.get(key)
        for key in ("timestamp", "source", "category", "type", "stage", "pid", "ppid", "data")
    }
    try:
        return json.dumps(identity, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError):
        return None


def _pypi_event_anchor(report: dict[str, Any], native: dict[str, Any]) -> bool:
    report_bundle = _object(report.get("dast_signals"))
    signals = report_bundle.get("signals") if report_bundle else None
    behavior = _object(native.get("behavior"))
    if not isinstance(signals, list) or behavior is None:
        return False
    report_keys: set[str] = set()
    for raw_signal in signals:
        signal = _object(raw_signal)
        payload = _object(signal.get("payload")) if signal else None
        detail = _object(payload.get("detail")) if payload else None
        key = _event_key(detail)
        if key:
            report_keys.add(key)
    if not report_keys:
        return False
    for name in ("processes", "files", "connections", "privilege", "dns"):
        events = behavior.get(name)
        if not isinstance(events, list):
            continue
        for event in events:
            key = _event_key(event)
            if key and key in report_keys:
                return True
    return False


def _pypi_sections(
    native: dict[str, Any],
) -> tuple[dict[str, dict[str, Any] | None], dict[str, str]]:
    signals = _object(native.get("signals")) or {}
    sections: dict[str, dict[str, Any] | None] = {}
    unavailable: dict[str, str] = {}
    mapping = {
        "process": "process_signals",
        "filesystem": "filesystem_signals",
        "network": "network_signals",
        "env": "env_signals",
        "code": "code_signals",
        "timing": "timing_signals",
        "evasion": "evasion_signals",
        "reputation": "reputation_context",
        "correlations": "correlations",
    }
    for name, key in mapping.items():
        value = signals.get(key)
        if isinstance(value, dict):
            sections[name] = value
        else:
            sections[name] = None
            unavailable[name] = "section_not_recorded"
    analysis = _object(native.get("analysis"))
    if analysis is not None:
        sections["coverage"] = analysis
    else:
        sections["coverage"] = None
        unavailable["coverage"] = "coverage_not_recorded"
    return sections, unavailable


def _pypi_retained(
    report: dict[str, Any],
    root_fd: int,
    artifact_id: UUID,
    ecosystem: Ecosystem,
    bundle_run_id: UUID,
    summary_payload: dict[str, Any],
) -> dict[str, Any]:
    raw, _, read_reason = _read_json(
        root_fd, (str(artifact_id), "results"), f"{artifact_id}.json", _PYPI_REPORT_BYTES
    )
    if raw is None:
        reason = read_reason or "native_report_unavailable"
        return _unavailable_snapshot(artifact_id, ecosystem, bundle_run_id, None, reason)
    package = _object(raw.get("package"))
    artifact = _object(report.get("artifact"))
    report_package = _object(artifact.get("package")) if artifact else None
    if not package or not report_package:
        return _unavailable_snapshot(
            artifact_id, ecosystem, bundle_run_id, None, "package_identity_missing"
        )
    if (
        package.get("ecosystem") != "pypi"
        or _pypi_name(package.get("name")) != _pypi_name(report_package.get("name"))
        or str(package.get("version") or "") != str(report_package.get("version") or "")
    ):
        return _unavailable_snapshot(
            artifact_id, ecosystem, bundle_run_id, None, "package_identity_mismatch"
        )
    analysis_id = raw.get("analysis_id")
    if not isinstance(analysis_id, str) or not analysis_id:
        return _unavailable_snapshot(
            artifact_id, ecosystem, bundle_run_id, None, "native_run_id_missing"
        )
    reported_id = summary_payload.get("analysis_id") or summary_payload.get("native_analysis_id")
    if reported_id is not None:
        if str(reported_id) != analysis_id:
            return _unavailable_snapshot(
                artifact_id, ecosystem, bundle_run_id, None, "run_identity_mismatch"
            )
    elif not _pypi_event_anchor(report, raw):
        return _unavailable_snapshot(
            artifact_id, ecosystem, bundle_run_id, analysis_id, "identity_unverified"
        )
    sections, unavailable = _pypi_sections(raw)
    snapshot = bounded_dast_snapshot(
        artifact_id=artifact_id,
        ecosystem=ecosystem,
        source_run_id=analysis_id,
        bundle_run_id=bundle_run_id,
        sections=sections,
        unavailable=unavailable,
    )
    return _response(source="retained_artifacts", snapshot=snapshot)


def _npm_retained(
    report: dict[str, Any],
    root_fd: int,
    artifact_id: UUID,
    ecosystem: Ecosystem,
    bundle_run_id: UUID,
    summary_payload: dict[str, Any],
) -> dict[str, Any]:
    run_id = summary_payload.get("run_id")
    if not isinstance(run_id, str) or not _NPM_RUN_ID.fullmatch(run_id):
        return _unavailable_snapshot(
            artifact_id, ecosystem, bundle_run_id, None, "native_run_id_missing"
        )
    base = (str(artifact_id), "logs", run_id)
    summary, summary_size, reason = _read_json(
        root_fd, (*base, "signals"), "summary.json", _NPM_SECTION_BYTES
    )
    if summary is None:
        return _unavailable_snapshot(
            artifact_id, ecosystem, bundle_run_id, run_id, reason or "summary_unavailable"
        )
    if summary.get("run_id") != run_id:
        return _unavailable_snapshot(
            artifact_id, ecosystem, bundle_run_id, run_id, "run_identity_mismatch"
        )

    sections: dict[str, dict[str, Any] | None] = {}
    unavailable: dict[str, str] = {}
    used = summary_size
    for name, filename in _NPM_SECTION_FILES.items():
        if used >= _NPM_TOTAL_BYTES:
            sections[name] = None
            unavailable[name] = "aggregate_size_limit"
            continue
        remaining = min(_NPM_SECTION_BYTES, _NPM_TOTAL_BYTES - used)
        value, size, read_reason = _read_json(root_fd, (*base, "signals"), filename, remaining)
        used += size
        if value is None:
            sections[name] = None
            unavailable[name] = read_reason or "section_unavailable"
        else:
            sections[name] = value

    coverage: dict[str, Any] = {}
    if used < _NPM_TOTAL_BYTES:
        probe, size, probe_reason = _read_json(
            root_fd,
            (*base,),
            "require-probe.json",
            min(_NPM_SECTION_BYTES, _NPM_TOTAL_BYTES - used),
        )
        used += size
        if isinstance(probe, dict):
            coverage["require_probe"] = probe
        elif probe_reason not in {"file_missing"}:
            unavailable["coverage"] = probe_reason or "coverage_unavailable"
    if "require_probe" not in coverage and isinstance(summary.get("require_probe"), dict):
        coverage["require_probe"] = summary["require_probe"]
    coverage.update(
        {
            key: summary[key]
            for key in _NPM_COVERAGE_FIELDS
            if key in summary and key != "require_probe"
        }
    )
    if coverage:
        sections["coverage"] = coverage
    else:
        sections["coverage"] = None
        unavailable.setdefault("coverage", "coverage_not_recorded")

    snapshot = bounded_dast_snapshot(
        artifact_id=artifact_id,
        ecosystem=ecosystem,
        source_run_id=run_id,
        bundle_run_id=bundle_run_id,
        sections=sections,
        unavailable=unavailable,
    )
    return _response(source="retained_artifacts", snapshot=snapshot)


def report_dast_context(report: dict[str, Any], work_root: Path | None = None) -> dict[str, Any]:
    """Return an identity-checked DAST detail snapshot without mutating report/log data."""
    if not isinstance(report, dict):
        return {
            "status": "unavailable",
            "source": "unavailable",
            "snapshot": None,
            "reason": "invalid_report",
        }
    identity = _identity(report)
    if identity is None:
        return {
            "status": "unavailable",
            "source": "unavailable",
            "snapshot": None,
            "reason": "identity_unavailable",
        }
    artifact_id, ecosystem, bundle_run_id, summary_payload = identity
    embedded = summary_payload.get(DAST_DETAILS_KEY)
    if embedded is not None:
        snapshot = _validate_embedded_snapshot(
            embedded,
            artifact_id=artifact_id,
            ecosystem=ecosystem,
            bundle_run_id=bundle_run_id,
            summary_payload=summary_payload,
        )
        if snapshot is None:
            return _unavailable_snapshot(
                artifact_id, ecosystem, bundle_run_id, None, "snapshot_identity_or_schema_invalid"
            )
        return _response(source="report", snapshot=snapshot)

    configured = work_root
    if configured is None:
        env_root = os.environ.get("HYENA_DASHBOARD_DAST_ROOT")
        configured = Path(env_root) if env_root else None
    if configured is None:
        return _unavailable_snapshot(
            artifact_id, ecosystem, bundle_run_id, None, "dast_work_root_not_configured"
        )
    try:
        root_fd = _open_absolute_directory(Path(configured))
    except _ReadIssue as issue:
        return _unavailable_snapshot(artifact_id, ecosystem, bundle_run_id, None, issue.reason)
    except OSError:
        return _unavailable_snapshot(
            artifact_id, ecosystem, bundle_run_id, None, "dast_work_root_unavailable"
        )
    try:
        if ecosystem is Ecosystem.NPM:
            return _npm_retained(
                report, root_fd, artifact_id, ecosystem, bundle_run_id, summary_payload
            )
        return _pypi_retained(
            report, root_fd, artifact_id, ecosystem, bundle_run_id, summary_payload
        )
    finally:
        os.close(root_fd)
