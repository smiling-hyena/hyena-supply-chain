"""Bounded, read-only snapshots of native DAST detail sections."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any
from uuid import UUID

from hyena_contracts import (
    DAST_DETAIL_SECTIONS,
    DastDetailsSnapshot,
    Ecosystem,
    bounded_dast_snapshot,
)

_NPM_FILES = {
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
_PYPI_SIGNAL_KEYS = {name: filename.removesuffix(".json") for name, filename in _NPM_FILES.items()}
_MAX_FILE_BYTES = 4 * 1024 * 1024
_MAX_TOTAL_BYTES = 32 * 1024 * 1024


def _unavailable_snapshot(
    artifact_id: UUID,
    ecosystem: Ecosystem,
    source_run_id: str | None,
    bundle_run_id: UUID,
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


def _symlinked(path: Path, stop: Path) -> bool:
    """Reject symlinked path components between the supplied root and a detail file."""
    try:
        relative = path.relative_to(stop)
    except ValueError:
        return True
    current = stop
    if current.is_symlink():
        return True
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            return True
    return False


def _read_npm_file(path: Path) -> tuple[dict[str, Any] | None, str | None, int]:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        return None, f"could not open detail file ({type(exc).__name__})", 0
    try:
        with os.fdopen(descriptor, "rb") as stream:
            metadata = os.fstat(stream.fileno())
            if not stat.S_ISREG(metadata.st_mode):
                return None, "detail file is not a regular file", 0
            size = metadata.st_size
            if size > _MAX_FILE_BYTES:
                return None, f"detail file exceeds {_MAX_FILE_BYTES} byte limit", size
            raw = stream.read(_MAX_FILE_BYTES + 1)
        if len(raw) > _MAX_FILE_BYTES:
            return None, f"detail file exceeds {_MAX_FILE_BYTES} byte limit", len(raw)
        parsed = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, f"invalid detail JSON ({type(exc).__name__})", 0
    if not isinstance(parsed, dict):
        return None, "detail JSON root is not an object", len(raw)
    return parsed, None, len(raw)


def npm_details_snapshot(
    log_root: Path,
    run_id: str,
    artifact_id: UUID,
    bundle_run_id: UUID,
) -> DastDetailsSnapshot:
    """Read only npm's nine fixed signal files; reject links, oversized, and malformed files."""
    source_run_id = run_id if isinstance(run_id, str) else None
    if (
        not source_run_id
        or source_run_id in {".", ".."}
        or Path(source_run_id).name != source_run_id
    ):
        return _unavailable_snapshot(
            artifact_id, Ecosystem.NPM, source_run_id, bundle_run_id, "invalid native npm run id"
        )
    root = Path(log_root)
    run_directory = root / source_run_id
    signal_directory = run_directory / "signals"
    if _symlinked(signal_directory, root):
        return _unavailable_snapshot(
            artifact_id,
            Ecosystem.NPM,
            source_run_id,
            bundle_run_id,
            "symlinked signal directory refused",
        )
    if not signal_directory.is_dir():
        return _unavailable_snapshot(
            artifact_id,
            Ecosystem.NPM,
            source_run_id,
            bundle_run_id,
            "npm signal directory not found",
        )

    sections: dict[str, dict[str, Any] | None] = {}
    unavailable: dict[str, str] = {}
    total_bytes = 0
    for name in DAST_DETAIL_SECTIONS:
        if name == "coverage":
            path = run_directory / "require-probe.json"
            use_summary_fallback = False
            if _symlinked(path, root):
                sections[name] = None
                unavailable[name] = "symlinked coverage detail file refused"
                continue
            if not path.exists():
                path = signal_directory / "summary.json"
                use_summary_fallback = True
        else:
            path = signal_directory / _NPM_FILES[name]
            use_summary_fallback = False
        if _symlinked(path, root):
            sections[name] = None
            unavailable[name] = "symlinked detail file refused"
            continue
        if not path.exists():
            sections[name] = None
            unavailable[name] = "npm detail file not found"
            continue
        try:
            size = path.stat().st_size
        except OSError as exc:
            sections[name] = None
            unavailable[name] = f"could not stat detail file ({type(exc).__name__})"
            continue
        if size > _MAX_FILE_BYTES:
            sections[name] = None
            unavailable[name] = f"detail file exceeds {_MAX_FILE_BYTES} byte limit"
            continue
        if total_bytes + size > _MAX_TOTAL_BYTES:
            sections[name] = None
            unavailable[name] = f"npm detail files exceed {_MAX_TOTAL_BYTES} byte total limit"
            continue
        data, reason, actual_size = _read_npm_file(path)
        if data is None:
            sections[name] = None
            unavailable[name] = reason or "detail file unavailable"
            continue
        total_bytes += actual_size
        if use_summary_fallback:
            coverage = data.get("require_probe")
            if isinstance(coverage, dict):
                sections[name] = coverage
            else:
                sections[name] = None
                unavailable[name] = "require-probe detail missing from npm summary"
        else:
            sections[name] = data

    return bounded_dast_snapshot(
        artifact_id=artifact_id,
        ecosystem=Ecosystem.NPM,
        source_run_id=source_run_id,
        bundle_run_id=bundle_run_id,
        sections=sections,
        unavailable=unavailable,
    )


def pypi_details_snapshot(
    report: Any,
    artifact_id: UUID,
    bundle_run_id: UUID,
) -> DastDetailsSnapshot:
    """Bound the native PyPI report's signal dictionaries without writing or mutating it."""
    analysis_id = getattr(report, "analysis_id", None)
    if isinstance(report, dict):
        analysis_id = report.get("analysis_id", analysis_id)
        native = report.get("signals")
    else:
        native = getattr(report, "signals", None)
    source_run_id = str(analysis_id) if analysis_id is not None else None
    if not isinstance(native, dict):
        return _unavailable_snapshot(
            artifact_id,
            Ecosystem.PYPI,
            source_run_id,
            bundle_run_id,
            "native PyPI signals unavailable",
        )

    sections: dict[str, dict[str, Any] | None] = {}
    unavailable: dict[str, str] = {}
    for name in DAST_DETAIL_SECTIONS:
        if name == "coverage":
            analysis = (
                report.get("analysis")
                if isinstance(report, dict)
                else getattr(report, "analysis", None)
            )
            if isinstance(analysis, dict):
                sections[name] = analysis
            else:
                sections[name] = None
                unavailable[name] = "native PyPI analysis coverage not recorded"
            continue
        value = native.get(_PYPI_SIGNAL_KEYS[name])
        if isinstance(value, dict):
            sections[name] = value
        else:
            sections[name] = None
            unavailable[name] = "native PyPI section not recorded"
    return bounded_dast_snapshot(
        artifact_id=artifact_id,
        ecosystem=Ecosystem.PYPI,
        source_run_id=source_run_id,
        bundle_run_id=bundle_run_id,
        sections=sections,
        unavailable=unavailable,
    )
