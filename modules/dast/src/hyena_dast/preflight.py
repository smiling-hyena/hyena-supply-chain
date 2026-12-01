"""Load a short-lived, machine-generated DAST runtime attestation."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .safety import DastSafetyProfile

ATTESTATION_SCHEMA_VERSION = 1
DEFAULT_MAX_AGE_SECONDS = 300
_CONTROL_NAMES = (
    "linux_runtime",
    "docker_socket_absent",
    "mounts_restricted",
    "artifact_read_only",
    "non_root",
    "capabilities_dropped",
    "no_new_privileges",
    "read_only_root",
    "resource_limits",
    "metadata_endpoint_blocked",
    "credentials_absent",
    "egress_blocked",
    "sinkhole_only",
    "per_run_network",
    "per_run_workspace",
    "cleanup_verified",
    "synthetic_smoke_passed",
)


class DastPreflightError(ValueError):
    """The runtime attestation cannot authorize DAST execution."""


def _timestamp(value: object) -> datetime:
    if not isinstance(value, str):
        raise DastPreflightError("attestation timestamp is missing")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise DastPreflightError("attestation timestamp is invalid") from exc
    if parsed.tzinfo is None:
        raise DastPreflightError("attestation timestamp must include a timezone")
    return parsed.astimezone(UTC)


def load_runtime_attestation(
    path: Path,
    *,
    approved_run_count: int,
    max_runs: int,
    max_age_seconds: int = DEFAULT_MAX_AGE_SECONDS,
    now: datetime | None = None,
) -> DastSafetyProfile:
    """Convert a fresh readiness report into the in-process safety profile.

    Run authorization is deliberately supplied by the caller, never trusted from
    the machine-generated attestation file.
    """

    if max_age_seconds <= 0:
        raise DastPreflightError("attestation maximum age must be positive")
    try:
        document: Any = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DastPreflightError("runtime attestation is unavailable or invalid") from exc
    if not isinstance(document, dict):
        raise DastPreflightError("runtime attestation must be a JSON object")
    if document.get("schema_version") != ATTESTATION_SCHEMA_VERSION:
        raise DastPreflightError("runtime attestation schema is unsupported")
    if document.get("environment") != "dedicated-linux-dast-vm":
        raise DastPreflightError("runtime attestation environment is not approved")
    if document.get("synthetic_only") is not True:
        raise DastPreflightError("runtime attestation is not synthetic-safe")

    generated_at = _timestamp(document.get("generated_at"))
    current = (now or datetime.now(UTC)).astimezone(UTC)
    age = current - generated_at
    if age < timedelta(seconds=-60) or age > timedelta(seconds=max_age_seconds):
        raise DastPreflightError("runtime attestation is stale")

    controls = document.get("controls")
    if not isinstance(controls, dict):
        raise DastPreflightError("runtime attestation controls are missing")
    normalized: dict[str, bool] = {}
    for name in _CONTROL_NAMES:
        value = controls.get(name)
        if not isinstance(value, bool):
            raise DastPreflightError(f"runtime attestation control is invalid: {name}")
        normalized[name] = value

    executor_name = document.get("executor_name")
    isolation_runtime = document.get("isolation_runtime")
    if not isinstance(executor_name, str) or not executor_name:
        raise DastPreflightError("runtime attestation executor is missing")
    if not isinstance(isolation_runtime, str) or not isolation_runtime:
        raise DastPreflightError("runtime attestation isolation runtime is missing")

    return DastSafetyProfile(
        executor_name=executor_name,
        isolation_runtime=isolation_runtime,
        approved_run_count=approved_run_count,
        max_runs=max_runs,
        **normalized,
    )
