"""Fail-closed DAST runtime attestation independent of a concrete executor."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class DastSafetyProfile:
    executor_name: str
    linux_runtime: bool = False
    isolation_runtime: str = ""
    docker_socket_absent: bool = False
    mounts_restricted: bool = False
    artifact_read_only: bool = False
    non_root: bool = False
    capabilities_dropped: bool = False
    no_new_privileges: bool = False
    read_only_root: bool = False
    resource_limits: bool = False
    metadata_endpoint_blocked: bool = False
    credentials_absent: bool = False
    egress_blocked: bool = False
    sinkhole_only: bool = False
    per_run_network: bool = False
    per_run_workspace: bool = False
    cleanup_verified: bool = False
    synthetic_smoke_passed: bool = False
    approved_run_count: int = 0
    max_runs: int = 0


@dataclass(frozen=True, slots=True)
class DastSafetyResult:
    allowed: bool
    failures: tuple[str, ...]


_BOOLEAN_CHECKS = (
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
_APPROVED_ISOLATION_RUNTIMES = {"firecracker", "gvisor", "kata", "runsc"}


def evaluate_safety_profile(
    profile: DastSafetyProfile | None,
    *,
    approved_executors: frozenset[str],
) -> DastSafetyResult:
    if profile is None:
        return DastSafetyResult(False, ("missing_safety_attestation",))
    failures = [name for name in _BOOLEAN_CHECKS if not getattr(profile, name)]
    if profile.executor_name not in approved_executors:
        failures.append("executor_not_approved")
    if profile.isolation_runtime.casefold() not in _APPROVED_ISOLATION_RUNTIMES:
        failures.append("isolation_runtime_not_approved")
    if profile.max_runs <= 0:
        failures.append("missing_run_limit")
    if profile.approved_run_count < 0 or profile.approved_run_count >= profile.max_runs:
        failures.append("approved_run_limit_exhausted")
    return DastSafetyResult(not failures, tuple(sorted(failures)))
