"""Explicitly gated adapters for the npm/PyPI DAST runtimes."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol
from uuid import UUID

from hyena_contracts import (
    DastInput,
    Ecosystem,
    FailureReasonCode,
    ProducerInfo,
    SignalBundle,
    StageOutcome,
)
from hyena_pipeline import ArtifactStore

from . import npm_adapter, pypi_adapter, storage
from .eligibility import select_candidate
from .preflight import DastPreflightError, load_runtime_attestation
from .safety import DastSafetyProfile, evaluate_safety_profile

ADAPTER_VERSION = "0.2.0"
PRODUCER = ProducerInfo(name="hyena-dast-sandbox-adapter", version=ADAPTER_VERSION)


@dataclass(frozen=True, slots=True)
class DastRuntimeConfig:
    runtime_root: Path
    work_root: Path | None = None
    execution_enabled: bool = False
    network: str = "sinkhole"
    timeout_seconds: int = 240
    approved_executors: frozenset[str] = frozenset({"local-isolated"})
    safety_profile: DastSafetyProfile | None = None
    artifact_store: ArtifactStore | None = None

    def __post_init__(self) -> None:
        if self.timeout_seconds <= 0:
            raise ValueError("DAST timeout must be positive")
        if self.network != "sinkhole":
            raise ValueError("DAST network mode must remain sinkhole")
        if self.execution_enabled and not self.runtime_root.is_dir():
            raise ValueError("enabled DAST runtime root does not exist")
        if self.execution_enabled:
            if self.work_root is None:
                raise ValueError("enabled DAST requires an explicit data work root")
            resolved_parts = {part.lower() for part in self.work_root.resolve().parts}
            if "data" not in resolved_parts:
                raise ValueError("DAST work root must be located under a data/ directory")

    @classmethod
    def from_env(cls) -> DastRuntimeConfig | None:
        root = os.getenv("HYENA_DAST_RUNTIME_ROOT")
        if not root:
            return None
        enabled = os.getenv("HYENA_DAST_ENABLE_EXECUTION") == "1"
        profile = None
        if enabled:
            attestation_path = os.getenv("HYENA_DAST_ATTESTATION_PATH")
            if not attestation_path:
                raise DastPreflightError("enabled DAST requires a runtime attestation")
            try:
                approved_run_count = int(os.getenv("HYENA_DAST_APPROVED_RUN_COUNT", "-1"))
                max_runs = int(os.getenv("HYENA_DAST_MAX_RUNS", "0"))
                max_age = int(os.getenv("HYENA_DAST_ATTESTATION_MAX_AGE_SECONDS", "300"))
            except ValueError as exc:
                raise DastPreflightError("DAST run authorization is invalid") from exc
            profile = load_runtime_attestation(
                Path(attestation_path),
                approved_run_count=approved_run_count,
                max_runs=max_runs,
                max_age_seconds=max_age,
            )
        return cls(
            runtime_root=Path(root),
            work_root=(Path(value) if (value := os.getenv("HYENA_DAST_WORK_ROOT")) else None),
            execution_enabled=enabled,
            timeout_seconds=int(os.getenv("HYENA_DAST_TIMEOUT_SECONDS", "240")),
            safety_profile=profile,
        )


class DastExecutor(Protocol):
    # Read-only: the analyzer only ever compares this against the approved-executor
    # set and the safety profile, and every real executor is a frozen dataclass. A
    # mutable attribute here made those frozen executors fail to satisfy the protocol.
    @property
    def name(self) -> str: ...

    def execute(self, value: DastInput, config: DastRuntimeConfig) -> SignalBundle: ...


class LocalIsolatedExecutor:
    """Adapter for an already-attested local VM/gVisor runtime."""

    name = "local-isolated"

    def execute(self, value: DastInput, config: DastRuntimeConfig) -> SignalBundle:
        manifest = value.prepared_artifact.artifact
        reference = manifest.artifact_reference
        if reference is None:
            raise storage.ArtifactNotFoundError("DAST requires an artifact_reference")
        if config.artifact_store is None or config.work_root is None:
            raise storage.ArtifactNotFoundError(
                "DAST requires an injected private artifact store and work root"
            )
        artifact_path = storage.stage_artifact_reference(
            reference,
            store=config.artifact_store,
            work_root=config.work_root,
        )
        if manifest.package.ecosystem is Ecosystem.NPM:
            return npm_adapter.build_npm_signal_bundle(
                artifact_path=artifact_path,
                artifact_id=manifest.artifact_id,
                npm_root=config.runtime_root / "npm",
                work_root=config.work_root,
                timeout_seconds=config.timeout_seconds,
            )
        if manifest.package.ecosystem is Ecosystem.PYPI:
            return pypi_adapter.build_pypi_signal_bundle(
                artifact_path=artifact_path,
                artifact_id=manifest.artifact_id,
                package_name=manifest.package.name,
                package_version=manifest.package.version,
                artifact_filename=manifest.filename,
                network=config.network,
                timeout=config.timeout_seconds,
                runtime_root=config.runtime_root,
                work_root=config.work_root,
            )
        return _bundle(
            manifest.artifact_id,
            StageOutcome.UNSUPPORTED,
            f"ecosystem {manifest.package.ecosystem.value} is not supported by DAST",
        )


class SyntheticExecutor:
    """Non-executing test executor; it never opens or runs an artifact."""

    name = "synthetic"

    def execute(self, value: DastInput, config: DastRuntimeConfig) -> SignalBundle:
        del config
        return _bundle(
            value.prepared_artifact.artifact.artifact_id,
            StageOutcome.SKIPPED,
            "synthetic executor performed no package execution",
        )


def _bundle(
    artifact_id: UUID,
    outcome: StageOutcome,
    error: str,
    reason_code: FailureReasonCode | None = None,
    reason_details: list[str] | tuple[str, ...] = (),
) -> SignalBundle:
    return SignalBundle(
        artifact_id=artifact_id,
        producer=PRODUCER,
        outcome=outcome,
        error=error,
        reason_code=reason_code,
        reason_details=list(reason_details),
    )


def analyze(
    value: DastInput,
    config: DastRuntimeConfig | None = None,
    *,
    executor: DastExecutor | None = None,
) -> SignalBundle:
    """Run only when an isolated runtime is explicitly configured and enabled."""

    manifest = value.prepared_artifact.artifact
    artifact_id = manifest.artifact_id
    if value.prepared_artifact.outcome is not StageOutcome.SUCCEEDED:
        return _bundle(
            artifact_id,
            StageOutcome.FAILED,
            "prepared artifact is not successful",
            FailureReasonCode.NOT_ELIGIBLE,
            ["prepared_artifact_not_successful"],
        )
    if value.sast_signals.outcome is not StageOutcome.SUCCEEDED:
        return _bundle(
            artifact_id,
            StageOutcome.FAILED,
            "SAST did not succeed",
            FailureReasonCode.NOT_ELIGIBLE,
            ["sast_not_successful"],
        )

    try:
        runtime = config or DastRuntimeConfig.from_env()
    except DastPreflightError:
        return _bundle(
            artifact_id,
            StageOutcome.BLOCKED,
            "safety_gate_failed:runtime_attestation_invalid",
            FailureReasonCode.SAFETY_GATE_FAILED,
            ["runtime_attestation_invalid"],
        )
    if runtime is None or not runtime.execution_enabled:
        return _bundle(
            artifact_id,
            StageOutcome.SKIPPED,
            "DAST execution was not enabled; no dynamic behavior was observed",
            FailureReasonCode.EXECUTION_DISABLED,
        )

    eligibility = select_candidate(
        value.sast_signals, max_runs=1, ecosystem=manifest.package.ecosystem.value
    )
    if eligibility.status.value == "skipped":
        return _bundle(
            artifact_id,
            StageOutcome.SKIPPED,
            f"DAST eligibility skipped: {','.join(eligibility.reason_codes)}",
            FailureReasonCode.NOT_ELIGIBLE,
            eligibility.reason_codes,
        )

    selected_executor = executor or LocalIsolatedExecutor()
    safety = evaluate_safety_profile(
        runtime.safety_profile,
        approved_executors=runtime.approved_executors,
    )
    if selected_executor.name not in runtime.approved_executors:
        safety = safety.__class__(
            False,
            tuple(sorted(set(safety.failures) | {"selected_executor_not_approved"})),
        )
    if runtime.safety_profile and runtime.safety_profile.executor_name != selected_executor.name:
        safety = safety.__class__(
            False,
            tuple(sorted(set(safety.failures) | {"executor_attestation_mismatch"})),
        )
    if not safety.allowed:
        return _bundle(
            artifact_id,
            StageOutcome.BLOCKED,
            f"safety_gate_failed:{','.join(safety.failures)}",
            FailureReasonCode.SAFETY_GATE_FAILED,
            safety.failures,
        )

    try:
        return selected_executor.execute(value, runtime)
    except Exception as exc:
        return _bundle(
            artifact_id,
            StageOutcome.FAILED,
            f"DAST adapter failed: {exc}",
            FailureReasonCode.ADAPTER_FAILED,
        )
