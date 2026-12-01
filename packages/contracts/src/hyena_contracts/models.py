"""Pydantic models are the source of truth for Hyena's JSON contracts."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SCHEMA_VERSION = "1.0.0"
Score = Annotated[float, Field(ge=0.0, le=1.0)]


def utc_now() -> datetime:
    return datetime.now(UTC)


class ContractModel(BaseModel):
    model_config = ConfigDict(extra="forbid", use_enum_values=False)
    schema_version: Literal["1.0.0"] = SCHEMA_VERSION


class Ecosystem(StrEnum):
    NPM = "npm"
    PYPI = "pypi"


class RegistryEventType(StrEnum):
    PACKAGE_CHANGED = "package_changed"
    RELEASE_CREATED = "release_created"
    ARTIFACT_ADDED = "artifact_added"
    ARTIFACT_REMOVED = "artifact_removed"
    RELEASE_YANKED = "release_yanked"
    PACKAGE_DELETED = "package_deleted"


class ArtifactStatus(StrEnum):
    PENDING = "pending"
    AVAILABLE = "available"
    OVERSIZE = "oversize"
    FETCH_FAILED = "fetch_failed"
    REMOVED = "removed"


class ArtifactQuarantineStatus(StrEnum):
    QUARANTINED = "quarantined"
    RELEASED_FOR_STATIC_ANALYSIS = "released_for_static_analysis"
    REJECTED = "rejected"
    MISSING = "missing"


class ArtifactIntegrityStatus(StrEnum):
    VERIFIED = "verified"
    FAILED = "failed"


class JobType(StrEnum):
    FETCH = "fetch"
    PREPARE = "prepare"
    SAST = "sast"
    DAST = "dast"
    LLM = "llm"
    REPORT = "report"
    HUMAN_REVIEW = "human_review"


class JobStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    RETRY_WAIT = "retry_wait"
    SUCCEEDED = "succeeded"
    DEAD_LETTER = "dead_letter"


class StageOutcome(StrEnum):
    SUCCEEDED = "succeeded"
    # The stage ran and produced valid observations, but the run itself did not
    # complete every planned step (a lifecycle script exited non-zero, a probe
    # was cut short, packet capture only parsed part of the traffic). Kept
    # distinct from SUCCEEDED so the incompleteness stays visible, and from
    # FAILED so evidence that was genuinely collected is not discarded.
    PARTIAL = "partial"
    FAILED = "failed"
    UNSUPPORTED = "unsupported"
    SKIPPED = "skipped"
    REJECTED = "rejected"
    BLOCKED = "blocked"


class StageFailureCode(StrEnum):
    ARTIFACT_MISSING = "artifact_missing"
    ARTIFACT_INTEGRITY_FAILED = "artifact_integrity_failed"
    ARTIFACT_QUARANTINED_BY_HOST_SECURITY = "artifact_quarantined_by_host_security"
    ARTIFACT_REJECTED = "artifact_rejected"
    SAFETY_GATE_FAILED = "safety_gate_failed"


class PipelineStage(StrEnum):
    COLLECTED = "collected"
    SAST_PENDING = "sast_pending"
    SAST_COMPLETE = "sast_complete"
    DAST_PENDING = "dast_pending"
    DAST_COMPLETE = "dast_complete"
    DAST_SKIPPED = "dast_skipped"
    DAST_BLOCKED = "dast_blocked"
    LLM_PENDING = "llm_pending"
    LLM_COMPLETE = "llm_complete"
    REPORTED = "reported"
    HUMAN_REVIEW_PENDING = "human_review_pending"
    COMPLETE = "complete"


class HumanReviewStatus(StrEnum):
    NOT_REQUIRED = "not_required"
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"


class HumanReviewOutcome(StrEnum):
    """What the person who reviewed a report concluded.

    ``HumanReviewStatus`` says only whether a review happened. Without the outcome a
    report a reviewer had already judged a false positive still looked like any other
    final ``malicious`` verdict, and an OpenSSF draft could be produced from it.
    """

    CONFIRMED_MALICIOUS = "confirmed_malicious"
    FALSE_POSITIVE = "false_positive"
    INCONCLUSIVE = "inconclusive"


class DastEligibilityStatus(StrEnum):
    SELECTED = "selected"
    SKIPPED = "skipped"


class PipelineStatus(StrEnum):
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class SignalSeverity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class VerdictLabel(StrEnum):
    BENIGN = "benign"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"
    INCONCLUSIVE = "inconclusive"


class PackageRef(ContractModel):
    ecosystem: Ecosystem
    name: Annotated[str, Field(min_length=1)]
    version: str | None = None


class ArtifactReference(ContractModel):
    """Cloud-neutral, content-addressed reference to a quarantined artifact.

    The retry-stable manifest UUID is recorded in ``analysis_id``. This reference is created
    only after bytes have been verified, so its own ``artifact_id`` can safely be the immutable
    SHA-256 content identity.
    """

    artifact_id: Annotated[str, Field(pattern=r"^sha256:[a-f0-9]{64}$")]
    analysis_id: UUID
    package: PackageRef
    filename: Annotated[str, Field(min_length=1, max_length=255)]
    media_type: Annotated[str, Field(min_length=1, max_length=255)]
    size_bytes: Annotated[int, Field(ge=0)]
    sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
    artifact_uri: Annotated[str, Field(pattern=r"^artifact://quarantine/sha256:[a-f0-9]{64}$")]
    collected_at: datetime = Field(default_factory=utc_now)
    source_metadata: dict[str, Any] = Field(default_factory=dict)
    quarantine_status: ArtifactQuarantineStatus = ArtifactQuarantineStatus.QUARANTINED
    integrity_status: ArtifactIntegrityStatus = ArtifactIntegrityStatus.VERIFIED

    @field_validator("filename")
    @classmethod
    def validate_filename(cls, value: str) -> str:
        if value in {".", ".."} or "/" in value or "\\" in value or ":" in value:
            raise ValueError("artifact filename must be a plain basename")
        return value

    @model_validator(mode="after")
    def require_matching_content_identity(self) -> ArtifactReference:
        expected_id = f"sha256:{self.sha256}"
        if self.artifact_id != expected_id:
            raise ValueError("artifact_id must match sha256")
        if self.artifact_uri != f"artifact://quarantine/{expected_id}":
            raise ValueError("artifact_uri must match sha256")
        return self


class RegistryEvent(ContractModel):
    event_id: UUID = Field(default_factory=uuid4)
    source_event_id: Annotated[str, Field(min_length=1)]
    event_type: RegistryEventType
    package: PackageRef
    source_position: str | None = None
    observed_at: datetime = Field(default_factory=utc_now)
    published_at: datetime | None = None
    raw_payload: dict[str, Any]


# The key under ArtifactManifest.metadata where the collector leaves what the registry
# said about the package's history when this version was published. SAST reads it; the
# model never sees manifest metadata (hyena_llm MODEL_ARTIFACT_FIELDS).
REGISTRY_CONTEXT_METADATA_KEY = "registry_context"


class ArtifactManifest(ContractModel):
    artifact_id: UUID = Field(default_factory=uuid4)
    source_event_id: str
    package: PackageRef
    filename: Annotated[str, Field(min_length=1)]
    distribution_type: Annotated[str, Field(min_length=1)]
    download_url: str
    registry_hashes: dict[str, str] = Field(default_factory=dict)
    size_bytes: Annotated[int | None, Field(ge=0)] = None
    sha256: Annotated[str | None, Field(pattern=r"^[a-fA-F0-9]{64}$")] = None
    artifact_reference: ArtifactReference | None = None
    status: ArtifactStatus = ArtifactStatus.PENDING
    collected_at: datetime | None = None
    # The publish time of this version as stated by the registry (npm `time[version]`, PyPI
    # `upload_time_iso_8601`).
    # It is the reference for measuring the time from publication to verdict. Paths that did
    # not read the registry, such as replaying stored samples, have None. An unknown time is
    # not filled in with the collection time.
    published_at: datetime | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    # The download priority score the collector assigned from registry metadata only, and its
    # reasons.
    # It is an order, not a verdict. The analysis stage does not use this value as risk
    # evidence.
    # None means a path that assigned no score (including past manifests).
    metadata_risk_score: Annotated[int | None, Field(ge=0, le=100)] = None
    priority_reasons: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def require_version_and_available_fields(self) -> ArtifactManifest:
        if not self.package.version:
            raise ValueError("artifact package.version is required")
        if self.status is ArtifactStatus.AVAILABLE and not (
            self.sha256 and self.artifact_reference
        ):
            raise ValueError("available artifacts require sha256 and artifact_reference")
        reference = self.artifact_reference
        if reference is not None:
            if reference.analysis_id != self.artifact_id:
                raise ValueError("artifact_reference analysis_id must match artifact_id")
            if reference.package != self.package:
                raise ValueError("artifact_reference package must match manifest package")
            if self.sha256 and reference.sha256 != self.sha256.casefold():
                raise ValueError("artifact_reference sha256 must match manifest sha256")
            if self.size_bytes is not None and reference.size_bytes != self.size_bytes:
                raise ValueError("artifact_reference size must match manifest size")
        return self


class FileEntry(ContractModel):
    path: Annotated[str, Field(min_length=1)]
    size_bytes: Annotated[int, Field(ge=0)]
    sha256: Annotated[str, Field(pattern=r"^[a-fA-F0-9]{64}$")]
    language: str | None = None


class PreparedArtifact(ContractModel):
    preparation_id: UUID = Field(default_factory=uuid4)
    artifact: ArtifactManifest
    outcome: StageOutcome
    extracted_root: str | None = None
    files: list[FileEntry] = Field(default_factory=list)
    # Archive-relative paths of link entries the preparer did not create. Links are never
    # extracted; they are listed so a scan can say what it could not read.
    skipped_links: list[str] = Field(default_factory=list)
    error: str | None = None
    prepared_at: datetime = Field(default_factory=utc_now)

    @model_validator(mode="after")
    def require_success_fields(self) -> PreparedArtifact:
        if self.outcome is StageOutcome.SUCCEEDED and not self.extracted_root:
            raise ValueError("successful preparation requires extracted_root")
        if self.outcome is not StageOutcome.SUCCEEDED and not self.error:
            raise ValueError("failed or unsupported preparation requires error")
        return self


class ProducerInfo(ContractModel):
    name: Annotated[str, Field(min_length=1)]
    version: Annotated[str, Field(min_length=1)]
    config_hash: str | None = None


class Evidence(ContractModel):
    kind: Annotated[str, Field(min_length=1)]
    location: Annotated[str, Field(min_length=1)]
    line_start: Annotated[int | None, Field(ge=1)] = None
    line_end: Annotated[int | None, Field(ge=1)] = None
    excerpt: str | None = None

    @model_validator(mode="after")
    def validate_lines(self) -> Evidence:
        if self.line_start and self.line_end and self.line_end < self.line_start:
            raise ValueError("line_end must be greater than or equal to line_start")
        return self


class SignalEnvelope(ContractModel):
    signal_id: UUID = Field(default_factory=uuid4)
    artifact_id: UUID
    run_id: UUID
    producer: ProducerInfo
    signal_type: Annotated[str, Field(min_length=1)]
    severity: SignalSeverity
    confidence: Score
    evidence: list[Evidence] = Field(default_factory=list)
    payload_schema: Annotated[str, Field(min_length=1)]
    payload: dict[str, Any]


class SignalBundle(ContractModel):
    run_id: UUID = Field(default_factory=uuid4)
    artifact_id: UUID
    producer: ProducerInfo
    outcome: StageOutcome
    signals: list[SignalEnvelope] = Field(default_factory=list)
    error: str | None = None
    # Why the run fell short, as a value rather than as text to parse, and what
    # was actually attempted. Both are optional: a producer that does not report
    # execution coverage is not required to invent it.
    reason_code: FailureReasonCode | None = None
    # Finer codes under reason_code: the eligibility reasons behind NOT_ELIGIBLE,
    # the failed checks behind SAFETY_GATE_FAILED. Codes only; error keeps the
    # sentence.
    reason_details: list[Annotated[str, Field(min_length=1)]] = Field(default_factory=list)
    execution: ExecutionReport | None = None
    created_at: datetime = Field(default_factory=utc_now)

    @model_validator(mode="after")
    def validate_outcome(self) -> SignalBundle:
        if self.outcome is not StageOutcome.SUCCEEDED and not self.error:
            raise ValueError("failed, partial or unsupported signal bundle requires error")
        for signal in self.signals:
            if signal.run_id != self.run_id or signal.artifact_id != self.artifact_id:
                raise ValueError("all signals must belong to the bundle run and artifact")
        return self


# --------------------------------------------------------------------------
# Execution coverage.
#
# The signal models above say what was observed. These say what was actually
# attempted and how far it got, which is a different question: a package that
# ran and did nothing and a package we never managed to run produce the same
# empty signal set, and only this tells them apart. Defined here rather than
# inside the DAST module because the reporter, the eval tooling and the model
# input all read them.
# --------------------------------------------------------------------------


class StepStatus(StrEnum):
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    TIMEOUT = "timeout"
    SKIPPED = "skipped"


class FailureReasonCode(StrEnum):
    """Stable, machine-readable reasons a stage or an entire run fell short
    of SUCCEEDED. Deliberately flat (no sub-codes) so producers and the eval
    tooling in scripts/ can group on it without parsing free-text errors."""

    NO_ENTRY_POINT = "no_entry_point"
    DECLARED_ENTRY_MISSING = "declared_entry_missing"
    INSTALL_TIMEOUT = "install_timeout"
    RUNTIME_TIMEOUT = "runtime_timeout"
    BUILD_DEPENDENCY_MISSING = "build_dependency_missing"
    PACKAGE_METADATA_INVALID = "package_metadata_invalid"
    IMPORT_NAME_UNRESOLVED = "import_name_unresolved"
    SANDBOX_START_FAILED = "sandbox_start_failed"
    OBSERVABILITY_FAILED = "observability_failed"
    RESOURCE_LIMIT_EXCEEDED = "resource_limit_exceeded"
    DEPENDENCY_UNAVAILABLE = "dependency_unavailable"
    UNSUPPORTED_PACKAGE_LAYOUT = "unsupported_package_layout"
    # The install did not finish and nothing narrower says why.
    INSTALL_FAILED = "install_failed"
    # The load probe ran but left no result to read.
    PROBE_RESULT_MISSING = "probe_result_missing"
    # The package's own code threw or exited non-zero while it was loaded or run.
    # Not a sandbox shortfall, but still why the run did not finish.
    PACKAGE_CODE_FAILED = "package_code_failed"
    # The runner exited non-zero before the run left a usable summary.
    RUNNER_FAILED = "runner_failed"
    # The run never started. The bundle's reason_details names the cause.
    EXECUTION_DISABLED = "execution_disabled"
    NOT_ELIGIBLE = "not_eligible"
    SAFETY_GATE_FAILED = "safety_gate_failed"
    ADAPTER_FAILED = "adapter_failed"


class EntryPointKind(StrEnum):
    EXPORTS = "exports"
    MAIN = "main"
    MODULE = "module"
    BROWSER = "browser"
    BIN = "bin"
    INDEX_FILE = "index_file"
    FALLBACK = "fallback"
    CONSOLE_SCRIPT = "console_script"
    IMPORT_CANDIDATE = "import_candidate"
    NONE = "none"


class StageAttempt(ContractModel):
    """One attempted execution step (install, a specific entry-point probe,
    an observability collector, signal extraction, ...). `PARTIAL`-outcome
    bundles are only interpretable via the list of these -- which stages ran,
    how far each got, and why."""

    name: Annotated[str, Field(min_length=1)]
    status: StepStatus
    started_at: datetime | None = None
    ended_at: datetime | None = None
    exit_code: int | None = None
    signal: str | None = None
    reason_code: FailureReasonCode | None = None
    event_count: Annotated[int, Field(ge=0)] = 0
    evidence_preserved: bool = True
    detail: str | None = None

    @model_validator(mode="after")
    def require_reason_on_failure(self) -> StageAttempt:
        if self.status in (StepStatus.FAILED, StepStatus.TIMEOUT) and self.reason_code is None:
            raise ValueError(f"stage {self.name!r} is {self.status} but has no reason_code")
        return self


class DependencyRequest(ContractModel):
    """A dependency the analyzed package needed that could only be resolved
    from an offline mirror/cache (or not at all) -- see storage.py's
    same-filesystem model; DAST never reaches the real registry mid-run."""

    name: Annotated[str, Field(min_length=1)]
    version: str | None = None
    registry: str | None = None
    resolved: bool = False


class RemotePayloadAttempt(ContractModel):
    """A request the analyzed package tried to make off-sandbox. Always
    caught by the sinkhole (npm's netsim / PyPI's Sinkhole) rather than
    reaching the real destination -- `responded` reflects the sinkhole's own
    canned reply, never a real remote server."""

    url: str | None = None
    ip: str | None = None
    port: int | None = None
    protocol: str | None = None
    method: str | None = None
    sni: str | None = None
    blocked: bool = False
    sinkholed: bool = False
    responded: bool = False
    occurred_at: datetime | None = None


class CallCoverage(ContractModel):
    """How much of the package's own API was actually executed, and where the
    rest went.

    `modules_loaded` against `modules_enumerated` says how much of the package
    ran at import time; the call counters say how much ran when called.

    The three failure counters are kept apart on purpose. `calls_exception`
    (overwhelmingly TypeError) means the call never got in -- the arguments
    were the wrong shape. A completed call that produced no behavior means it
    did get in and stopped on a condition inside the function. `calls_timeout`
    means it got in and never came back. Only the first is fixable with better
    signature information, so a single "did not fire" number would hide the one
    thing worth acting on.
    """

    modules_enumerated: int = 0
    modules_loaded: int = 0
    call_candidates: int = 0
    calls_completed: int = 0
    calls_exception: int = 0
    calls_type_error: int = 0
    calls_rejected: int = 0
    calls_timeout: int = 0


class ExecutionReport(ContractModel):
    """Everything `StageOutcome.PARTIAL` alone can't express: exactly what
    was attempted, what was actually loaded/executed, and what evidence
    survives even when the run didn't reach a clean end state. Additive to
    `SignalBundle` -- existing consumers that only look at `outcome`/`signals`
    are unaffected; this is where "why PARTIAL" and "was it really fallback"
    live for anything that needs to know."""

    stages: list[StageAttempt] = Field(default_factory=list)
    entry_point_kind: EntryPointKind = EntryPointKind.NONE
    entry_point_path: str | None = None
    entry_point_rationale: str | None = None
    fallback_used: bool = False
    fallback_loaded: list[str] = Field(default_factory=list)
    install_succeeded: bool | None = None
    import_or_require_succeeded: bool | None = None
    first_event_at: datetime | None = None
    last_event_at: datetime | None = None
    evidence_preserved_on_timeout: bool = True
    network_blocked: bool = False
    network_sinkholed: bool = False
    observability_ok: bool = True
    # False if this run's environment (docker + its configured isolation
    # runtime) could not be empirically confirmed to actually enforce
    # pids/memory/cpu limits -- not the same as observability_ok: this is
    # about whether it was *safe* to run untrusted code at all, not whether
    # its behavior could be seen. A producer that never checks this leaves it
    # at the default True (unknown-but-assumed-fine), matching how
    # evidence_preserved_on_timeout already defaults; a producer that does
    # check (see npm_adapter.py's summary.json resource_limits_ok field) sets
    # it explicitly either way.
    resource_limits_verified: bool = True
    distribution_kind: str | None = None
    dependency_requests: list[DependencyRequest] = Field(default_factory=list)
    remote_payload_attempts: list[RemotePayloadAttempt] = Field(default_factory=list)
    # Optional with a default: ContractModel forbids extra fields, so a producer
    # that does not measure coverage must still validate. None means "not
    # measured", which is not the same as measured-and-zero.
    call_coverage: CallCoverage | None = None


class DastInput(ContractModel):
    prepared_artifact: PreparedArtifact
    sast_signals: SignalBundle

    @model_validator(mode="after")
    def require_matching_artifact(self) -> DastInput:
        if self.prepared_artifact.artifact.artifact_id != self.sast_signals.artifact_id:
            raise ValueError("prepared artifact and SAST signals must reference the same artifact")
        return self


class DastEligibilityDecision(ContractModel):
    artifact_id: UUID
    status: DastEligibilityStatus
    reason_codes: list[Annotated[str, Field(min_length=1)]] = Field(default_factory=list)
    evidence_signal_ids: list[UUID] = Field(default_factory=list)
    policy_version: Annotated[str, Field(min_length=1)]
    manual_approval_required: bool = True
    max_runs: Annotated[int, Field(ge=0)] = 0

    @model_validator(mode="after")
    def require_selection_evidence(self) -> DastEligibilityDecision:
        if self.status is DastEligibilityStatus.SELECTED:
            if not self.reason_codes or not self.evidence_signal_ids or self.max_runs < 1:
                raise ValueError(
                    "selected DAST candidate requires reasons, evidence, and run limit"
                )
        elif self.max_runs != 0:
            raise ValueError("skipped DAST candidate must have a zero run limit")
        return self


class LlmInput(ContractModel):
    artifact: ArtifactManifest
    sast_signals: SignalBundle
    dast_signals: SignalBundle

    @model_validator(mode="after")
    def require_matching_terminal_inputs(self) -> LlmInput:
        expected = self.artifact.artifact_id
        bundles = (self.sast_signals, self.dast_signals)
        if any(bundle.artifact_id != expected for bundle in bundles):
            raise ValueError("LLM inputs must reference the same artifact")
        if self.sast_signals.outcome is not StageOutcome.SUCCEEDED:
            raise ValueError("LLM input requires a successful SAST bundle")
        # Every StageOutcome value is terminal. A failed or unsupported DAST
        # run must remain visible to the LLM and Reporter so an infrastructure
        # or platform limitation does not stop the rest of the pipeline or get
        # rewritten as an uneventful skip.
        signal_ids = [signal.signal_id for bundle in bundles for signal in bundle.signals]
        if len(signal_ids) != len(set(signal_ids)):
            raise ValueError("SAST and DAST signal IDs must be globally unique")
        return self


class Verdict(ContractModel):
    verdict_id: UUID = Field(default_factory=uuid4)
    artifact_id: UUID
    label: VerdictLabel
    risk_score: Score
    confidence: Score
    rationale: Annotated[str, Field(min_length=1)]
    evidence_signal_ids: list[UUID] = Field(default_factory=list)
    producer: ProducerInfo
    model_name: Annotated[str, Field(min_length=1)]
    model_revision: str | None = None
    prompt_version: str | None = None
    probability_score: Score | None = None
    probability_coverage: Annotated[float, Field(ge=0.0, le=1.0)] | None = None
    probability_method: str | None = None
    probability_fallback_reason: str | None = None
    probability_calibration_version: str | None = None
    # How many model requests this verdict cost, and whether one of them was a
    # repair request asking the model to cite the signal IDs it relied on.
    # Recorded so a recovered verdict is never reported as a clean first-try one.
    request_attempts: Annotated[int, Field(ge=1)] = 1
    citation_repair_applied: bool = False
    # Whether one of those requests asked the model to ground an abstention that
    # dismissed a high-confidence signal without citing it. Separate from
    # citation_repair_applied because the two challenge opposite failures: a claim
    # with no support, and a dismissal with no reason.
    abstention_challenge_applied: bool = False
    # What the model server cost, summed over every request this verdict took: the seconds each
    # round trip lasted and the tokens the server counted. Without them a slow run cannot be told
    # apart from a long input (a model stage can take much longer while the input barely
    # grows, and no log says which side). None when the verdict did not come from a server.
    request_seconds: Annotated[float, Field(ge=0.0)] | None = None
    prompt_tokens: Annotated[int, Field(ge=0)] | None = None
    completion_tokens: Annotated[int, Field(ge=0)] | None = None
    created_at: datetime = Field(default_factory=utc_now)


class AdjudicationRecord(ContractModel):
    rule_id: Annotated[str, Field(min_length=1)]
    rule_version: Annotated[str, Field(min_length=1)]
    before_label: VerdictLabel
    after_label: VerdictLabel
    reason: Annotated[str, Field(min_length=1)]
    evidence_signal_ids: list[UUID] = Field(default_factory=list)
    applied: bool = True
    failure_reason: str | None = None
    applied_at: datetime = Field(default_factory=utc_now)


class AnalysisReport(ContractModel):
    report_id: UUID = Field(default_factory=uuid4)
    artifact: ArtifactManifest
    sast_signals: SignalBundle
    dast_signals: SignalBundle
    raw_llm_verdict: Verdict
    final_verdict: Verdict
    adjudication_records: list[AdjudicationRecord] = Field(default_factory=list)
    input_variant: str = "signal-context-v1"
    prompt_version: str | None = None
    policy_version: str | None = None
    limitations: list[str] = Field(default_factory=list)
    stage_timings_seconds: dict[str, Annotated[float, Field(ge=0.0)]] = Field(default_factory=dict)
    total_processing_seconds: Annotated[float, Field(ge=0.0)] = 0.0
    errors: dict[str, str] = Field(default_factory=dict)
    human_review_status: HumanReviewStatus = HumanReviewStatus.PENDING
    # Set only by a person, only once the review is completed.
    human_review_outcome: HumanReviewOutcome | None = None
    created_at: datetime = Field(default_factory=utc_now)

    @model_validator(mode="after")
    def validate_report_references(self) -> AnalysisReport:
        if (
            self.human_review_outcome is not None
            and self.human_review_status is not HumanReviewStatus.COMPLETED
        ):
            raise ValueError("a human review outcome requires a completed review")
        artifact_id = self.artifact.artifact_id
        bundles = (self.sast_signals, self.dast_signals)
        verdicts = (self.raw_llm_verdict, self.final_verdict)
        if any(bundle.artifact_id != artifact_id for bundle in bundles):
            raise ValueError("report signal bundles must reference the report artifact")
        if any(verdict.artifact_id != artifact_id for verdict in verdicts):
            raise ValueError("report verdicts must reference the report artifact")
        available_ids = {signal.signal_id for bundle in bundles for signal in bundle.signals}
        for verdict in verdicts:
            if not set(verdict.evidence_signal_ids).issubset(available_ids):
                raise ValueError("report verdict cites an unknown signal ID")
        for record in self.adjudication_records:
            if not set(record.evidence_signal_ids).issubset(available_ids):
                raise ValueError("adjudication record cites an unknown signal ID")
        return self


class AnalysisRunRef(ContractModel):
    run_id: UUID
    job_type: JobType
    outcome: StageOutcome
    result_uri: str | None = None
    error: str | None = None


class EvaluationCase(ContractModel):
    case_id: Annotated[str, Field(min_length=1)]
    package: PackageRef
    ground_truth: Literal["benign", "malicious"]
    artifact_uri: str | None = None


class EvaluationRecord(ContractModel):
    case: EvaluationCase
    verdict: Verdict

    @model_validator(mode="after")
    def require_matching_package_artifact(self) -> EvaluationRecord:
        # The evaluation manifest may omit an artifact URI, but a verdict must always be concrete.
        if not self.verdict.artifact_id:
            raise ValueError("evaluation verdict requires artifact_id")
        return self
