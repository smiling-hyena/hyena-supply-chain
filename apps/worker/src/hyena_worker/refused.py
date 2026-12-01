"""A report for a package the pipeline refused before it could analyse anything.

A refused archive used to leave nothing behind. `prepare_artifact` raises
`ArchiveRejected`, the handler turns that into a permanent job failure, and the job row
is the only trace -- no report file, so the package appears in no dashboard list, no
aggregate, and no review queue. Archive refusals (a member over the size limit, a
duplicate path, an unsafe path, a broken zip) were invisible, so they went unexamined.

What this writes is deliberately not a verdict about the package. The label is
``insufficient_evidence`` because nothing was observed, and no adjudication rule runs:
the point is visibility, not judgement. The refusal itself is a `critical` SAST signal so
it sorts to the top of a review queue ordered by severity, and it names the reason as a
value (``refusal``) rather than only in prose, so aggregates can group on it.

The job still fails permanently. This is the record, not a retry.

A record nobody opens is not visibility. ``insufficient_evidence`` keeps a
report out of the review queue, which holds only suspicious and malicious ones, so no
refusal would be looked at. Two refusal shapes are how an archive hides something
from a scanner rather than how a build tool goes wrong: a path repeated with different
bytes (the preparer now skips byte-identical repeats) and a path that climbs out of the
package. Those are labelled ``suspicious`` -- "a person should look", with the risk
under the verified floor -- so they reach the queue. Size refusals stay where they were:
they are volume, not construction.
"""

from __future__ import annotations

from uuid import uuid4

from hyena_contracts import (
    AnalysisReport,
    ArtifactManifest,
    Evidence,
    ProducerInfo,
    SignalBundle,
    SignalEnvelope,
    SignalSeverity,
    StageOutcome,
    Verdict,
    VerdictLabel,
)

REFUSED_SIGNAL_TYPE = "pipeline-refusal"
REFUSED_PRODUCER = ProducerInfo(name="hyena-worker-refusal", version="0.1.0")
# Named in the report so a reader knows the stage was never attempted rather than
# attempted and empty.
_NOT_ANALYSED = "the package was refused before analysis, so nothing was examined"
# Refusal messages whose shape is an archive built to hide something (see the module note).
_EVASION_SHAPES = (
    "duplicate archive path",
    "unsafe archive path",
    "backslash archive path",
)
# Suspicious, and well under the floor a verified malicious verdict sits at.
_EVASION_RISK = 0.6


def is_evasion_shaped(refusal: str, detail: str) -> bool:
    return refusal == "archive_rejected" and detail.startswith(_EVASION_SHAPES)


def refused_report(
    manifest: ArtifactManifest,
    *,
    stage: str,
    refusal: str,
    detail: str,
) -> AnalysisReport:
    """One report recording that the pipeline refused this artifact, and why.

    ``stage`` is where it happened (``prepare``), ``refusal`` the machine-readable class
    (``archive_rejected``), and ``detail`` the message the stage produced.
    """

    artifact_id = manifest.artifact_id
    run_id = uuid4()
    signal = SignalEnvelope(
        artifact_id=artifact_id,
        run_id=run_id,
        producer=REFUSED_PRODUCER,
        signal_type=REFUSED_SIGNAL_TYPE,
        severity=SignalSeverity.CRITICAL,
        confidence=1.0,
        evidence=[Evidence(kind="pipeline", location=stage, excerpt=detail)],
        payload_schema="hyena/worker/refusal/v1",
        payload={"stage": stage, "refusal": refusal, "detail": detail},
    )
    evasive = is_evasion_shaped(refusal, detail)
    rationale = (
        f"The pipeline refused this artifact at the {stage} stage ({refusal}): {detail}. "
        "No static scan, no sandbox and no model call took place, so this is a record "
        "that the package was dropped -- not a judgement about it."
    )
    if evasive:
        rationale += (
            " The archive is built the way one hides a file from a scanner, so it is "
            "queued for a person to open."
        )
    verdict = Verdict(
        artifact_id=artifact_id,
        label=VerdictLabel.SUSPICIOUS if evasive else VerdictLabel.INSUFFICIENT_EVIDENCE,
        risk_score=_EVASION_RISK if evasive else 0.0,
        confidence=0.0,
        rationale=rationale,
        evidence_signal_ids=[signal.signal_id],
        producer=REFUSED_PRODUCER,
        model_name="none",
    )
    return AnalysisReport(
        artifact=manifest,
        sast_signals=SignalBundle(
            run_id=run_id,
            artifact_id=artifact_id,
            producer=REFUSED_PRODUCER,
            outcome=StageOutcome.FAILED,
            signals=[signal],
            error=detail,
        ),
        dast_signals=SignalBundle(
            run_id=uuid4(),
            artifact_id=artifact_id,
            producer=REFUSED_PRODUCER,
            outcome=StageOutcome.SKIPPED,
            error=_NOT_ANALYSED,
        ),
        # The same verdict twice on purpose: there was no model verdict to post-process,
        # and leaving one of them out would make a reader look for the difference.
        raw_llm_verdict=verdict,
        final_verdict=verdict,
        limitations=[_NOT_ANALYSED],
        errors={stage: detail},
    )
