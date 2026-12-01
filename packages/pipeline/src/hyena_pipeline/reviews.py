"""Human reviews of reports and submission drafts.

A review is a person's conclusion and lives here, next to the report file rather than
inside it (see the comment above ``AdminAccount`` in ``models.py``). Every save names the
version it was made against, so a screen left open cannot silently overwrite a newer
decision, and every change is kept as an event.

A draft follows the review. It can be edited until it is marked submitted; after that it
is the record of what was claimed in public and never changes again. If the review stops
saying "confirmed malicious", open drafts are blocked until it says so again.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date, datetime
from typing import Any
from uuid import UUID

from hyena_contracts import HumanReviewOutcome, HumanReviewStatus
from sqlalchemy import select
from sqlalchemy.orm import Session

from hyena_pipeline.models import (
    ReportDraft,
    ReportDraftEvent,
    ReportReview,
    ReportReviewEvent,
    utc_now,
)

REVIEW_STATUSES = frozenset(
    status.value for status in HumanReviewStatus if status is not HumanReviewStatus.NOT_REQUIRED
)
REVIEW_OUTCOMES = frozenset(outcome.value for outcome in HumanReviewOutcome)
CONFIRMED = HumanReviewOutcome.CONFIRMED_MALICIOUS.value
NOTE_MAX_CHARS = 2_000
EDIT_REASON_MAX_CHARS = 500
EXTERNAL_REF_MAX_CHARS = 500

DRAFT = "draft"
SUBMITTED = "submitted"
BLOCKED = "blocked"


class ReviewRefused(ValueError):
    """The change is not allowed as asked. ``code`` is stable for the API to map."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class VersionConflict(RuntimeError):
    """Someone saved first. ``current`` is what they saved."""

    def __init__(self, current: ReportReview | ReportDraft) -> None:
        super().__init__("changed since it was opened")
        self.current = current
        # Taken now: the transaction that raised this rolls back, and the row with it.
        self.current_json = (
            draft_json(current) if isinstance(current, ReportDraft) else review_json(current)
        )


@dataclass(frozen=True, slots=True)
class Actor:
    """Who is making a change: the reviewer name the session carries, and where from."""

    reviewer_name: str
    session_id: UUID | None = None
    ip: str | None = None


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _bounded(value: str | None, limit: int, field: str) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    if len(stripped) > limit:
        raise ReviewRefused("too_long", f"{field} is longer than {limit} characters")
    return stripped or None


# --- Reviews --------------------------------------------------------------------------


def get_review(session: Session, report_id: str) -> ReportReview | None:
    return session.get(ReportReview, report_id)


def review_events(session: Session, report_id: str) -> list[ReportReviewEvent]:
    return list(
        session.scalars(
            select(ReportReviewEvent)
            .where(ReportReviewEvent.report_id == report_id)
            .order_by(ReportReviewEvent.at.desc())
        )
    )


def save_review(
    session: Session,
    report_id: str,
    *,
    status: str,
    outcome: str | None,
    note: str | None,
    expected_version: int | None,
    actor: Actor,
    now: datetime | None = None,
) -> ReportReview:
    """Record a decision. ``expected_version`` is None only for a report never reviewed."""

    if status not in REVIEW_STATUSES:
        raise ReviewRefused("invalid_status", f"unknown review status {status!r}")
    if outcome is not None and outcome not in REVIEW_OUTCOMES:
        raise ReviewRefused("invalid_outcome", f"unknown review outcome {outcome!r}")
    if status == HumanReviewStatus.COMPLETED.value and outcome is None:
        raise ReviewRefused("outcome_required", "a completed review needs an outcome")
    if status != HumanReviewStatus.COMPLETED.value and outcome is not None:
        raise ReviewRefused("outcome_without_completion", "only a completed review has an outcome")
    note = _bounded(note, NOTE_MAX_CHARS, "note")
    moment = now or utc_now()

    review = session.get(ReportReview, report_id, with_for_update=True)
    if review is None:
        if expected_version is not None:
            raise ReviewRefused("not_found", "no review exists to update")
        review = ReportReview(
            report_id=report_id,
            status=status,
            outcome=outcome,
            reviewer_name=actor.reviewer_name,
            note=note,
            public_hidden=False,
            updated_at=moment,
            version=1,
        )
        session.add(review)
        previous_status, previous_outcome = None, None
    else:
        if expected_version != review.version:
            raise VersionConflict(review)
        previous_status, previous_outcome = review.status, review.outcome
        review.status = status
        review.outcome = outcome
        review.note = note
        review.reviewer_name = actor.reviewer_name
        review.updated_at = moment
        review.version += 1
    session.add(
        ReportReviewEvent(
            report_id=report_id,
            action="review",
            from_status=previous_status,
            from_outcome=previous_outcome,
            to_status=status,
            to_outcome=outcome,
            reviewer_name=actor.reviewer_name,
            session_id=actor.session_id,
            ip=actor.ip,
            at=moment,
        )
    )
    _follow_review(session, report_id, confirmed=outcome == CONFIRMED, actor=actor, now=moment)
    session.flush()
    return review


def _follow_review(
    session: Session, report_id: str, *, confirmed: bool, actor: Actor, now: datetime
) -> None:
    """Block open drafts while the review is not "confirmed malicious"; unblock after."""

    source, destination = (BLOCKED, DRAFT) if confirmed else (DRAFT, BLOCKED)
    for draft in session.scalars(
        select(ReportDraft).where(ReportDraft.report_id == report_id, ReportDraft.state == source)
    ):
        draft.state = destination
        draft.updated_at = now
        draft.version += 1
        session.add(
            ReportDraftEvent(
                draft_id=draft.id,
                action="unblocked" if confirmed else "blocked",
                body_sha256=draft.body_sha256,
                actor=actor.reviewer_name,
                session_id=actor.session_id,
                ip=actor.ip,
                at=now,
            )
        )


def all_reviews(session: Session) -> dict[str, dict[str, Any]]:
    """What the lists need, keyed by report id: the review and its drafts' states."""

    drafts: dict[str, list[dict[str, Any]]] = {}
    for draft in session.scalars(select(ReportDraft).order_by(ReportDraft.created_at)):
        drafts.setdefault(draft.report_id, []).append(
            {"id": str(draft.id), "target": draft.target, "state": draft.state}
        )
    rows: dict[str, dict[str, Any]] = {}
    for review in session.scalars(select(ReportReview)):
        rows[review.report_id] = {
            **review_json(review),
            "drafts": drafts.pop(review.report_id, []),
        }
    return rows


def review_json(review: ReportReview) -> dict[str, Any]:
    return {
        "report_id": review.report_id,
        "status": review.status,
        "outcome": review.outcome,
        "reviewer_name": review.reviewer_name,
        "note": review.note,
        "updated_at": review.updated_at.isoformat(),
        "version": review.version,
    }


def review_event_json(event: ReportReviewEvent) -> dict[str, Any]:
    return {
        "action": event.action,
        "from_status": event.from_status,
        "from_outcome": event.from_outcome,
        "to_status": event.to_status,
        "to_outcome": event.to_outcome,
        "reviewer_name": event.reviewer_name,
        "session_id": str(event.session_id) if event.session_id else None,
        "ip": event.ip,
        "at": event.at.isoformat(),
    }


# --- Drafts ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DraftSeed:
    """What a new draft starts from. The caller builds it from the report."""

    report_id: str
    target: str
    public_summary: str
    body: str
    confirmed_on: date
    ecosystem: str
    package_name: str
    package_version: str
    sha256: str
    observations: Sequence[str]


def get_draft(session: Session, draft_id: UUID) -> ReportDraft | None:
    return session.get(ReportDraft, draft_id)


def drafts_for(session: Session, report_id: str) -> list[ReportDraft]:
    return list(
        session.scalars(
            select(ReportDraft)
            .where(ReportDraft.report_id == report_id)
            .order_by(ReportDraft.created_at)
        )
    )


def draft_events(session: Session, draft_id: UUID) -> list[ReportDraftEvent]:
    return list(
        session.scalars(
            select(ReportDraftEvent)
            .where(ReportDraftEvent.draft_id == draft_id)
            .order_by(ReportDraftEvent.at.desc())
        )
    )


def _require_confirmed(session: Session, report_id: str) -> ReportReview:
    review = session.get(ReportReview, report_id)
    if review is None or review.outcome != CONFIRMED:
        raise ReviewRefused(
            "not_confirmed", "only a report reviewed as confirmed malicious gets a draft"
        )
    return review


def _draft_event(
    session: Session, draft: ReportDraft, action: str, actor: Actor, now: datetime
) -> None:
    session.add(
        ReportDraftEvent(
            draft_id=draft.id,
            action=action,
            body_sha256=draft.body_sha256,
            edit_reason=draft.edit_reason if action == "saved" else None,
            actor=actor.reviewer_name,
            session_id=actor.session_id,
            ip=actor.ip,
            at=now,
        )
    )


def open_draft(session: Session, report_id: str, target: str) -> ReportDraft | None:
    return session.scalar(
        select(ReportDraft).where(
            ReportDraft.report_id == report_id,
            ReportDraft.target == target,
            ReportDraft.state.in_((DRAFT, BLOCKED)),
        )
    )


def create_draft(
    session: Session,
    seed: DraftSeed,
    *,
    actor: Actor,
    follows: ReportDraft | None = None,
    now: datetime | None = None,
) -> tuple[ReportDraft, bool]:
    """A new draft, or the one already open for this report and target. (draft, created)."""

    _require_confirmed(session, seed.report_id)
    existing = open_draft(session, seed.report_id, seed.target)
    if existing is not None:
        return existing, False
    moment = now or utc_now()
    template_hash = sha256_text(seed.body)
    draft = ReportDraft(
        report_id=seed.report_id,
        target=seed.target,
        state=DRAFT,
        public_summary=seed.public_summary.strip(),
        body=follows.body if follows is not None else seed.body,
        template_sha256=template_hash,
        body_sha256=follows.body_sha256 if follows is not None else template_hash,
        confirmed_on=seed.confirmed_on,
        ecosystem=seed.ecosystem,
        package_name=seed.package_name,
        package_version=seed.package_version,
        sha256=seed.sha256,
        observations=list(seed.observations),
        follows_draft_id=follows.id if follows is not None else None,
        created_at=moment,
        updated_by=actor.reviewer_name,
        updated_at=moment,
        version=1,
    )
    session.add(draft)
    session.flush()
    _draft_event(session, draft, "follow_up" if follows is not None else "created", actor, moment)
    session.flush()
    return draft, True


def _editable(session: Session, draft_id: UUID, expected_version: int) -> ReportDraft:
    draft = session.get(ReportDraft, draft_id, with_for_update=True)
    if draft is None:
        raise ReviewRefused("not_found", "no such draft")
    if draft.state == SUBMITTED:
        raise ReviewRefused("submitted", "a submitted draft cannot change")
    if draft.state == BLOCKED:
        raise ReviewRefused("blocked", "the review no longer says confirmed malicious")
    if draft.version != expected_version:
        raise VersionConflict(draft)
    return draft


def save_draft(
    session: Session,
    draft_id: UUID,
    *,
    body: str,
    public_summary: str,
    template_body: str,
    edit_reason: str | None,
    expected_version: int,
    actor: Actor,
    now: datetime | None = None,
) -> ReportDraft:
    """Store an edited body. The caller has already checked it against the template.

    ``template_body`` is the template for the summary being saved: when the reviewer
    rewrites the public summary, the comparison view compares against that template.
    """

    draft = _editable(session, draft_id, expected_version)
    moment = now or utc_now()
    draft.body = body
    draft.body_sha256 = sha256_text(body)
    draft.template_sha256 = sha256_text(template_body)
    draft.public_summary = public_summary.strip()
    draft.edit_reason = _bounded(edit_reason, EDIT_REASON_MAX_CHARS, "edit reason")
    draft.updated_by = actor.reviewer_name
    draft.updated_at = moment
    draft.version += 1
    _draft_event(session, draft, "saved", actor, moment)
    session.flush()
    return draft


def revert_draft(
    session: Session,
    draft_id: UUID,
    *,
    template_body: str,
    expected_version: int,
    actor: Actor,
    now: datetime | None = None,
) -> ReportDraft:
    draft = _editable(session, draft_id, expected_version)
    moment = now or utc_now()
    draft.body = template_body
    draft.template_sha256 = draft.body_sha256 = sha256_text(template_body)
    draft.edit_reason = None
    draft.updated_by = actor.reviewer_name
    draft.updated_at = moment
    draft.version += 1
    _draft_event(session, draft, "reverted", actor, moment)
    session.flush()
    return draft


def submit_draft(
    session: Session,
    draft_id: UUID,
    *,
    body_sha256: str,
    external_ref: str | None,
    actor: Actor,
    now: datetime | None = None,
) -> ReportDraft:
    """Mark as submitted: a person sent this text to the destination. Final."""

    draft = session.get(ReportDraft, draft_id, with_for_update=True)
    if draft is None:
        raise ReviewRefused("not_found", "no such draft")
    if draft.state != DRAFT:
        raise ReviewRefused(draft.state, f"a {draft.state} draft cannot be submitted")
    _require_confirmed(session, draft.report_id)
    if body_sha256 != draft.body_sha256:
        raise VersionConflict(draft)
    moment = now or utc_now()
    draft.state = SUBMITTED
    draft.submitted_by = actor.reviewer_name
    draft.submitted_at = moment
    draft.external_ref = _bounded(external_ref, EXTERNAL_REF_MAX_CHARS, "external reference")
    draft.updated_by = actor.reviewer_name
    draft.updated_at = moment
    draft.version += 1
    _draft_event(session, draft, "submitted", actor, moment)
    session.flush()
    return draft


def follow_up_draft(
    session: Session,
    draft_id: UUID,
    *,
    seed: DraftSeed,
    actor: Actor,
    now: datetime | None = None,
) -> ReportDraft:
    """A new draft that starts from a submitted one, for a destination's follow-up."""

    original = session.get(ReportDraft, draft_id)
    if original is None:
        raise ReviewRefused("not_found", "no such draft")
    if original.state != SUBMITTED:
        raise ReviewRefused("not_submitted", "only a submitted draft gets a follow-up")
    if open_draft(session, original.report_id, original.target) is not None:
        raise ReviewRefused("open_draft_exists", "finish the draft already open for this target")
    draft, _ = create_draft(session, seed, actor=actor, follows=original, now=now)
    return draft


def draft_json(draft: ReportDraft) -> dict[str, Any]:
    return {
        "id": str(draft.id),
        "report_id": draft.report_id,
        "target": draft.target,
        "state": draft.state,
        "public_summary": draft.public_summary,
        "body": draft.body,
        "template_sha256": draft.template_sha256,
        "body_sha256": draft.body_sha256,
        "edit_reason": draft.edit_reason,
        "confirmed_on": draft.confirmed_on.isoformat(),
        "follows_draft_id": str(draft.follows_draft_id) if draft.follows_draft_id else None,
        "created_at": draft.created_at.isoformat(),
        "updated_by": draft.updated_by,
        "updated_at": draft.updated_at.isoformat(),
        "version": draft.version,
        "submitted_by": draft.submitted_by,
        "submitted_at": draft.submitted_at.isoformat() if draft.submitted_at else None,
        "external_ref": draft.external_ref,
    }


def draft_event_json(event: ReportDraftEvent) -> dict[str, Any]:
    return {
        "action": event.action,
        "body_sha256": event.body_sha256,
        "edit_reason": event.edit_reason,
        "actor": event.actor,
        "session_id": str(event.session_id) if event.session_id else None,
        "ip": event.ip,
        "at": event.at.isoformat(),
    }
