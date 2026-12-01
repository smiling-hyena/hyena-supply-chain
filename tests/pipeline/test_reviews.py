"""Human reviews, submission drafts and the public list, kept beside the report files."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta

import pytest
from hyena_pipeline.models import Base, ReportDraftEvent, ReportReview, ReportReviewEvent
from hyena_pipeline.reviews import (
    BLOCKED,
    DRAFT,
    SUBMITTED,
    Actor,
    DraftSeed,
    ReviewRefused,
    VersionConflict,
    all_reviews,
    create_draft,
    follow_up_draft,
    revert_draft,
    save_draft,
    save_review,
    sha256_text,
    submit_draft,
)
from sqlalchemy import Engine, create_engine, select
from sqlalchemy.orm import Session

REPORT = "6e7908ac-05c6-405d-92ff-c5ed967f892f"
NOW = datetime(2026, 9, 14, 7, 0, tzinfo=UTC)
LEE = Actor("Lee Reviewer", ip="203.0.113.7")
KIM = Actor("Kim Reviewer", ip="198.51.100.3")
TEMPLATE = "Package: synthetic-pkg\nVersion: 1.0.0\n\nSummary (written by the reviewer)\nText\n"


@pytest.fixture
def engine() -> Iterator[Engine]:
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    try:
        yield engine
    finally:
        engine.dispose()


def _seed(target: str = "npm") -> DraftSeed:
    return DraftSeed(
        report_id=REPORT,
        target=target,
        public_summary="  Synthetic summary.  ",
        body=TEMPLATE,
        confirmed_on=date(2026, 9, 14),
        ecosystem="npm",
        package_name="synthetic-pkg",
        package_version="1.0.0",
        sha256="a" * 64,
        observations=["sast encoded-payload-execution — loader.js:76"],
    )


def _confirm(session: Session, *, version: int | None = None, actor: Actor = LEE):
    return save_review(
        session,
        REPORT,
        status="completed",
        outcome="confirmed_malicious",
        note="base64 payload executed",
        expected_version=version,
        actor=actor,
        now=NOW,
    )


def test_a_review_needs_a_consistent_status_and_outcome(engine) -> None:
    with Session(engine, expire_on_commit=False) as session, session.begin():
        with pytest.raises(ReviewRefused, match="needs an outcome"):
            save_review(
                session,
                REPORT,
                status="completed",
                outcome=None,
                note=None,
                expected_version=None,
                actor=LEE,
            )
        with pytest.raises(ReviewRefused):
            save_review(
                session,
                REPORT,
                status="pending",
                outcome="false_positive",
                note=None,
                expected_version=None,
                actor=LEE,
            )
        with pytest.raises(ReviewRefused):
            save_review(
                session,
                REPORT,
                status="not_required",
                outcome=None,
                note=None,
                expected_version=None,
                actor=LEE,
            )


def test_a_stale_screen_cannot_overwrite_a_newer_decision(engine) -> None:
    with Session(engine, expire_on_commit=False) as session, session.begin():
        assert _confirm(session).version == 1
    with Session(engine, expire_on_commit=False) as session, session.begin():
        save_review(
            session,
            REPORT,
            status="completed",
            outcome="false_positive",
            note=None,
            expected_version=1,
            actor=KIM,
        )
    with Session(engine, expire_on_commit=False) as session, session.begin():
        with pytest.raises(VersionConflict) as conflict:
            _confirm(session, version=1)
        current = conflict.value.current
        assert isinstance(current, ReportReview) and current.reviewer_name == "Kim Reviewer"

    with Session(engine) as session:
        events = list(session.scalars(select(ReportReviewEvent).order_by(ReportReviewEvent.at)))
    assert [(e.to_outcome, e.reviewer_name) for e in events] == [
        ("confirmed_malicious", "Lee Reviewer"),
        ("false_positive", "Kim Reviewer"),
    ]
    assert events[1].from_outcome == "confirmed_malicious"


def test_a_draft_needs_a_confirmed_review_and_one_stays_open_per_target(engine) -> None:
    with Session(engine, expire_on_commit=False) as session, session.begin():
        with pytest.raises(ReviewRefused, match="confirmed malicious"):
            create_draft(session, _seed(), actor=LEE)
        _confirm(session)
        draft, created = create_draft(session, _seed(), actor=LEE, now=NOW)
        again, created_again = create_draft(session, _seed(), actor=KIM, now=NOW)
        openssf, _ = create_draft(session, _seed("openssf"), actor=LEE, now=NOW)

    assert created and not created_again and again.id == draft.id
    assert openssf.id != draft.id
    assert draft.public_summary == "Synthetic summary."
    assert draft.body_sha256 == draft.template_sha256 == sha256_text(TEMPLATE)


def test_saving_needs_the_current_version_and_revert_restores_the_template(engine) -> None:
    with Session(engine, expire_on_commit=False) as session, session.begin():
        _confirm(session)
        draft, _ = create_draft(session, _seed(), actor=LEE, now=NOW)
        edited = save_draft(
            session,
            draft.id,
            body=TEMPLATE + "Extra line\n",
            public_summary="Synthetic summary.",
            template_body=TEMPLATE,
            edit_reason="added context",
            expected_version=1,
            actor=LEE,
        )
        assert edited.version == 2 and edited.body_sha256 != edited.template_sha256
        with pytest.raises(VersionConflict):
            save_draft(
                session,
                draft.id,
                body=TEMPLATE,
                public_summary="x",
                template_body=TEMPLATE,
                edit_reason=None,
                expected_version=1,
                actor=KIM,
            )
        reverted = revert_draft(
            session, draft.id, template_body=TEMPLATE, expected_version=2, actor=LEE
        )
        assert reverted.body == TEMPLATE and reverted.body_sha256 == reverted.template_sha256


def test_drafts_block_while_the_review_is_not_confirmed_and_unblock_after(engine) -> None:
    with Session(engine, expire_on_commit=False) as session, session.begin():
        _confirm(session)
        draft, _ = create_draft(session, _seed(), actor=LEE, now=NOW)
        save_review(
            session,
            REPORT,
            status="completed",
            outcome="false_positive",
            note=None,
            expected_version=1,
            actor=KIM,
        )
        assert draft.state == BLOCKED
        with pytest.raises(ReviewRefused, match="no longer"):
            save_draft(
                session,
                draft.id,
                body=TEMPLATE,
                public_summary="x",
                template_body=TEMPLATE,
                edit_reason=None,
                expected_version=draft.version,
                actor=KIM,
            )
        with pytest.raises(ReviewRefused):
            submit_draft(
                session, draft.id, body_sha256=draft.body_sha256, external_ref=None, actor=KIM
            )
        _confirm(session, version=2)
        assert draft.state == DRAFT


def test_a_submitted_draft_is_final_and_a_follow_up_starts_from_it(engine) -> None:
    with Session(engine, expire_on_commit=False) as session, session.begin():
        _confirm(session)
        draft, _ = create_draft(session, _seed(), actor=LEE, now=NOW)
        with pytest.raises(VersionConflict):
            submit_draft(session, draft.id, body_sha256="0" * 64, external_ref=None, actor=LEE)
        submitted = submit_draft(
            session,
            draft.id,
            body_sha256=draft.body_sha256,
            external_ref="npm support ticket 1234",
            actor=LEE,
            now=NOW + timedelta(minutes=5),
        )
        assert submitted.state == SUBMITTED and submitted.submitted_by == "Lee Reviewer"
        with pytest.raises(ReviewRefused, match="submitted"):
            save_draft(
                session,
                draft.id,
                body="x",
                public_summary="x",
                template_body=TEMPLATE,
                edit_reason=None,
                expected_version=submitted.version,
                actor=LEE,
            )
        follow = follow_up_draft(session, draft.id, seed=_seed(), actor=KIM, now=NOW)
        assert follow.follows_draft_id == draft.id and follow.body == submitted.body
        with pytest.raises(ReviewRefused, match="already open"):
            follow_up_draft(session, draft.id, seed=_seed(), actor=KIM)

    with Session(engine) as session:
        actions = [e.action for e in session.scalars(select(ReportDraftEvent))]
    assert sorted(actions) == ["created", "follow_up", "submitted"]


def test_the_review_list_carries_each_drafts_state(engine) -> None:
    with Session(engine, expire_on_commit=False) as session, session.begin():
        _confirm(session)
        draft, _ = create_draft(session, _seed(), actor=LEE, now=NOW)
        submit_draft(
            session,
            draft.id,
            body_sha256=draft.body_sha256,
            external_ref=None,
            actor=LEE,
            now=NOW,
        )
        save_review(
            session,
            REPORT,
            status="completed",
            outcome="false_positive",
            note=None,
            expected_version=1,
            actor=KIM,
        )
        rows = all_reviews(session)
    assert rows[REPORT]["drafts"] == [{"id": str(draft.id), "target": "npm", "state": SUBMITTED}]
    assert rows[REPORT]["outcome"] == "false_positive"
