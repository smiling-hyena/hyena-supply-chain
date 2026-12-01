"""Relational state for registry events, artifacts, jobs, and analysis runs."""

from __future__ import annotations

from datetime import UTC, date, datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    Date,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

JSON_VALUE = JSON().with_variant(JSONB(), "postgresql")


def utc_now() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class RawEvent(Base):
    __tablename__ = "raw_events"
    __table_args__ = (
        UniqueConstraint("ecosystem", "source_event_id", name="uq_raw_event_source"),
        Index("ix_raw_events_observed_at", "observed_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    ecosystem: Mapped[str] = mapped_column(String(16), nullable=False)
    source_event_id: Mapped[str] = mapped_column(String(255), nullable=False)
    source_position: Mapped[str | None] = mapped_column(String(255))
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    package_name: Mapped[str] = mapped_column(Text, nullable=False)
    package_version: Mapped[str | None] = mapped_column(Text)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    raw_payload: Mapped[dict[str, Any]] = mapped_column(JSON_VALUE, nullable=False)


class CollectorCheckpoint(Base):
    """Where each registry feed was last read to.

    The poller resumes from this. Keeping it in the process meant a restart re-read
    the newest window and silently skipped whatever was published while the poller
    was down -- the hole is invisible, because nothing records what was never seen.

    Feeds that expose no resumable position (PyPI's public RSS) simply have no row
    here, which is the honest representation of that: the absence is a fact about the
    feed, not a checkpoint of zero.
    """

    __tablename__ = "collector_checkpoints"

    ecosystem: Mapped[str] = mapped_column(String(16), primary_key=True)
    position: Mapped[str] = mapped_column(String(255), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now
    )


class PackageVersion(Base):
    __tablename__ = "package_versions"
    __table_args__ = (
        UniqueConstraint(
            "ecosystem", "package_name", "version", name="uq_package_version_identity"
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    ecosystem: Mapped[str] = mapped_column(String(16), nullable=False)
    package_name: Mapped[str] = mapped_column(Text, nullable=False)
    version: Mapped[str] = mapped_column(Text, nullable=False)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    first_observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    last_observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    is_baseline: Mapped[bool] = mapped_column(nullable=False, default=False)


class ArtifactRecord(Base):
    __tablename__ = "artifacts"
    __table_args__ = (
        Index("ix_artifacts_package", "ecosystem", "package_name", "package_version"),
        Index("ix_artifacts_status", "status"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    source_event_id: Mapped[str] = mapped_column(String(255), nullable=False)
    ecosystem: Mapped[str] = mapped_column(String(16), nullable=False)
    package_name: Mapped[str] = mapped_column(Text, nullable=False)
    package_version: Mapped[str] = mapped_column(Text, nullable=False)
    filename: Mapped[str] = mapped_column(Text, nullable=False)
    distribution_type: Mapped[str] = mapped_column(String(64), nullable=False)
    download_url: Mapped[str] = mapped_column(Text, nullable=False)
    registry_hashes: Mapped[dict[str, str]] = mapped_column(JSON_VALUE, default=dict)
    size_bytes: Mapped[int | None] = mapped_column(BigInteger)
    sha256: Mapped[str | None] = mapped_column(String(64))
    artifact_reference: Mapped[dict[str, Any] | None] = mapped_column(JSON_VALUE)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    collected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    artifact_metadata: Mapped[dict[str, Any]] = mapped_column(JSON_VALUE, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now
    )


class PipelineRun(Base):
    __tablename__ = "pipeline_runs"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    artifact_id: Mapped[UUID] = mapped_column(ForeignKey("artifacts.id"), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="running")
    failed_stage: Mapped[str | None] = mapped_column(String(32))
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now
    )


class Job(Base):
    __tablename__ = "jobs"
    __table_args__ = (
        UniqueConstraint("idempotency_key", name="uq_jobs_idempotency_key"),
        Index("ix_jobs_claim", "status", "available_at", "priority", "created_at"),
        Index("ix_jobs_lease", "status", "lease_expires_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    idempotency_key: Mapped[str] = mapped_column(String(512), nullable=False)
    job_type: Mapped[str] = mapped_column(String(32), nullable=False)
    artifact_id: Mapped[UUID | None] = mapped_column(ForeignKey("artifacts.id"))
    pipeline_run_id: Mapped[UUID | None] = mapped_column(ForeignKey("pipeline_runs.id"))
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    available_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    claimed_by: Mapped[str | None] = mapped_column(String(255))
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    input_ref: Mapped[str | None] = mapped_column(Text)
    output_ref: Mapped[str | None] = mapped_column(Text)
    last_error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now
    )


class AnalysisRun(Base):
    __tablename__ = "analysis_runs"
    __table_args__ = (Index("ix_analysis_runs_artifact", "artifact_id", "stage"),)

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    pipeline_run_id: Mapped[UUID] = mapped_column(ForeignKey("pipeline_runs.id"), nullable=False)
    artifact_id: Mapped[UUID] = mapped_column(ForeignKey("artifacts.id"), nullable=False)
    job_id: Mapped[UUID] = mapped_column(ForeignKey("jobs.id"), nullable=False, unique=True)
    stage: Mapped[str] = mapped_column(String(32), nullable=False)
    producer_name: Mapped[str] = mapped_column(String(255), nullable=False)
    producer_version: Mapped[str] = mapped_column(String(128), nullable=False)
    config_hash: Mapped[str | None] = mapped_column(String(128))
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    result_uri: Mapped[str | None] = mapped_column(Text)
    error: Mapped[str | None] = mapped_column(Text)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


# --- People's decisions about reports ------------------------------------------------
#
# Everything below is written by the dashboard, never by the analysis. A report file is
# the analysis record and stays as written: export decides what is new by size and
# modification time, prune compresses it after a day, and notify keys on its name, so a
# report rewritten to carry a review would be uploaded again and would no longer be what
# the analysis produced. A review is kept here and shown next to the report instead.


class AdminAccount(Base):
    """A login for the dashboard's write side.

    There is no sign-up. A row is created only by the operator's command, and every
    account is an administrator -- a group shares one, and who did what is recorded
    by the reviewer name each session carries (``AdminSession.reviewer_name``).
    """

    __tablename__ = "admin_accounts"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    username: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    # "scrypt$n$r$p$salt$hash"; the parameters travel with the hash so they can be raised.
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    must_change_password: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    failed_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    disabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    password_changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class AdminSession(Base):
    """One signed-in browser. Only a hash of its token is stored."""

    __tablename__ = "admin_sessions"
    __table_args__ = (Index("ix_admin_sessions_account", "account_id"),)

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    token_sha256: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    account_id: Mapped[UUID] = mapped_column(ForeignKey("admin_accounts.id"), nullable=False)
    # Who is at this browser, as they typed it. Every write refuses a session without one.
    reviewer_name: Mapped[str | None] = mapped_column(String(64))
    # A session opened with a temporary password may only change it.
    password_change_only: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    ip: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class AdminLoginEvent(Base):
    """Sign-ins, failures, lockouts, sign-outs and name changes. Never a password."""

    __tablename__ = "admin_login_events"
    __table_args__ = (Index("ix_admin_login_events_at", "at"),)

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    username_tried: Mapped[str] = mapped_column(String(128), nullable=False)
    account_id: Mapped[UUID | None] = mapped_column(ForeignKey("admin_accounts.id"))
    session_id: Mapped[UUID | None] = mapped_column()
    ip: Mapped[str | None] = mapped_column(String(64))
    result: Mapped[str] = mapped_column(String(32), nullable=False)
    reviewer_name: Mapped[str | None] = mapped_column(String(64))
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class ReportReview(Base):
    """The current human decision about one report."""

    __tablename__ = "report_reviews"

    report_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    outcome: Mapped[str | None] = mapped_column(String(32))
    reviewer_name: Mapped[str] = mapped_column(String(64), nullable=False)
    note: Mapped[str | None] = mapped_column(Text)
    # Unused now: the dashboard stopped having a separate public list, so
    # nothing takes a package off one. Kept so the table needs no second migration.
    public_hidden: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    public_hidden_reason: Mapped[str | None] = mapped_column(Text)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    # Optimistic concurrency: a save names the version it was made against.
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)


class ReportReviewEvent(Base):
    """Every change to a review, kept."""

    __tablename__ = "report_review_events"
    __table_args__ = (Index("ix_report_review_events_report", "report_id", "at"),)

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    report_id: Mapped[str] = mapped_column(String(64), nullable=False)
    action: Mapped[str] = mapped_column(String(16), nullable=False)
    from_status: Mapped[str | None] = mapped_column(String(32))
    from_outcome: Mapped[str | None] = mapped_column(String(32))
    to_status: Mapped[str | None] = mapped_column(String(32))
    to_outcome: Mapped[str | None] = mapped_column(String(32))
    public_hidden: Mapped[bool | None] = mapped_column(Boolean)
    reviewer_name: Mapped[str] = mapped_column(String(64), nullable=False)
    session_id: Mapped[UUID | None] = mapped_column()
    ip: Mapped[str | None] = mapped_column(String(64))
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class ReportDraft(Base):
    """A submission draft for one report and one reporting destination.

    The body a person edited cannot be rebuilt from the report, so it is stored.
    ``template_sha256`` identifies the template it started from; the comparison view
    rebuilds the template and checks it against that hash before showing a diff.

    The package identity and public lines are copied in when the draft is created, so
    the public page reads this table and never the report files.
    """

    __tablename__ = "report_drafts"
    __table_args__ = (
        Index("ix_report_drafts_report", "report_id", "target"),
        Index("ix_report_drafts_state", "state"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    report_id: Mapped[str] = mapped_column(String(64), nullable=False)
    target: Mapped[str] = mapped_column(String(16), nullable=False)
    # draft -> submitted (final), or draft <-> blocked while the review says otherwise.
    state: Mapped[str] = mapped_column(String(16), nullable=False, default="draft")
    public_summary: Mapped[str] = mapped_column(Text, nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    template_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    body_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    edit_reason: Mapped[str | None] = mapped_column(Text)
    confirmed_on: Mapped[date] = mapped_column(Date, nullable=False)
    ecosystem: Mapped[str] = mapped_column(String(16), nullable=False)
    package_name: Mapped[str] = mapped_column(Text, nullable=False)
    package_version: Mapped[str] = mapped_column(Text, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    observations: Mapped[list[str]] = mapped_column(JSON_VALUE, nullable=False, default=list)
    follows_draft_id: Mapped[UUID | None] = mapped_column(ForeignKey("report_drafts.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_by: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    submitted_by: Mapped[str | None] = mapped_column(String(64))
    submitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    external_ref: Mapped[str | None] = mapped_column(Text)


class ReportDraftEvent(Base):
    """Every save of a draft: who, why, and a hash of what -- not the text."""

    __tablename__ = "report_draft_events"
    __table_args__ = (Index("ix_report_draft_events_draft", "draft_id", "at"),)

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    draft_id: Mapped[UUID] = mapped_column(ForeignKey("report_drafts.id"), nullable=False)
    action: Mapped[str] = mapped_column(String(16), nullable=False)
    body_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    edit_reason: Mapped[str | None] = mapped_column(Text)
    actor: Mapped[str] = mapped_column(String(64), nullable=False)
    session_id: Mapped[UUID | None] = mapped_column()
    ip: Mapped[str | None] = mapped_column(String(64))
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
