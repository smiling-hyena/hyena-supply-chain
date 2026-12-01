"""dashboard logins, human reviews and submission drafts

Revision ID: 20260914_0004
Revises: 20260909_0003
Create Date: 2026-09-14
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "20260914_0004"
down_revision = "20260909_0003"
branch_labels = None
depends_on = None

JSON_VALUE = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")

# A submitted draft is the record of what was claimed in public. The API refuses to
# change one; this makes the database refuse too, so a later tool writing to the table
# directly cannot rewrite it either.
_FREEZE_SUBMITTED = """
CREATE OR REPLACE FUNCTION report_drafts_freeze_submitted() RETURNS trigger AS $$
BEGIN
  IF OLD.state = 'submitted' THEN
    RAISE EXCEPTION 'report draft % was submitted and cannot change', OLD.id;
  END IF;
  IF TG_OP = 'DELETE' THEN
    RETURN OLD;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER report_drafts_freeze_submitted
  BEFORE UPDATE OR DELETE ON report_drafts
  FOR EACH ROW EXECUTE FUNCTION report_drafts_freeze_submitted();
"""


def upgrade() -> None:
    op.create_table(
        "admin_accounts",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("username", sa.String(length=64), nullable=False, unique=True),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column("must_change_password", sa.Boolean(), nullable=False),
        sa.Column("failed_count", sa.Integer(), nullable=False),
        sa.Column("locked_until", sa.DateTime(timezone=True)),
        sa.Column("disabled_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("password_changed_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "admin_sessions",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("token_sha256", sa.String(length=64), nullable=False, unique=True),
        sa.Column("account_id", sa.Uuid(), sa.ForeignKey("admin_accounts.id"), nullable=False),
        sa.Column("reviewer_name", sa.String(length=64)),
        sa.Column("password_change_only", sa.Boolean(), nullable=False),
        sa.Column("ip", sa.String(length=64)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_admin_sessions_account", "admin_sessions", ["account_id"])
    op.create_table(
        "admin_login_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("username_tried", sa.String(length=128), nullable=False),
        sa.Column("account_id", sa.Uuid(), sa.ForeignKey("admin_accounts.id")),
        sa.Column("session_id", sa.Uuid()),
        sa.Column("ip", sa.String(length=64)),
        sa.Column("result", sa.String(length=32), nullable=False),
        sa.Column("reviewer_name", sa.String(length=64)),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_admin_login_events_at", "admin_login_events", ["at"])

    op.create_table(
        "report_reviews",
        sa.Column("report_id", sa.String(length=64), primary_key=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("outcome", sa.String(length=32)),
        sa.Column("reviewer_name", sa.String(length=64), nullable=False),
        sa.Column("note", sa.Text()),
        sa.Column("public_hidden", sa.Boolean(), nullable=False),
        sa.Column("public_hidden_reason", sa.Text()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
    )
    op.create_table(
        "report_review_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("report_id", sa.String(length=64), nullable=False),
        sa.Column("action", sa.String(length=16), nullable=False),
        sa.Column("from_status", sa.String(length=32)),
        sa.Column("from_outcome", sa.String(length=32)),
        sa.Column("to_status", sa.String(length=32)),
        sa.Column("to_outcome", sa.String(length=32)),
        sa.Column("public_hidden", sa.Boolean()),
        sa.Column("reviewer_name", sa.String(length=64), nullable=False),
        sa.Column("session_id", sa.Uuid()),
        sa.Column("ip", sa.String(length=64)),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_report_review_events_report", "report_review_events", ["report_id", "at"])

    op.create_table(
        "report_drafts",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("report_id", sa.String(length=64), nullable=False),
        sa.Column("target", sa.String(length=16), nullable=False),
        sa.Column("state", sa.String(length=16), nullable=False),
        sa.Column("public_summary", sa.Text(), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("template_sha256", sa.String(length=64), nullable=False),
        sa.Column("body_sha256", sa.String(length=64), nullable=False),
        sa.Column("edit_reason", sa.Text()),
        sa.Column("confirmed_on", sa.Date(), nullable=False),
        sa.Column("ecosystem", sa.String(length=16), nullable=False),
        sa.Column("package_name", sa.Text(), nullable=False),
        sa.Column("package_version", sa.Text(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("observations", JSON_VALUE, nullable=False),
        sa.Column("follows_draft_id", sa.Uuid(), sa.ForeignKey("report_drafts.id")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_by", sa.String(length=64), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("submitted_by", sa.String(length=64)),
        sa.Column("submitted_at", sa.DateTime(timezone=True)),
        sa.Column("external_ref", sa.Text()),
    )
    op.create_index("ix_report_drafts_report", "report_drafts", ["report_id", "target"])
    op.create_index("ix_report_drafts_state", "report_drafts", ["state"])
    op.create_table(
        "report_draft_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("draft_id", sa.Uuid(), sa.ForeignKey("report_drafts.id"), nullable=False),
        sa.Column("action", sa.String(length=16), nullable=False),
        sa.Column("body_sha256", sa.String(length=64), nullable=False),
        sa.Column("edit_reason", sa.Text()),
        sa.Column("actor", sa.String(length=64), nullable=False),
        sa.Column("session_id", sa.Uuid()),
        sa.Column("ip", sa.String(length=64)),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_report_draft_events_draft", "report_draft_events", ["draft_id", "at"])
    if op.get_bind().dialect.name == "postgresql":
        op.execute(_FREEZE_SUBMITTED)


def downgrade() -> None:
    # Drops every review, draft and login. The analysis reports are files and are not
    # touched, but the human decisions recorded against them are gone.
    if op.get_bind().dialect.name == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS report_drafts_freeze_submitted ON report_drafts")
        op.execute("DROP FUNCTION IF EXISTS report_drafts_freeze_submitted()")
    op.drop_index("ix_report_draft_events_draft", table_name="report_draft_events")
    op.drop_table("report_draft_events")
    op.drop_index("ix_report_drafts_state", table_name="report_drafts")
    op.drop_index("ix_report_drafts_report", table_name="report_drafts")
    op.drop_table("report_drafts")
    op.drop_index("ix_report_review_events_report", table_name="report_review_events")
    op.drop_table("report_review_events")
    op.drop_table("report_reviews")
    op.drop_index("ix_admin_login_events_at", table_name="admin_login_events")
    op.drop_table("admin_login_events")
    op.drop_index("ix_admin_sessions_account", table_name="admin_sessions")
    op.drop_table("admin_sessions")
    op.drop_table("admin_accounts")
