"""replace artifact storage URI with the shared artifact reference

Revision ID: 20260827_0002
Revises: 20260820_0001
Create Date: 2026-08-27
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "20260827_0002"
down_revision = "20260820_0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "artifacts",
        sa.Column("artifact_reference", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )
    op.drop_column("artifacts", "storage_uri")


def downgrade() -> None:
    op.add_column("artifacts", sa.Column("storage_uri", sa.Text(), nullable=True))
    op.drop_column("artifacts", "artifact_reference")
