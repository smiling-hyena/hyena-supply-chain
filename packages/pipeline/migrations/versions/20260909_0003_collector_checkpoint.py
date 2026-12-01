"""record where each registry feed was last read to

Revision ID: 20260909_0003
Revises: 20260827_0002
Create Date: 2026-09-09
"""

import sqlalchemy as sa
from alembic import op

revision = "20260909_0003"
down_revision = "20260827_0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "collector_checkpoints",
        sa.Column("ecosystem", sa.String(length=16), primary_key=True),
        sa.Column("position", sa.String(length=255), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade() -> None:
    # Dropping this loses the resume position, so the next poll re-reads the newest
    # window instead of continuing. No data is destroyed beyond that.
    op.drop_table("collector_checkpoints")
