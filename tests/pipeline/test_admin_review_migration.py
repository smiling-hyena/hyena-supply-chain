"""The migration for logins, reviews and drafts creates what the models describe.

The earlier migrations are PostgreSQL-only (JSONB), so this one is applied on its own to
SQLite. The trigger that freezes submitted drafts is PostgreSQL-only and not run here.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

from alembic.migration import MigrationContext
from alembic.operations import Operations
from hyena_pipeline.models import Base
from sqlalchemy import create_engine, inspect

MIGRATION = (
    Path(__file__).resolve().parents[2]
    / "packages/pipeline/migrations/versions/20260914_0004_admin_review_drafts.py"
)
TABLES = (
    "admin_accounts",
    "admin_sessions",
    "admin_login_events",
    "report_reviews",
    "report_review_events",
    "report_drafts",
    "report_draft_events",
)


def _migration():
    spec = importlib.util.spec_from_file_location("migration_0004", MIGRATION)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_migration_matches_the_models_and_downgrades_cleanly() -> None:
    migration = _migration()
    engine = create_engine("sqlite://")
    with engine.begin() as connection:
        context = MigrationContext.configure(connection)
        with Operations.context(context):
            migration.upgrade()
        inspector = inspect(connection)
        for table in TABLES:
            created = {c["name"]: c["nullable"] for c in inspector.get_columns(table)}
            modelled = {c.name: c.nullable for c in Base.metadata.tables[table].columns}
            assert created == modelled, table
        with Operations.context(context):
            migration.downgrade()
        assert inspect(connection).get_table_names() == []
