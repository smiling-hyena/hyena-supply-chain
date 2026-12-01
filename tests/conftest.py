from __future__ import annotations

import os
from collections.abc import Iterator

import pytest
from hyena_pipeline.db import create_engine_from_url
from hyena_pipeline.models import Base
from sqlalchemy import Engine


@pytest.fixture
def postgres_engine() -> Iterator[Engine]:
    database_url = os.getenv("TEST_DATABASE_URL")
    if not database_url:
        pytest.skip("TEST_DATABASE_URL is not configured")
    engine = create_engine_from_url(database_url)
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    try:
        yield engine
    finally:
        Base.metadata.drop_all(engine)
        engine.dispose()
