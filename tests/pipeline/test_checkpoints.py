"""Where each registry feed was last read to, in the database.

Needs ``TEST_DATABASE_URL``; ``make compose-up`` starts one.
"""

from __future__ import annotations

import pytest
from hyena_pipeline.repositories import read_checkpoint, write_checkpoint
from hyena_worker.registry_adapter import DatabaseCheckpointStore
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

pytestmark = pytest.mark.postgres


def test_a_feed_that_was_never_read_has_no_position(postgres_engine: Engine) -> None:
    """None and "0" are different answers.

    The first means nothing was recorded; the second is a position. A poller that
    treats them the same re-reads a stream that already has a place to continue from.
    """

    with Session(postgres_engine) as session:
        assert read_checkpoint(session, "npm") is None


def test_a_position_survives_the_process_that_wrote_it(postgres_engine: Engine) -> None:
    with Session(postgres_engine) as session, session.begin():
        write_checkpoint(session, "npm", "800")

    with Session(postgres_engine) as session:
        assert read_checkpoint(session, "npm") == "800"


def test_writing_again_moves_the_position_rather_than_adding_a_row(
    postgres_engine: Engine,
) -> None:
    with Session(postgres_engine) as session, session.begin():
        write_checkpoint(session, "npm", "800")
    with Session(postgres_engine) as session, session.begin():
        write_checkpoint(session, "npm", "1200")

    with Session(postgres_engine) as session:
        assert read_checkpoint(session, "npm") == "1200"


def test_each_feed_keeps_its_own_position(postgres_engine: Engine) -> None:
    with Session(postgres_engine) as session, session.begin():
        write_checkpoint(session, "npm", "800")

    with Session(postgres_engine) as session:
        assert read_checkpoint(session, "pypi") is None
        assert read_checkpoint(session, "npm") == "800"


def test_the_poller_store_reads_back_what_it_wrote(postgres_engine: Engine) -> None:
    """The adapter the daemon actually runs with, against a real database."""

    store = DatabaseCheckpointStore(sessions=sessionmaker(postgres_engine))

    assert store.read("npm") is None
    store.write("npm", "800")
    assert store.read("npm") == "800"
    store.write("npm", "1200")
    assert store.read("npm") == "1200"
