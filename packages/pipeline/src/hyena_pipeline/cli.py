"""Operational helpers for the common job queue."""

from __future__ import annotations

import argparse

from sqlalchemy import func, select

from hyena_pipeline.db import create_engine_from_url, session_factory
from hyena_pipeline.models import Job
from hyena_pipeline.queue import requeue_expired_jobs


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("stats", "requeue-expired"))
    args = parser.parse_args()
    sessions = session_factory(create_engine_from_url())
    with sessions.begin() as session:
        if args.command == "requeue-expired":
            print(f"requeued={requeue_expired_jobs(session)}")
            return
        rows = session.execute(select(Job.status, func.count()).group_by(Job.status))
        print({status: count for status, count in rows})


if __name__ == "__main__":
    main()
