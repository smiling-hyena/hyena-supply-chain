"""Manage dashboard administrator accounts, and record reviews from the command line.

Run where the database is, e.g. on the analysis host:

    sudo docker exec -it <pod-container> hyena-dashboard-admin create <admin-name>

``create`` and ``reset-password`` print a temporary password once. It works for one
login, which must set a new password (16 characters or more) before anything else.

``review`` writes the same record the dashboard's review screen writes, for people who
have already read the reports and want to enter many decisions at once:

    hyena-dashboard-admin review --reviewer "Jane Doe" --outcome false_positive \
        --note "installer that downloads its own release binary" <report-id> <report-id> ...

It is the reviewer's own conclusion either way: the name is required and is recorded on
every decision, exactly as the screen does. Reviews live next to the report, so nothing
about the analysis or the report file changes.
"""

from __future__ import annotations

import argparse
import sys

from hyena_pipeline import admin_accounts as accounts
from hyena_pipeline import reviews
from hyena_pipeline.db import create_engine_from_url, session_factory


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hyena-dashboard-admin", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (
        ("create", "create an account with a temporary password"),
        ("reset-password", "issue a new temporary password and end every session"),
        ("disable", "refuse logins and end every session"),
        ("enable", "allow logins again"),
    ):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("username")
    commands.add_parser("list", help="list accounts")
    review = commands.add_parser("review", help="record a review decision for reports")
    review.add_argument("report_ids", nargs="+", metavar="report-id")
    review.add_argument("--reviewer", required=True, help="the reviewer's name, recorded as theirs")
    review.add_argument(
        "--outcome",
        required=True,
        choices=sorted(reviews.REVIEW_OUTCOMES),
        help="what the reviewer concluded",
    )
    review.add_argument("--note", default=None, help="why, in the reviewer's words")
    args = parser.parse_args(argv)

    if args.command == "review":
        return _record_reviews(args)

    sessions = session_factory(create_engine_from_url())
    try:
        with sessions() as session, session.begin():
            if args.command == "list":
                for account in accounts.list_accounts(session):
                    state = "disabled" if account.disabled_at else "active"
                    if account.locked_until:
                        state += f", locked until {account.locked_until.isoformat()}"
                    if account.must_change_password:
                        state += ", temporary password"
                    print(f"{account.username}\t{state}")
                return 0
            if args.command == "create":
                _, temporary = accounts.create_account(session, args.username)
            elif args.command == "reset-password":
                temporary = accounts.reset_password(session, args.username)
            else:
                accounts.set_disabled(session, args.username, args.command == "disable")
                print(f"{args.username}: {args.command}d")
                return 0
    except accounts.AccountError as error:
        print(f"[!] {error}", file=sys.stderr)
        return 2
    print(f"{args.username}: temporary password (shown once, valid for one login)")
    print(temporary)
    return 0


def _record_reviews(args: argparse.Namespace) -> int:
    """Write one completed review per report id, and say what changed."""

    sessions = session_factory(create_engine_from_url())
    failures = 0
    for report_id in args.report_ids:
        try:
            with sessions() as session, session.begin():
                current = reviews.get_review(session, report_id)
                reviews.save_review(
                    session,
                    report_id,
                    status="completed",
                    outcome=args.outcome,
                    note=args.note,
                    expected_version=current.version if current is not None else None,
                    actor=reviews.Actor(reviewer_name=args.reviewer),
                )
            print(f"{report_id}\t{args.outcome}")
        except (reviews.ReviewRefused, reviews.VersionConflict) as error:
            failures += 1
            print(f"[!] {report_id}: {error}", file=sys.stderr)
    return 2 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
