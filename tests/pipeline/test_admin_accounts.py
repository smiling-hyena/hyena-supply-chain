"""Dashboard administrator accounts: no sign-up, long passwords, lockouts, sessions."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from hyena_pipeline.admin_accounts import (
    MIN_PASSWORD_LENGTH,
    SESSION_ABSOLUTE,
    SESSION_IDLE,
    AccountError,
    authenticate,
    change_password,
    create_account,
    end_session,
    hash_password,
    list_accounts,
    reset_password,
    resolve_session,
    set_disabled,
    set_reviewer_name,
    verify_password,
)
from hyena_pipeline.models import AdminLoginEvent, AdminSession, Base
from sqlalchemy import Engine, create_engine, select
from sqlalchemy.orm import Session

# The real cost is 2^17 (128 MiB, a few hundred ms). Tests only need the arithmetic.
CHEAP = 2**4
NOW = datetime(2026, 9, 14, 7, 0, tzinfo=UTC)
PASSWORD = "correct horse battery staple"


@pytest.fixture
def engine() -> Iterator[Engine]:
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    try:
        yield engine
    finally:
        engine.dispose()


def _account(engine: Engine, *, change: bool = True) -> None:
    with Session(engine) as session, session.begin():
        account, _ = create_account(session, "hyena-admin", password=PASSWORD, cost=CHEAP)
        account.must_change_password = change


def _login(engine: Engine, password: str = PASSWORD, *, ip: str = "203.0.113.7", at=NOW):
    with Session(engine, expire_on_commit=False) as session, session.begin():
        return authenticate(session, "hyena-admin", password, ip=ip, now=at, cost=CHEAP)


def test_hashes_verify_and_carry_their_parameters() -> None:
    stored = hash_password(PASSWORD, cost=CHEAP)
    assert stored.startswith(f"scrypt${CHEAP}$")
    assert verify_password(PASSWORD, stored)
    assert not verify_password(PASSWORD + "x", stored)
    assert not verify_password(PASSWORD, "not-a-hash")


def test_a_created_account_starts_with_a_temporary_password_that_must_change(engine) -> None:
    with Session(engine) as session, session.begin():
        account, temporary = create_account(session, "hyena-admin", cost=CHEAP)
        assert account.must_change_password
        assert len(temporary) >= MIN_PASSWORD_LENGTH
        assert temporary not in account.password_hash

    result = _login(engine, temporary)
    assert result.status == "ok"
    assert result.admin_session is not None and result.admin_session.password_change_only


def test_names_and_passwords_are_checked(engine) -> None:
    with Session(engine) as session, session.begin():
        with pytest.raises(AccountError):
            create_account(session, "has space", cost=CHEAP)
        with pytest.raises(AccountError):
            create_account(session, "hyena-admin", password="short", cost=CHEAP)
        create_account(session, "hyena-admin", cost=CHEAP)
        with pytest.raises(AccountError, match="already exists"):
            create_account(session, "hyena-admin", cost=CHEAP)
        assert [a.username for a in list_accounts(session)] == ["hyena-admin"]


def test_an_unknown_user_and_a_wrong_password_look_the_same(engine) -> None:
    _account(engine)
    with Session(engine) as session, session.begin():
        unknown = authenticate(session, "nobody", PASSWORD, ip="198.51.100.1", now=NOW, cost=CHEAP)
    wrong = _login(engine, "wrong password that is long")

    assert unknown.status == wrong.status == "invalid"
    assert unknown.token is None and wrong.token is None


def test_five_failures_lock_for_fifteen_minutes_and_the_lock_lifts(engine) -> None:
    _account(engine)
    results = [_login(engine, "wrong password that is long").status for _ in range(5)]
    assert results == ["invalid"] * 4 + ["locked"]
    # Even the right password waits.
    assert _login(engine, at=NOW + timedelta(minutes=14)).status == "locked"
    assert _login(engine, at=NOW + timedelta(minutes=16)).status == "ok"


def test_a_repeated_lockout_lasts_longer_but_never_forever(engine) -> None:
    _account(engine)
    for _ in range(5):
        _login(engine, "wrong password that is long", at=NOW)
    # Guessing again once the first lock has lifted.
    for _ in range(5):
        _login(engine, "wrong password that is long", at=NOW + timedelta(hours=2))
    with Session(engine) as session:
        from hyena_pipeline.models import AdminAccount

        account = session.scalar(select(AdminAccount))
        assert account is not None and account.locked_until is not None
        locked_for = account.locked_until.replace(tzinfo=UTC) - (NOW + timedelta(hours=2))
    assert timedelta(minutes=29) < locked_for <= timedelta(hours=1)


def test_a_session_resolves_until_idle_or_absolute_expiry(engine) -> None:
    _account(engine, change=False)
    token = _login(engine).token
    assert token is not None

    with Session(engine) as session, session.begin():
        assert resolve_session(session, token, now=NOW + timedelta(minutes=10)) is not None
    with Session(engine) as session, session.begin():
        assert resolve_session(session, token, now=NOW + timedelta(minutes=35)) is not None
    with Session(engine) as session, session.begin():
        # 35 minutes touched it; another idle stretch ends it.
        assert resolve_session(session, token, now=NOW + SESSION_IDLE * 3) is None

    token = _login(engine, at=NOW).token
    moment = NOW
    while moment < NOW + SESSION_ABSOLUTE - timedelta(minutes=20):
        moment += timedelta(minutes=20)
        with Session(engine) as session, session.begin():
            assert resolve_session(session, token, now=moment) is not None
    with Session(engine) as session, session.begin():
        assert resolve_session(session, token, now=NOW + SESSION_ABSOLUTE) is None


def test_changing_the_password_ends_every_other_session(engine) -> None:
    _account(engine, change=False)
    first = _login(engine).token
    second = _login(engine, ip="198.51.100.9").token

    with Session(engine) as session, session.begin():
        found = resolve_session(session, first, now=NOW)
        assert found is not None
        admin_session, account = found
        assert change_password(
            session, admin_session, account, current=PASSWORD, new="short", cost=CHEAP
        )
        assert not change_password(
            session,
            admin_session,
            account,
            current=PASSWORD,
            new="a different long passphrase",
            cost=CHEAP,
        )

    with Session(engine) as session, session.begin():
        assert resolve_session(session, first, now=NOW) is not None
        assert resolve_session(session, second, now=NOW) is None


def test_reset_and_disable_end_all_sessions(engine) -> None:
    _account(engine, change=False)
    token = _login(engine).token
    with Session(engine) as session, session.begin():
        reset_password(session, "hyena-admin", cost=CHEAP)
    with Session(engine) as session, session.begin():
        assert resolve_session(session, token, now=NOW) is None

    with Session(engine) as session, session.begin():
        reset_password(session, "hyena-admin", password=PASSWORD, cost=CHEAP)
    token = _login(engine).token
    with Session(engine) as session, session.begin():
        set_disabled(session, "hyena-admin", True)
    with Session(engine) as session, session.begin():
        assert resolve_session(session, token, now=NOW) is None
    assert _login(engine).status == "invalid"


def test_a_new_address_is_flagged_once(engine) -> None:
    _account(engine, change=False)
    assert _login(engine, ip="203.0.113.7").new_address
    assert not _login(engine, ip="203.0.113.7").new_address
    assert _login(engine, ip="198.51.100.2").new_address


def test_reviewer_name_is_checked_and_logged_and_logout_ends_the_session(engine) -> None:
    _account(engine, change=False)
    token = _login(engine).token
    with Session(engine) as session, session.begin():
        found = resolve_session(session, token, now=NOW)
        assert found is not None
        admin_session, account = found
        assert set_reviewer_name(session, admin_session, account, "x")
        assert not set_reviewer_name(session, admin_session, account, " Lee Reviewer ")
        assert admin_session.reviewer_name == "Lee Reviewer"
        end_session(session, admin_session, account)

    with Session(engine) as session:
        assert session.scalar(select(AdminSession)) is None
        results = list(session.scalars(select(AdminLoginEvent.result)))
    assert "reviewer_name" in results and "logout" in results
    assert all(PASSWORD not in str(result) for result in results)
