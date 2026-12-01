"""Dashboard administrator logins: accounts, password hashes, sessions, lockouts.

There is no sign-up anywhere. An account exists because the operator ran the command
that creates it, and every account is an administrator. A group shares one, so the
account does not say who acted; each signed-in session carries the reviewer name its
user typed, and that name is what reviews and drafts record.

There is no second factor (the operator's decision). What stands in for it is a long
password, a lockout that slows guessing, and an alert when a login succeeds from an
address the account has not used before.

Passwords are hashed with scrypt from the standard library -- a slow, memory-hard hash,
so a leaked table (the queue backup includes it) does not hand the password back -- and
the parameters are stored with each hash so they can be raised later.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from uuid import UUID

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from hyena_pipeline.models import AdminAccount, AdminLoginEvent, AdminSession, utc_now

# OWASP's scrypt parameters: 2^17 with r=8 costs about 128 MiB and a few hundred
# milliseconds per hash. The web app allows only two at once.
SCRYPT_N = 2**17
SCRYPT_R = 8
SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_SCRYPT_MAXMEM = 512 * 1024 * 1024

# Sixteen, not twelve: without a second factor the password is the only wall in front of
# an address anyone on the internet can reach. Length does more than composition rules.
MIN_PASSWORD_LENGTH = 16
MAX_PASSWORD_LENGTH = 256

# Five wrong passwords lock the account for fifteen minutes, then thirty, then an hour.
# Never for good: an account that locks permanently is one a stranger can lock on
# purpose, and this one is shared by a whole group.
LOCK_AFTER_FAILURES = 5
LOCK_BASE = timedelta(minutes=15)
LOCK_MAX = timedelta(hours=1)

SESSION_IDLE = timedelta(minutes=30)
SESSION_ABSOLUTE = timedelta(hours=12)
# last_seen is written at most this often, so reading a page is not a write per request.
SESSION_TOUCH = timedelta(minutes=1)

REVIEWER_NAME_MIN = 2
REVIEWER_NAME_MAX = 20
USERNAME_MAX = 64


class AccountError(ValueError):
    """An account operation was refused. The message is safe to show the operator."""


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def hash_password(password: str, *, cost: int = SCRYPT_N) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=cost,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
        maxmem=_SCRYPT_MAXMEM,
    )
    return f"scrypt${cost}${SCRYPT_R}${SCRYPT_P}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = base64.b64decode(digest)
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=base64.b64decode(salt),
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=len(expected),
            maxmem=_SCRYPT_MAXMEM,
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


_dummy_hashes: dict[int, str] = {}


def _dummy_hash(cost: int) -> str:
    """A hash to check an unknown username against, so it takes as long as a known one."""

    if cost not in _dummy_hashes:
        _dummy_hashes[cost] = hash_password(secrets.token_urlsafe(24), cost=cost)
    return _dummy_hashes[cost]


def generate_password() -> str:
    """Twenty-five characters from an unambiguous alphabet, grouped so it can be read out."""

    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    raw = "".join(secrets.choice(alphabet) for _ in range(25))
    return "-".join(raw[index : index + 5] for index in range(0, 25, 5))


def password_problems(username: str, password: str) -> list[str]:
    problems = []
    if len(password) < MIN_PASSWORD_LENGTH:
        problems.append(f"Password must be at least {MIN_PASSWORD_LENGTH} characters")
    if len(password) > MAX_PASSWORD_LENGTH:
        problems.append(f"Password must be at most {MAX_PASSWORD_LENGTH} characters")
    if username and username.casefold() in password.casefold():
        problems.append("The password must not contain the username")
    return problems


def reviewer_name_problems(name: str) -> list[str]:
    stripped = name.strip()
    if not REVIEWER_NAME_MIN <= len(stripped) <= REVIEWER_NAME_MAX:
        return [f"Reviewer name must be {REVIEWER_NAME_MIN} to {REVIEWER_NAME_MAX} characters"]
    if any(ord(char) < 32 or ord(char) == 127 for char in stripped):
        return ["Reviewer name cannot contain control characters"]
    return []


def _valid_username(username: str) -> bool:
    return (
        0 < len(username) <= USERNAME_MAX
        and username == username.strip()
        and all(char.isalnum() or char in "-_." for char in username)
    )


def _account(session: Session, username: str) -> AdminAccount | None:
    return session.scalar(select(AdminAccount).where(AdminAccount.username == username))


def _require_account(session: Session, username: str) -> AdminAccount:
    account = _account(session, username)
    if account is None:
        raise AccountError(f"no account named {username!r}")
    return account


def _revoke_sessions(session: Session, account_id: UUID) -> int:
    result = session.execute(delete(AdminSession).where(AdminSession.account_id == account_id))
    return int(getattr(result, "rowcount", 0) or 0)


def create_account(
    session: Session, username: str, *, password: str | None = None, cost: int = SCRYPT_N
) -> tuple[AdminAccount, str]:
    """Create an account with a temporary password. Returns it once; it is not stored."""

    if not _valid_username(username):
        raise AccountError("username may use letters, digits, '-', '_' and '.' only")
    if _account(session, username) is not None:
        raise AccountError(f"an account named {username!r} already exists")
    temporary = password or generate_password()
    if password is not None and (problems := password_problems(username, password)):
        raise AccountError("; ".join(problems))
    now = utc_now()
    account = AdminAccount(
        username=username,
        password_hash=hash_password(temporary, cost=cost),
        must_change_password=True,
        failed_count=0,
        created_at=now,
        password_changed_at=now,
    )
    session.add(account)
    session.flush()
    return account, temporary


def reset_password(
    session: Session, username: str, *, password: str | None = None, cost: int = SCRYPT_N
) -> str:
    """A new temporary password; every session of the account ends and the lock lifts."""

    account = _require_account(session, username)
    temporary = password or generate_password()
    if password is not None and (problems := password_problems(username, password)):
        raise AccountError("; ".join(problems))
    account.password_hash = hash_password(temporary, cost=cost)
    account.must_change_password = True
    account.failed_count = 0
    account.locked_until = None
    account.password_changed_at = utc_now()
    _revoke_sessions(session, account.id)
    _event(session, username_tried=username, account_id=account.id, result="password_reset")
    session.flush()
    return temporary


def set_disabled(session: Session, username: str, disabled: bool) -> AdminAccount:
    account = _require_account(session, username)
    account.disabled_at = utc_now() if disabled else None
    if disabled:
        _revoke_sessions(session, account.id)
    _event(
        session,
        username_tried=username,
        account_id=account.id,
        result="disabled" if disabled else "enabled",
    )
    session.flush()
    return account


def list_accounts(session: Session) -> list[AdminAccount]:
    return list(session.scalars(select(AdminAccount).order_by(AdminAccount.username)))


def _event(
    session: Session,
    *,
    username_tried: str,
    result: str,
    account_id: UUID | None = None,
    session_id: UUID | None = None,
    ip: str | None = None,
    reviewer_name: str | None = None,
    at: datetime | None = None,
) -> AdminLoginEvent:
    event = AdminLoginEvent(
        username_tried=username_tried[:128],
        account_id=account_id,
        session_id=session_id,
        ip=ip,
        result=result,
        reviewer_name=reviewer_name,
        at=at or utc_now(),
    )
    session.add(event)
    return event


def _as_aware(value: datetime) -> datetime:
    # SQLite hands back naive datetimes even for timezone columns.
    return value if value.tzinfo is not None else value.replace(tzinfo=utc_now().tzinfo)


def _lock_for(failures: int) -> timedelta:
    rounds = max(1, failures // LOCK_AFTER_FAILURES)
    return min(LOCK_BASE * (2 ** (rounds - 1)), LOCK_MAX)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class LoginResult:
    """``ok`` opens a session; ``invalid`` never says whether the username exists."""

    status: str  # "ok" | "invalid" | "locked"
    token: str | None = None
    admin_session: AdminSession | None = None
    account: AdminAccount | None = None
    locked_until: datetime | None = None
    new_address: bool = False


def authenticate(
    session: Session,
    username: str,
    password: str,
    *,
    ip: str | None,
    now: datetime | None = None,
    cost: int = SCRYPT_N,
) -> LoginResult:
    moment = now or utc_now()
    account = _account(session, username) if _valid_username(username) else None
    if account is None:
        verify_password(password, _dummy_hash(cost))
        _event(session, username_tried=username, result="unknown_user", ip=ip, at=moment)
        return LoginResult("invalid")
    if account.locked_until is not None and _as_aware(account.locked_until) > moment:
        _event(
            session,
            username_tried=username,
            account_id=account.id,
            result="locked",
            ip=ip,
            at=moment,
        )
        return LoginResult("locked", locked_until=_as_aware(account.locked_until))
    matched = verify_password(password, account.password_hash)
    if not matched or account.disabled_at is not None:
        if matched:
            _event(
                session,
                username_tried=username,
                account_id=account.id,
                result="disabled",
                ip=ip,
                at=moment,
            )
            return LoginResult("invalid")
        account.failed_count += 1
        locked = account.failed_count % LOCK_AFTER_FAILURES == 0
        if locked:
            account.locked_until = moment + _lock_for(account.failed_count)
        _event(
            session,
            username_tried=username,
            account_id=account.id,
            result="lockout" if locked else "wrong_password",
            ip=ip,
            at=moment,
        )
        session.flush()
        if locked:
            return LoginResult("locked", account=account, locked_until=account.locked_until)
        return LoginResult("invalid")

    new_address = ip is not None and (
        session.scalar(
            select(AdminLoginEvent.id)
            .where(
                AdminLoginEvent.account_id == account.id,
                AdminLoginEvent.result == "success",
                AdminLoginEvent.ip == ip,
            )
            .limit(1)
        )
        is None
    )
    account.failed_count = 0
    account.locked_until = None
    token = secrets.token_urlsafe(32)
    admin_session = AdminSession(
        token_sha256=hash_token(token),
        account_id=account.id,
        password_change_only=account.must_change_password,
        ip=ip,
        created_at=moment,
        last_seen_at=moment,
        expires_at=moment + SESSION_ABSOLUTE,
    )
    session.add(admin_session)
    session.flush()
    _event(
        session,
        username_tried=username,
        account_id=account.id,
        session_id=admin_session.id,
        result="success",
        ip=ip,
        at=moment,
    )
    # Sessions that ended on their own are removed as new ones open; nothing else needs to.
    session.execute(
        delete(AdminSession).where(
            AdminSession.account_id == account.id, AdminSession.expires_at < moment
        )
    )
    session.flush()
    return LoginResult(
        "ok", token=token, admin_session=admin_session, account=account, new_address=new_address
    )


def resolve_session(
    session: Session, token: str | None, *, now: datetime | None = None
) -> tuple[AdminSession, AdminAccount] | None:
    """The live session a cookie names, or None. Expired and idle sessions are removed."""

    if not token:
        return None
    moment = now or utc_now()
    found = session.execute(
        select(AdminSession, AdminAccount)
        .join(AdminAccount, AdminAccount.id == AdminSession.account_id)
        .where(AdminSession.token_sha256 == hash_token(token))
    ).first()
    if found is None:
        return None
    admin_session, account = found
    if (
        _as_aware(admin_session.expires_at) <= moment
        or _as_aware(admin_session.last_seen_at) + SESSION_IDLE <= moment
        or account.disabled_at is not None
    ):
        session.delete(admin_session)
        session.flush()
        return None
    if moment - _as_aware(admin_session.last_seen_at) >= SESSION_TOUCH:
        admin_session.last_seen_at = moment
        session.flush()
    return admin_session, account


def end_session(session: Session, admin_session: AdminSession, account: AdminAccount) -> None:
    _event(
        session,
        username_tried=account.username,
        account_id=account.id,
        session_id=admin_session.id,
        result="logout",
        ip=admin_session.ip,
        reviewer_name=admin_session.reviewer_name,
    )
    session.delete(admin_session)
    session.flush()


def change_password(
    session: Session,
    admin_session: AdminSession,
    account: AdminAccount,
    *,
    current: str,
    new: str,
    cost: int = SCRYPT_N,
) -> list[str]:
    """Change the password; every other session of the account ends. Returns problems."""

    if not verify_password(current, account.password_hash):
        return ["The current password is incorrect"]
    problems = password_problems(account.username, new)
    if current == new:
        problems.append("The new password is the same as the current password")
    if problems:
        return problems
    account.password_hash = hash_password(new, cost=cost)
    account.must_change_password = False
    account.password_changed_at = utc_now()
    session.execute(
        delete(AdminSession).where(
            AdminSession.account_id == account.id, AdminSession.id != admin_session.id
        )
    )
    admin_session.password_change_only = False
    _event(
        session,
        username_tried=account.username,
        account_id=account.id,
        session_id=admin_session.id,
        result="password_changed",
        ip=admin_session.ip,
        reviewer_name=admin_session.reviewer_name,
    )
    session.flush()
    return []


def name_is_new_from_address(session: Session, *, ip: str | None, reviewer_name: str) -> bool:
    """Whether this reviewer name has been used from this address before.

    The operations channel is told who is at a new address, and a name is how the group
    knows each other -- the account is shared. Without this the alert can only say an
    address appeared.
    """

    if ip is None or not reviewer_name:
        return False
    return (
        session.scalar(
            select(AdminLoginEvent.id)
            .where(
                AdminLoginEvent.result == "reviewer_name",
                AdminLoginEvent.ip == ip,
                AdminLoginEvent.reviewer_name == reviewer_name,
            )
            .limit(1)
        )
        is None
    )


def set_reviewer_name(
    session: Session, admin_session: AdminSession, account: AdminAccount, name: str
) -> list[str]:
    problems = reviewer_name_problems(name)
    if problems:
        return problems
    admin_session.reviewer_name = name.strip()
    _event(
        session,
        username_tried=account.username,
        account_id=account.id,
        session_id=admin_session.id,
        result="reviewer_name",
        ip=admin_session.ip,
        reviewer_name=admin_session.reviewer_name,
    )
    session.flush()
    return []
