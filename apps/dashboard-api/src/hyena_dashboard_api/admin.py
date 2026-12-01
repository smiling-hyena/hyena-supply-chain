"""The dashboard's write side: administrator login, reviews and submission drafts.

Turned on with ``HYENA_DASHBOARD_LOGIN=accounts``. It replaces the shared Basic password.
The dashboard is open to everyone, read-only: a visitor sees every package and report and
each review's status and outcome, and signs in from a popup on the page -- there is no
separate login page. Managing needs a session: recording reviews and their history,
creating, editing, downloading and submitting drafts.

* **Accounts** have no sign-up. The operator creates them with ``hyena-dashboard-admin``.
  A group shares one, so each session carries the reviewer name its user typed, and
  that name is what every review and draft records. Writes refuse a session without one.
* **Sessions** are a random token in a ``__Host-`` cookie (Secure, HttpOnly,
  SameSite=Strict); only its hash is stored. Thirty idle minutes or twelve hours end one.
* **Forged requests**: every write needs a token derived from the session and sent in a
  header, and a same-origin ``Origin``/``Sec-Fetch-Site``. SameSite alone would do in
  current browsers; the header costs nothing and does not depend on the browser.
* **Guessing**: five wrong passwords lock the account (fifteen minutes, growing), and an
  address gets twenty attempts in ten minutes. Scrypt runs two at a time at most.
* **A login from a new address** posts one line to the operations channel, when one is
  configured. There is no second factor (the operator's decision); this is how a login
  nobody expected gets noticed.

Drafts are built by ``hyena_reporter.submission`` from the stored report and the
reviewer's summary. Nothing here contacts a registry or submits anything.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import threading
import time
import urllib.request
from collections import defaultdict, deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID
from zoneinfo import ZoneInfo

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse
from hyena_contracts import AnalysisReport
from hyena_pipeline import admin_accounts as accounts
from hyena_pipeline import reviews
from hyena_pipeline.db import create_engine_from_url, session_factory
from hyena_pipeline.models import AdminAccount, AdminSession, ReportDraft
from hyena_reporter import (
    Reporter,
    SubmissionDraftError,
    SubmissionTarget,
    TextProblem,
    automatic_summary,
    build_submission_body,
    check_draft_body,
    check_public_summary,
    line_marks,
    locked_lines,
    observation_lines,
    openssf_document_from_body,
    submission_page_url,
    targets_for,
)
from sqlalchemy.orm import Session, sessionmaker
from starlette.concurrency import run_in_threadpool

LOGIN_MODE_VARIABLE = "HYENA_DASHBOARD_LOGIN"
TRUSTED_PROXIES_VARIABLE = "HYENA_DASHBOARD_TRUSTED_PROXIES"
ALERT_WEBHOOK_FILE_VARIABLE = "HYENA_DASHBOARD_ALERT_WEBHOOK_FILE"
REPORTER_NAME_VARIABLE = "HYENA_SUBMISSION_REPORTER_NAME"
REPORTER_CONTACT_VARIABLE = "HYENA_SUBMISSION_CONTACT"
# Tests only: the production cost is scrypt's 2^17.
SCRYPT_COST_VARIABLE = "HYENA_DASHBOARD_SCRYPT_N"

SESSION_COOKIE = "__Host-hyena_admin"
CSRF_HEADER = "x-csrf-token"
LOGIN_ATTEMPTS_PER_ADDRESS = 20
LOGIN_WINDOW_SECONDS = 600.0
WRITES_PER_SESSION = 60
WRITE_WINDOW_SECONDS = 60.0
KST = ZoneInfo("Asia/Seoul")

_UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
# What a session that must still change its temporary password may reach, beyond what a
# visitor may.
_PASSWORD_CHANGE_PATHS = frozenset({"/api/auth/password", "/api/auth/logout"})


# The report reads a visitor may make: the list, the summary rows, one report. Nothing
# below a report (its review record, drafts, downloads) matches.
_REPORT_READ = re.compile(r"^/api/reports(?:/summary|/[^/]+)?$")
_REPORT_CONTEXT_READ = re.compile(
    r"^/api/reports/[^/]+/(?:overview|package-context|dast-context|sast-rules/[^/]+|view/(?:sast|dast|decision|metadata)|signals/[^/]+)$"
)


def visitor_may(method: str, path: str) -> bool:
    """What someone who has not signed in can reach: the dashboard, read-only.

    An allow-list: a route added later is closed to visitors until it is added here.
    """

    if method == "POST":
        return path == "/api/auth/login"
    if method not in {"GET", "HEAD"}:
        return False
    return (
        path in {"/", "/login", "/logo.png", "/api/me", "/api/reviews"}
        or path in {"/api/dashboard/overview", "/api/dashboard/reports", "/api/dashboard/packages"}
        or re.fullmatch(r"/api/dashboard/reports/[a-zA-Z0-9-]+/context", path) is not None
        or path.startswith("/assets/")
        or _REPORT_READ.match(path) is not None
        or _REPORT_CONTEXT_READ.match(path) is not None
    )


logger = logging.getLogger(__name__)


def account_login_enabled() -> bool:
    return os.environ.get(LOGIN_MODE_VARIABLE, "").strip() == "accounts"


def scrypt_cost() -> int:
    value = os.environ.get(SCRYPT_COST_VARIABLE, "").strip()
    return int(value) if value else accounts.SCRYPT_N


def submission_reporter() -> Reporter:
    contact = os.environ.get(REPORTER_CONTACT_VARIABLE, "").strip() or None
    return Reporter(
        name=os.environ.get(REPORTER_NAME_VARIABLE, "").strip() or "Smiling Hyena",
        contact=contact,
    )


def client_address(request: Request) -> str | None:
    """The browser's address, counting back past the proxies this deployment trusts.

    Behind Cloud Run and the Caddy relay the last ``X-Forwarded-For`` entries were added
    by those two; anything before them came from the client and can say anything.
    """

    trusted = int(os.environ.get(TRUSTED_PROXIES_VARIABLE, "0") or 0)
    peer = request.client.host if request.client else None
    if trusted <= 0:
        return peer
    forwarded = [
        part.strip()
        for part in request.headers.get("x-forwarded-for", "").split(",")
        if part.strip()
    ]
    if len(forwarded) >= trusted:
        return forwarded[-trusted][:64]
    return peer


class SlidingWindow:
    """A sliding count of events per key, in memory. A restart forgets it, which is fine:
    the account lockout lives in the database."""

    def __init__(self, limit: int, seconds: float) -> None:
        self._limit = limit
        self._seconds = seconds
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, now: float | None = None) -> bool:
        moment = time.monotonic() if now is None else now
        with self._lock:
            events = self._events[key]
            while events and moment - events[0] >= self._seconds:
                events.popleft()
            if len(events) >= self._limit:
                return False
            events.append(moment)
            return True


def csrf_token(session_token: str) -> str:
    return hmac.new(session_token.encode("utf-8"), b"hyena-csrf", hashlib.sha256).hexdigest()


def _same_origin(request: Request) -> bool:
    site = request.headers.get("sec-fetch-site")
    if site is not None and site not in {"same-origin", "none"}:
        return False
    origin = request.headers.get("origin")
    if origin is None:
        return True
    host = request.headers.get("host", "")
    return urlsplit(origin).netloc == host


def _problem_json(problems: list[TextProblem]) -> list[dict[str, Any]]:
    return [
        {"line": problem.line, "reason": problem.reason, "expected": problem.expected}
        for problem in problems
    ]


def _error(status: int, code: str, message: str, **extra: Any) -> JSONResponse:
    return JSONResponse({"error": code, "message": message, **extra}, status_code=status)


@dataclass(frozen=True, slots=True)
class _Signed:
    session: AdminSession
    account: AdminAccount
    token: str

    def actor(self, request: Request) -> reviews.Actor:
        if not self.session.reviewer_name:
            raise HTTPException(status_code=428, detail="reviewer_name_required")
        return reviews.Actor(
            reviewer_name=self.session.reviewer_name,
            session_id=self.session.id,
            ip=client_address(request),
        )


def clean_for_alert(value: str, *, limit: int = 64) -> str:
    """A name or account as one plain line: no mentions, no line breaks, no backticks."""

    text = " ".join(str(value).split())[:limit]
    return text.translate({ord(c): None for c in "`@<>*_~|\\"}) or "unknown"


def _post_alert(webhook_file: Path, content: str) -> None:
    """One line to the operations channel, off the request thread. Failures are logged."""

    def send() -> None:
        try:
            url = webhook_file.read_text(encoding="utf-8").strip()
            body = json.dumps({"content": content, "allowed_mentions": {"parse": []}})
            request = urllib.request.Request(
                url,
                data=body.encode("utf-8"),
                method="POST",
                headers={"Content-Type": "application/json", "User-Agent": "hyena-dashboard/1.0"},
            )
            with urllib.request.urlopen(request, timeout=15):
                pass
        except Exception as error:  # an alert must never break a login
            logger.warning("login alert not sent: %s", type(error).__name__)

    threading.Thread(target=send, name="login-alert", daemon=True).start()


def install_account_login(
    app: FastAPI,
    *,
    load_report: Callable[[str], AnalysisReport | None],
    sessions: sessionmaker[Session] | None = None,
    alert: Callable[[str], None] | None = None,
    on_write: Callable[[], None] | None = None,
) -> None:
    """Open the page to visitors, close everything else behind login, add the write routes.

    ``on_write`` is called after every write this app accepted (a review or a draft can
    change what a dashboard query shows), so the viewer's short review cache never
    outlives a save made through it.
    """

    if sessions is None:
        sessions = session_factory(create_engine_from_url())
    if alert is None:
        webhook = os.environ.get(ALERT_WEBHOOK_FILE_VARIABLE, "").strip()
        alert = (lambda content: _post_alert(Path(webhook), content)) if webhook else None
    hashing = threading.BoundedSemaphore(2)
    login_window = SlidingWindow(LOGIN_ATTEMPTS_PER_ADDRESS, LOGIN_WINDOW_SECONDS)
    write_window = SlidingWindow(WRITES_PER_SESSION, WRITE_WINDOW_SECONDS)
    factory = sessions

    @contextmanager
    def transaction() -> Iterator[Session]:
        with factory() as db, db.begin():
            yield db

    def resolve(token: str | None) -> _Signed | None:
        if not token:
            return None
        with transaction() as db:
            found = accounts.resolve_session(db, token)
            if found is None:
                return None
            return _Signed(found[0], found[1], token)

    @app.middleware("http")
    async def require_login(request: Request, call_next):
        path = request.url.path
        method = request.method.upper()
        if method in _UNSAFE_METHODS and not _same_origin(request):
            return _error(403, "cross_origin", "Requests from other sites are not accepted")
        open_to_visitors = visitor_may(method, path)
        token = request.cookies.get(SESSION_COOKIE)
        # Anonymous public reads have no session to resolve. In particular, the
        # landing and assets must not queue behind report parsing in the worker pool.
        queued = time.perf_counter()

        def timed_resolve():
            started = time.perf_counter()
            timings = getattr(request.state, "hyena_timings", {})
            timings["auth_queue"] = (started - queued) * 1000
            try:
                return resolve(token)
            finally:
                timings["auth"] = (time.perf_counter() - started) * 1000

        signed = await run_in_threadpool(timed_resolve) if token else None
        if signed is None or (
            signed.session.password_change_only
            and not open_to_visitors
            and path not in _PASSWORD_CHANGE_PATHS
        ):
            if not open_to_visitors:
                if signed is not None:
                    return _error(
                        403, "password_change_required", "Change the temporary password first"
                    )
                if path.startswith("/api/"):
                    return _error(401, "login_required", "Login required")
                return RedirectResponse("/", status_code=303)
            request.state.signed = signed
            return _noindex(await call_next(request))
        if method in _UNSAFE_METHODS:
            supplied = request.headers.get(CSRF_HEADER, "")
            if not hmac.compare_digest(supplied, csrf_token(signed.token)):
                return _error(403, "csrf", "The request token does not match. Refresh the page")
            if not write_window.allow(str(signed.session.id)):
                return _error(429, "too_many_writes", "Try again in a moment")
        request.state.signed = signed
        response = await call_next(request)
        if on_write is not None and method in _UNSAFE_METHODS and response.status_code < 400:
            on_write()
        return _noindex(response)

    def signed_in(request: Request) -> _Signed:
        signed = getattr(request.state, "signed", None)
        if signed is None:
            raise HTTPException(status_code=401, detail="login_required")
        return signed

    def cookie(response: Response, token: str) -> None:
        response.set_cookie(
            SESSION_COOKIE,
            token,
            max_age=int(accounts.SESSION_ABSOLUTE.total_seconds()),
            path="/",
            secure=True,
            httponly=True,
            samesite="strict",
        )

    @app.get("/login")
    def login_page() -> Response:
        # There is no login page; signing in is a popup on the dashboard. An old bookmark
        # lands on the dashboard with the popup open.
        return RedirectResponse("/#login", status_code=303)

    @app.post("/api/auth/login")
    async def login(request: Request) -> Response:
        address = client_address(request)
        if not login_window.allow(address or "unknown"):
            return _error(429, "too_many_attempts", "Too many login attempts. Try again later")
        payload = await _json(request)
        username = str(payload.get("username") or "")[:128]
        password = str(payload.get("password") or "")[: accounts.MAX_PASSWORD_LENGTH]

        def attempt() -> accounts.LoginResult:
            with hashing, transaction() as db:
                return accounts.authenticate(db, username, password, ip=address, cost=scrypt_cost())

        result = await run_in_threadpool(attempt)
        if result.status == "locked":
            wait = None
            if result.locked_until is not None:
                wait = max(
                    1, int((result.locked_until - accounts.utc_now()).total_seconds() // 60) + 1
                )
            if alert is not None and result.account is not None:
                alert(f"🔒 Dashboard admin account locked · attempt from {address or 'unknown'}")
            return _error(
                429,
                "locked",
                f"Too many login attempts. Try again in {wait or 15} min",
                retry_minutes=wait,
            )
        if result.status != "ok" or result.token is None or result.admin_session is None:
            return _error(401, "invalid", "Incorrect username or password")
        if result.new_address and alert is not None:
            who = result.admin_session.reviewer_name or "name not set"
            alert(
                f"🔑 Dashboard login · new address {address or 'unknown'} · account "
                f"{clean_for_alert(result.account.username if result.account else '')} · "
                f"reviewer {clean_for_alert(who)} · {datetime.now(KST):%Y-%m-%d %H:%M} KST"
            )
        response = JSONResponse(
            {
                "password_change_required": result.admin_session.password_change_only,
                "csrf_token": csrf_token(result.token),
            }
        )
        cookie(response, result.token)
        return response

    @app.post("/api/auth/logout")
    def logout(request: Request) -> Response:
        signed = signed_in(request)
        with transaction() as db:
            found = accounts.resolve_session(db, signed.token)
            if found is not None:
                accounts.end_session(db, found[0], found[1])
        response = JSONResponse({"ok": True})
        response.delete_cookie(
            SESSION_COOKIE, path="/", secure=True, httponly=True, samesite="strict"
        )
        return response

    @app.post("/api/auth/password")
    async def change_password(request: Request) -> Response:
        signed = signed_in(request)
        payload = await _json(request)
        current = str(payload.get("current") or "")[: accounts.MAX_PASSWORD_LENGTH + 1]
        new = str(payload.get("new") or "")[: accounts.MAX_PASSWORD_LENGTH + 1]

        def change() -> list[str]:
            with hashing, transaction() as db:
                found = accounts.resolve_session(db, signed.token)
                if found is None:
                    return ["Your login has ended. Log in again"]
                return accounts.change_password(
                    db, found[0], found[1], current=current, new=new, cost=scrypt_cost()
                )

        problems = await run_in_threadpool(change)
        if problems:
            return _error(422, "password_rejected", problems[0], problems=problems)
        return JSONResponse({"ok": True})

    @app.get("/api/me")
    def me(request: Request) -> dict[str, Any]:
        signed = getattr(request.state, "signed", None)
        if signed is None:
            # A visitor. 200 rather than 401: the page asks this on every load, and the
            # answer "not signed in" is not an error.
            return {
                "authenticated": False,
                "password_min_length": accounts.MIN_PASSWORD_LENGTH,
                "reviewer_name_limits": [accounts.REVIEWER_NAME_MIN, accounts.REVIEWER_NAME_MAX],
            }
        return {
            "authenticated": True,
            "username": signed.account.username,
            "reviewer_name": signed.session.reviewer_name,
            "password_change_required": signed.session.password_change_only,
            "expires_at": signed.session.expires_at.isoformat(),
            "csrf_token": csrf_token(signed.token),
            "reviewer_name_limits": [accounts.REVIEWER_NAME_MIN, accounts.REVIEWER_NAME_MAX],
            "password_min_length": accounts.MIN_PASSWORD_LENGTH,
        }

    @app.put("/api/me/reviewer-name")
    async def reviewer_name(request: Request) -> Response:
        signed = signed_in(request)
        payload = await _json(request)
        name = str(payload.get("name") or "")

        def store() -> tuple[list[str], bool, str]:
            with transaction() as db:
                found = accounts.resolve_session(db, signed.token)
                if found is None:
                    return (["Your login has ended. Log in again"], False, "")
                first_time = accounts.name_is_new_from_address(
                    db, ip=found[0].ip, reviewer_name=name.strip()
                )
                problems = accounts.set_reviewer_name(db, found[0], found[1], name)
                return (problems, first_time and not problems, found[1].username)

        problems, first_time, username = await run_in_threadpool(store)
        if problems:
            return _error(422, "reviewer_name_rejected", problems[0])
        # Who is at the keyboard is only known once a name is typed, and that is after
        # the login alert has already gone out.
        if first_time and alert is not None:
            alert(
                f"🪪 Dashboard visitor name · {clean_for_alert(name.strip())} · address "
                f"{clean_for_alert(signed.session.ip or 'unknown')} · account "
                f"{clean_for_alert(username)} · {datetime.now(KST):%Y-%m-%d %H:%M} KST"
            )
        return JSONResponse({"reviewer_name": name.strip()})

    # --- Reviews ----------------------------------------------------------------------

    @app.get("/api/reviews")
    def list_reviews(request: Request) -> dict[str, Any]:
        with transaction() as db:
            rows = reviews.all_reviews(db)
        if getattr(request.state, "signed", None) is not None:
            return rows
        # A visitor sees what was decided, not who decided it, their notes or the drafts.
        return {
            report_id: {"report_id": report_id, "status": row["status"], "outcome": row["outcome"]}
            for report_id, row in rows.items()
        }

    def require_report(report_id: str) -> AnalysisReport:
        report = load_report(report_id)
        if report is None:
            raise HTTPException(status_code=404, detail="report not found")
        return report

    @app.get("/api/reports/{report_id}/review")
    def get_review(report_id: str) -> dict[str, Any]:
        with transaction() as db:
            review = reviews.get_review(db, report_id)
            return {
                "review": reviews.review_json(review) if review else None,
                "events": [
                    reviews.review_event_json(e) for e in reviews.review_events(db, report_id)
                ],
                "drafts": [_draft_summary(d) for d in reviews.drafts_for(db, report_id)],
            }

    @app.put("/api/reports/{report_id}/review")
    async def put_review(report_id: str, request: Request) -> Response:
        signed = signed_in(request)
        actor = signed.actor(request)
        payload = await _json(request)
        await run_in_threadpool(require_report, report_id)

        def save() -> Response:
            with transaction() as db:
                review = reviews.save_review(
                    db,
                    report_id,
                    status=str(payload.get("status") or ""),
                    outcome=payload.get("outcome") or None,
                    note=payload.get("note"),
                    expected_version=payload.get("version"),
                    actor=actor,
                )
                return JSONResponse(reviews.review_json(review))

        return await run_in_threadpool(_guarded, save)

    # --- Drafts -----------------------------------------------------------------------

    reporter = submission_reporter()

    def confirmed_on(db: Session, report_id: str) -> date:
        review = reviews.get_review(db, report_id)
        if review is None or review.outcome != reviews.CONFIRMED:
            raise reviews.ReviewRefused(
                "not_confirmed", "only a report reviewed as confirmed malicious gets a draft"
            )
        stamp = review.updated_at
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=accounts.utc_now().tzinfo)
        return stamp.astimezone(KST).date()

    def target_of(report: AnalysisReport, value: str) -> SubmissionTarget:
        try:
            target = SubmissionTarget(value)
        except ValueError:
            raise reviews.ReviewRefused("invalid_target", f"unknown target {value!r}") from None
        if target not in targets_for(report):
            raise reviews.ReviewRefused(
                "invalid_target", f"{value} is not a destination for this ecosystem"
            )
        return target

    def template(report: AnalysisReport, draft: ReportDraft) -> str:
        return build_submission_body(
            report,
            SubmissionTarget(draft.target),
            public_summary=draft.public_summary,
            confirmed_on=draft.confirmed_on,
            reporter=reporter,
        )

    def draft_view(db: Session, report: AnalysisReport, draft: ReportDraft) -> dict[str, Any]:
        target = SubmissionTarget(draft.target)
        locked = locked_lines(report, target, confirmed_on=draft.confirmed_on, reporter=reporter)
        try:
            original = template(report, draft)
        except SubmissionDraftError:
            original = None
        comparable = original is not None and reviews.sha256_text(original) == draft.template_sha256
        marks = (
            [
                {"line": mark.line, "text": mark.text, "mark": mark.mark}
                for mark in line_marks(original, draft.body, locked=locked)
            ]
            if comparable and original is not None
            else None
        )
        return {
            "draft": reviews.draft_json(draft),
            "template": original if comparable else None,
            "marks": marks,
            "locked": list(locked),
            "open_url": submission_page_url(report, target),
            "events": [reviews.draft_event_json(e) for e in reviews.draft_events(db, draft.id)],
        }

    def seed(
        db: Session, report: AnalysisReport, target: SubmissionTarget, summary: str
    ) -> reviews.DraftSeed:
        problems = check_public_summary(summary)
        if problems:
            raise _TextRejected("summary_rejected", problems)
        report_id = str(report.report_id)
        day = confirmed_on(db, report_id)
        body = build_submission_body(
            report, target, public_summary=summary, confirmed_on=day, reporter=reporter
        )
        package = report.artifact.package
        return reviews.DraftSeed(
            report_id=report_id,
            target=target.value,
            public_summary=summary,
            body=body,
            confirmed_on=day,
            ecosystem=package.ecosystem.value,
            package_name=package.name,
            package_version=package.version or "",
            sha256=report.artifact.sha256 or "",
            observations=observation_lines(report),
        )

    def draft_in(db: Session, report_id: str, draft_id: str) -> ReportDraft:
        try:
            key = UUID(draft_id)
        except ValueError:
            raise HTTPException(status_code=404, detail="draft not found") from None
        draft = reviews.get_draft(db, key)
        if draft is None or draft.report_id != report_id:
            raise HTTPException(status_code=404, detail="draft not found")
        return draft

    @app.post("/api/reports/{report_id}/drafts")
    async def create_draft(report_id: str, request: Request) -> Response:
        signed = signed_in(request)
        actor = signed.actor(request)
        payload = await _json(request)
        report = await run_in_threadpool(require_report, report_id)

        def create() -> Response:
            with transaction() as db:
                target = target_of(report, str(payload.get("target") or ""))
                summary = str(payload.get("public_summary") or "").replace("\r\n", "\n")
                if not summary.strip():
                    # The draft comes ready: a first summary from the cited observations,
                    # which the reviewer then edits. No language model writes it.
                    summary = automatic_summary(report)
                draft, created = reviews.create_draft(
                    db, seed(db, report, target, summary), actor=actor
                )
                return JSONResponse(
                    draft_view(db, report, draft), status_code=201 if created else 200
                )

        return await run_in_threadpool(_guarded, create)

    @app.get("/api/reports/{report_id}/drafts/{draft_id}")
    def get_draft(report_id: str, draft_id: str) -> dict[str, Any]:
        report = require_report(report_id)
        with transaction() as db:
            return draft_view(db, report, draft_in(db, report_id, draft_id))

    @app.put("/api/reports/{report_id}/drafts/{draft_id}")
    async def save_draft(report_id: str, draft_id: str, request: Request) -> Response:
        signed = signed_in(request)
        actor = signed.actor(request)
        payload = await _json(request)
        report = await run_in_threadpool(require_report, report_id)

        def save() -> Response:
            with transaction() as db:
                draft = draft_in(db, report_id, draft_id)
                target = SubmissionTarget(draft.target)
                body = str(payload.get("body") or "").replace("\r\n", "\n")
                summary = str(payload.get("public_summary") or "").replace("\r\n", "\n")
                problems = check_public_summary(summary)
                if problems:
                    raise _TextRejected("summary_rejected", problems)
                problems = check_draft_body(
                    report, target, body, confirmed_on=draft.confirmed_on, reporter=reporter
                )
                if problems:
                    raise _TextRejected("body_rejected", problems)
                new_template = build_submission_body(
                    report,
                    target,
                    public_summary=summary,
                    confirmed_on=draft.confirmed_on,
                    reporter=reporter,
                )
                version = payload.get("version")
                saved = reviews.save_draft(
                    db,
                    draft.id,
                    body=body,
                    public_summary=summary,
                    template_body=new_template,
                    edit_reason=payload.get("edit_reason"),
                    expected_version=int(version) if isinstance(version, int) else -1,
                    actor=actor,
                )
                return JSONResponse(draft_view(db, report, saved))

        return await run_in_threadpool(_guarded, save)

    @app.post("/api/reports/{report_id}/drafts/{draft_id}/revert")
    async def revert_draft(report_id: str, draft_id: str, request: Request) -> Response:
        signed = signed_in(request)
        actor = signed.actor(request)
        payload = await _json(request)
        report = await run_in_threadpool(require_report, report_id)

        def revert() -> Response:
            with transaction() as db:
                draft = draft_in(db, report_id, draft_id)
                version = payload.get("version")
                reverted = reviews.revert_draft(
                    db,
                    draft.id,
                    template_body=template(report, draft),
                    expected_version=int(version) if isinstance(version, int) else -1,
                    actor=actor,
                )
                return JSONResponse(draft_view(db, report, reverted))

        return await run_in_threadpool(_guarded, revert)

    @app.post("/api/reports/{report_id}/drafts/{draft_id}/submit")
    async def submit_draft(report_id: str, draft_id: str, request: Request) -> Response:
        signed = signed_in(request)
        actor = signed.actor(request)
        payload = await _json(request)
        report = await run_in_threadpool(require_report, report_id)

        def submit() -> Response:
            with transaction() as db:
                draft = draft_in(db, report_id, draft_id)
                target = SubmissionTarget(draft.target)
                problems = check_draft_body(
                    report, target, draft.body, confirmed_on=draft.confirmed_on, reporter=reporter
                )
                if problems:
                    raise _TextRejected("body_rejected", problems)
                if target is SubmissionTarget.OPENSSF:
                    openssf_document_from_body(
                        report,
                        draft.body,
                        reporter=reporter,
                        confirmed_on=draft.confirmed_on,
                    )
                submitted = reviews.submit_draft(
                    db,
                    draft.id,
                    body_sha256=str(payload.get("body_sha256") or ""),
                    external_ref=payload.get("external_ref"),
                    actor=actor,
                )
                return JSONResponse(draft_view(db, report, submitted))

        return await run_in_threadpool(_guarded, submit)

    @app.post("/api/reports/{report_id}/drafts/{draft_id}/follow-up")
    async def follow_up(report_id: str, draft_id: str, request: Request) -> Response:
        signed = signed_in(request)
        actor = signed.actor(request)
        report = await run_in_threadpool(require_report, report_id)

        def create() -> Response:
            with transaction() as db:
                original = draft_in(db, report_id, draft_id)
                target = SubmissionTarget(original.target)
                draft = reviews.follow_up_draft(
                    db,
                    original.id,
                    seed=seed(db, report, target, original.public_summary),
                    actor=actor,
                )
                return JSONResponse(draft_view(db, report, draft), status_code=201)

        return await run_in_threadpool(_guarded, create)

    @app.get("/api/reports/{report_id}/drafts/{draft_id}/download")
    def download_draft(report_id: str, draft_id: str) -> Response:
        report = require_report(report_id)
        with transaction() as db:
            draft = draft_in(db, report_id, draft_id)
            stem = f"hyena-{draft.target}-{draft.package_name}-{draft.package_version}"
            stem = "".join(char if char.isalnum() or char in "-_." else "_" for char in stem)
            if draft.target == SubmissionTarget.OPENSSF.value:
                try:
                    document = openssf_document_from_body(
                        report,
                        draft.body,
                        reporter=reporter,
                        confirmed_on=draft.confirmed_on,
                    )
                except SubmissionDraftError as error:
                    raise HTTPException(status_code=422, detail=str(error)) from None
                return Response(
                    json.dumps(document, ensure_ascii=False, indent=2) + "\n",
                    media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="{stem}.json"'},
                )
            return Response(
                draft.body,
                media_type="text/plain; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{stem}.txt"'},
            )


class _TextRejected(Exception):
    def __init__(self, code: str, problems: list[TextProblem]) -> None:
        super().__init__(code)
        self.code = code
        self.problems = problems


def _guarded(action: Callable[[], Response]) -> Response:
    """Map refusals from the review store and the templates to answers a screen can show."""

    try:
        return action()
    except reviews.VersionConflict as conflict:
        return _error(
            409,
            "conflict",
            "Someone else saved first. Refresh the page and check",
            current=conflict.current_json,
        )
    except reviews.ReviewRefused as refused:
        status = (
            404
            if refused.code == "not_found"
            else 409
            if refused.code
            in {
                "not_confirmed",
                "submitted",
                "blocked",
                "not_submitted",
                "open_draft_exists",
                "draft",
            }
            else 422
        )
        return _error(status, refused.code, str(refused))
    except _TextRejected as rejected:
        first = rejected.problems[0]
        where = f"Line {first.line}: " if first.line else ""
        return _error(
            422,
            rejected.code,
            f"{where}{first.reason}",
            problems=_problem_json(rejected.problems),
        )
    except SubmissionDraftError as error:
        return _error(422, "not_reportable", str(error))


def _noindex(response: Response) -> Response:
    # The page is public, but it names packages; it is not for search engines.
    response.headers.setdefault("X-Robots-Tag", "noindex, nofollow")
    return response


def _draft_summary(draft: ReportDraft) -> dict[str, Any]:
    return {
        "id": str(draft.id),
        "target": draft.target,
        "state": draft.state,
        "updated_by": draft.updated_by,
        "updated_at": draft.updated_at.isoformat(),
        "submitted_at": draft.submitted_at.isoformat() if draft.submitted_at else None,
        "follows_draft_id": str(draft.follows_draft_id) if draft.follows_draft_id else None,
    }


async def _json(request: Request) -> dict[str, Any]:
    try:
        value = await request.json()
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="request body must be JSON") from None
    if not isinstance(value, dict):
        raise HTTPException(status_code=400, detail="request body must be a JSON object")
    return value
