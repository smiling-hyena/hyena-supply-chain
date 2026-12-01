"""Administrator login, reviews, submission drafts and the public list, over HTTP.

Every request goes through the whole ASGI stack -- middleware, routes, the database --
with a small client here, because fastapi's TestClient needs ``httpx`` and this host
does not have it.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import pytest
from hyena_contracts import AnalysisReport
from hyena_contracts.io import dump_model
from hyena_dashboard_api import admin
from hyena_dashboard_api import app as dashboard
from hyena_pipeline import admin_accounts, reviews
from hyena_pipeline.db import session_factory
from hyena_pipeline.models import Base
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from tests.reporter.test_submission import EXCERPT, RATIONALE, _report

HOST = "dashboard.example"
ORIGIN = f"https://{HOST}"
PASSWORD = "a long shared passphrase for the team"
CHEAP = 2**4


class Client:
    """Just enough of a browser: one cookie jar, JSON in and out, same-origin by default."""

    def __init__(self, app: Any, address: str = "203.0.113.7") -> None:
        self.app = app
        self.address = address
        self.cookies: dict[str, str] = {}
        self.csrf: str | None = None

    def request(
        self,
        method: str,
        path: str,
        payload: Any = None,
        *,
        headers: dict[str, str] | None = None,
        query: dict[str, str] | None = None,
        csrf: bool = True,
    ) -> tuple[int, dict[str, str], Any]:
        body = json.dumps(payload).encode() if payload is not None else b""
        sent = {"host": HOST, "origin": ORIGIN, "content-type": "application/json"}
        if self.cookies:
            sent["cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        if csrf and self.csrf and method not in {"GET", "HEAD"}:
            sent["x-csrf-token"] = self.csrf
        sent.update(headers or {})
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method,
            "scheme": "https",
            "path": path,
            "raw_path": path.encode(),
            "query_string": urlencode(query or {}).encode(),
            "root_path": "",
            "headers": [(k.encode(), v.encode()) for k, v in sent.items() if v is not None],
            "client": (self.address, 50000),
            "server": (HOST, 443),
        }
        status: list[int] = []
        response_headers: dict[str, str] = {}
        cookies: list[str] = []
        chunks: list[bytes] = []
        delivered = False

        async def receive() -> dict[str, Any]:
            nonlocal delivered
            if delivered:
                await asyncio.sleep(3600)
            delivered = True
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                status.append(message["status"])
                for key, value in message.get("headers", []):
                    name = key.decode().lower()
                    if name == "set-cookie":
                        cookies.append(value.decode())
                    response_headers[name] = value.decode()
            elif message["type"] == "http.response.body":
                chunks.append(message.get("body", b""))

        asyncio.run(self.app(scope, receive, send))
        for cookie in cookies:
            name, _, rest = cookie.partition("=")
            value = rest.split(";", 1)[0]
            if (
                "max-age=0" in cookie.lower()
                or "expires=thu, 01 jan 1970" in cookie.lower()
                or not value.strip('"')
            ):
                self.cookies.pop(name, None)
            else:
                self.cookies[name] = value
        raw = b"".join(chunks)
        try:
            parsed: Any = json.loads(raw) if raw else None
        except ValueError:
            parsed = raw.decode("utf-8", "replace")
        return status[0], response_headers, parsed


@pytest.fixture
def database(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> sessionmaker[Session]:
    url = f"sqlite:///{(tmp_path / 'hyena.sqlite').as_posix()}"
    engine = create_engine(url)
    Base.metadata.create_all(engine)
    monkeypatch.setenv("DATABASE_URL", url)
    return session_factory(engine)


@pytest.fixture
def report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AnalysisReport:
    directory = tmp_path / "reports"
    directory.mkdir()
    monkeypatch.setenv("HYENA_REPORTS_DIR", str(directory))
    value = _report(name="@synthetic/runtime-utils", version="1.1.11")
    dump_model(directory / "report.json", value)
    return value


@pytest.fixture
def alerts(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> list[str]:
    sent: list[str] = []
    webhook = tmp_path / "ops-webhook"
    webhook.write_text("https://discord.com/api/webhooks/synthetic", encoding="utf-8")
    monkeypatch.setenv(admin.ALERT_WEBHOOK_FILE_VARIABLE, str(webhook))
    monkeypatch.setattr(admin, "_post_alert", lambda _path, content: sent.append(content))
    return sent


@pytest.fixture
def app(
    database: sessionmaker[Session],
    report: AnalysisReport,
    alerts: list[str],
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[Any]:
    monkeypatch.setenv(admin.LOGIN_MODE_VARIABLE, "accounts")
    monkeypatch.setenv(admin.SCRYPT_COST_VARIABLE, str(CHEAP))
    monkeypatch.delenv(dashboard.DASHBOARD_ANONYMOUS_VARIABLE, raising=False)
    monkeypatch.delenv(dashboard.DASHBOARD_PASSWORD_VARIABLE, raising=False)
    monkeypatch.setenv(admin.REPORTER_CONTACT_VARIABLE, "security@example.org")
    with database() as session, session.begin():
        account, _ = admin_accounts.create_account(
            session, "hyena-admin", password=PASSWORD, cost=CHEAP
        )
        # The shared password is already set; the temporary-password path has its own test.
        account.must_change_password = False
    yield dashboard.create_app()


def _signed_in(app: Any, name: str | None = "Lee Reviewer", address: str = "203.0.113.7") -> Client:
    client = Client(app, address)
    status, _, body = client.request(
        "POST", "/api/auth/login", {"username": "hyena-admin", "password": PASSWORD}
    )
    assert status == 200, body
    client.csrf = body["csrf_token"]
    assert not body["password_change_required"]
    if name:
        status, _, body = client.request("PUT", "/api/me/reviewer-name", {"name": name})
        assert status == 200, body
    return client


def _confirm(client: Client, report_id: str, version: int | None = None) -> dict[str, Any]:
    status, _, body = client.request(
        "PUT",
        f"/api/reports/{report_id}/review",
        {
            "status": "completed",
            "outcome": "confirmed_malicious",
            "note": "private note",
            "version": version,
        },
    )
    assert status == 200, body
    return body


def test_the_command_line_records_the_same_review_the_screen_does(database) -> None:
    """Many `malicious` reports can turn out to be false positives.

    Entering that many decisions one screen at a time is how they stay unentered, and an
    unentered decision is one the counts keep calling a finding.
    """

    from hyena_dashboard_api import admin_cli

    code = admin_cli.main(
        [
            "review",
            "--reviewer",
            "Reviewer",
            "--outcome",
            "false_positive",
            "--note",
            "An installer that downloads its own release binary",
            "report-a",
            "report-b",
        ]
    )

    assert code == 0
    with database() as session:
        for report_id in ("report-a", "report-b"):
            record = reviews.get_review(session, report_id)
            assert record is not None
            assert (record.status, record.outcome) == ("completed", "false_positive")
            assert record.reviewer_name == "Reviewer"
            assert record.version == 1
        # A second decision on the same report is an update, not a refusal.
        again = ["review", "--reviewer", "Reviewer", "--outcome", "confirmed_malicious", "report-a"]
        assert admin_cli.main(again) == 0
    with database() as session:
        record = reviews.get_review(session, "report-a")
        assert record is not None
        assert record.outcome == "confirmed_malicious"
        assert record.version == 2


def test_the_command_line_refuses_an_outcome_it_does_not_know(database, capsys) -> None:
    from hyena_dashboard_api import admin_cli

    with pytest.raises(SystemExit):
        admin_cli.main(
            ["review", "--reviewer", "Reviewer", "--outcome", "probably_fine", "report-a"]
        )


def test_the_page_is_open_and_offers_a_login_popup_but_no_sign_up(app) -> None:
    visitor = Client(app)
    status, headers, page = visitor.request("GET", "/")
    assert status == 200 and "noindex" in headers["x-robots-tag"]
    assert "admin.js" in page
    popup = (Path(dashboard.DASHBOARD_ASSETS) / "admin.js").read_text(encoding="utf-8")
    assert "Sign-up is not supported" in popup and "signup" not in popup.lower()
    assert visitor.request("GET", "/api/reports/summary")[0] == 200


def test_a_temporary_password_opens_only_the_password_change(app, database) -> None:
    with database() as session, session.begin():
        admin_accounts.reset_password(session, "hyena-admin", password=PASSWORD, cost=CHEAP)
    client = Client(app)
    status, _, body = client.request(
        "POST", "/api/auth/login", {"username": "hyena-admin", "password": PASSWORD}
    )
    assert status == 200 and body["password_change_required"]
    cookie = client.cookies[admin.SESSION_COOKIE]
    assert cookie and len(cookie) > 30
    client.csrf = body["csrf_token"]

    # Managing waits for the new password; reading is open to anyone anyway.
    assert client.request("PUT", "/api/me/reviewer-name", {"name": "Lee Reviewer"})[0] == 403
    # The page itself stays open while the password is being changed.
    assert client.request("GET", "/")[0] == 200
    status, _, body = client.request(
        "POST", "/api/auth/password", {"current": PASSWORD, "new": "short"}
    )
    assert status == 422 and "16 characters" in body["message"]
    status, _, _ = client.request(
        "POST", "/api/auth/password", {"current": PASSWORD, "new": PASSWORD + " changed"}
    )
    assert status == 200
    assert client.request("GET", "/api/reports/summary")[0] == 200


def test_the_session_cookie_is_host_only_secure_and_not_readable_by_scripts(app) -> None:
    client = Client(app)
    captured: list[str] = []
    original = client.app

    async def spy(scope, receive, send):
        async def wrapped(message):
            if message["type"] == "http.response.start":
                captured.extend(v.decode() for k, v in message["headers"] if k == b"set-cookie")
            await send(message)

        await original(scope, receive, wrapped)

    client.app = spy
    client.request("POST", "/api/auth/login", {"username": "hyena-admin", "password": PASSWORD})
    [cookie] = captured
    lowered = cookie.lower()
    assert cookie.startswith(admin.SESSION_COOKIE + "=")
    assert "secure" in lowered and "httponly" in lowered and "samesite=strict" in lowered
    assert "path=/" in lowered and "domain=" not in lowered


def test_wrong_and_unknown_logins_answer_alike_and_five_failures_lock(app) -> None:
    client = Client(app)
    unknown = client.request(
        "POST", "/api/auth/login", {"username": "nobody", "password": PASSWORD}
    )
    wrong = client.request(
        "POST", "/api/auth/login", {"username": "hyena-admin", "password": "wrong but long enough"}
    )
    assert unknown[0] == wrong[0] == 401 and unknown[2]["message"] == wrong[2]["message"]
    for _ in range(3):
        client.request(
            "POST",
            "/api/auth/login",
            {"username": "hyena-admin", "password": "wrong but long enough"},
        )
    status, _, body = client.request(
        "POST", "/api/auth/login", {"username": "hyena-admin", "password": "wrong but long enough"}
    )
    assert status == 429 and body["error"] == "locked"
    status, _, body = client.request(
        "POST", "/api/auth/login", {"username": "hyena-admin", "password": PASSWORD}
    )
    assert status == 429


def test_one_address_gets_twenty_attempts_in_ten_minutes(app) -> None:
    client = Client(app, address="198.51.100.200")
    answers = [
        client.request("POST", "/api/auth/login", {"username": f"nobody{i}", "password": "x"})[0]
        for i in range(21)
    ]
    assert answers[:20] == [401] * 20 and answers[20] == 429


def test_writes_need_the_request_token_the_same_origin_and_a_reviewer_name(app, report) -> None:
    client = _signed_in(app, name=None)
    path = f"/api/reports/{report.report_id}/review"
    payload = {"status": "in_progress", "outcome": None, "note": None, "version": None}

    status, _, body = client.request("PUT", path, payload, csrf=False)
    assert status == 403 and body["error"] == "csrf"
    status, _, body = client.request(
        "PUT", path, payload, headers={"origin": "https://evil.example"}
    )
    assert status == 403 and body["error"] == "cross_origin"
    status, _, body = client.request("PUT", path, payload, headers={"sec-fetch-site": "cross-site"})
    assert status == 403
    assert client.request("PUT", path, payload)[0] == 428

    assert client.request("PUT", "/api/me/reviewer-name", {"name": "x"})[0] == 422
    assert client.request("PUT", "/api/me/reviewer-name", {"name": "Lee Reviewer"})[0] == 200
    status, _, body = client.request("PUT", path, payload)
    assert status == 200 and body["reviewer_name"] == "Lee Reviewer" and body["version"] == 1
    status, _, me = client.request("GET", "/api/me")
    assert me["reviewer_name"] == "Lee Reviewer" and me["username"] == "hyena-admin"


def test_two_people_on_the_shared_account_are_recorded_by_their_names(app, report) -> None:
    lee = _signed_in(app, "Lee Reviewer")
    kim = _signed_in(app, "Kim Reviewer", address="198.51.100.3")
    first = _confirm(lee, str(report.report_id))
    status, _, body = kim.request(
        "PUT",
        f"/api/reports/{report.report_id}/review",
        {
            "status": "completed",
            "outcome": "false_positive",
            "note": None,
            "version": first["version"],
        },
    )
    assert status == 200 and body["reviewer_name"] == "Kim Reviewer"
    status, _, body = lee.request(
        "PUT",
        f"/api/reports/{report.report_id}/review",
        {
            "status": "completed",
            "outcome": "confirmed_malicious",
            "note": None,
            "version": first["version"],
        },
    )
    assert status == 409 and body["current"]["reviewer_name"] == "Kim Reviewer"

    status, _, history = lee.request("GET", f"/api/reports/{report.report_id}/review")
    assert [event["reviewer_name"] for event in history["events"]] == [
        "Kim Reviewer",
        "Lee Reviewer",
    ]
    assert all(event["session_id"] and event["ip"] for event in history["events"])


def test_a_login_from_a_new_address_is_reported_once(app, alerts) -> None:
    _signed_in(app, address="203.0.113.7")
    _signed_in(app, address="203.0.113.7")
    _signed_in(app, address="198.51.100.9")
    logins = [alert for alert in alerts if alert.startswith("🔑")]
    assert len(logins) == 2
    assert "203.0.113.7" in logins[0] and "198.51.100.9" in logins[1]
    assert PASSWORD not in " ".join(alerts)


def test_a_login_alert_says_which_account_and_who(app, alerts) -> None:
    """The account is shared, so the address alone does not say who arrived."""

    _signed_in(app, name="Lee Reviewer", address="203.0.113.7")
    [login] = [alert for alert in alerts if alert.startswith("🔑")]
    assert "account hyena-admin" in login
    # The name is typed after the login, so the login line itself cannot carry it.
    assert "reviewer name not set" in login


def test_a_name_never_seen_from_an_address_is_reported(app, alerts) -> None:
    _signed_in(app, name="Lee Reviewer", address="203.0.113.7")
    [named] = [alert for alert in alerts if alert.startswith("🪪")]
    assert "Lee Reviewer" in named
    assert "203.0.113.7" in named
    assert "account hyena-admin" in named


def test_the_same_name_from_the_same_address_is_reported_once(app, alerts) -> None:
    _signed_in(app, name="Lee Reviewer", address="203.0.113.7")
    _signed_in(app, name="Lee Reviewer", address="203.0.113.7")
    _signed_in(app, name="Lee Reviewer", address="198.51.100.9")
    _signed_in(app, name="Kim Reviewer", address="203.0.113.7")

    named = [alert for alert in alerts if alert.startswith("🪪")]
    assert len(named) == 3
    assert "198.51.100.9" in named[1]
    assert "Kim Reviewer" in named[2]


def test_a_name_cannot_carry_a_mention_or_a_second_line_into_the_channel(app, alerts) -> None:
    """A reviewer name is written by a person; the channel must read it as one line."""

    _signed_in(app, name="@everyone `x`", address="203.0.113.7")
    [named] = [alert for alert in alerts if alert.startswith("🪪")]
    assert "@everyone" not in named and "`" not in named
    assert len(named.splitlines()) == 1


def test_logout_ends_the_session(app) -> None:
    client = _signed_in(app)
    assert client.request("POST", "/api/auth/logout")[0] == 200
    status, _, me = client.request("GET", "/api/me")
    assert status == 200 and me["authenticated"] is False
    assert client.request("GET", "/api/reviews")[2] == {}


def test_a_draft_comes_ready_with_an_automatic_summary(app, report) -> None:
    client = _signed_in(app)
    report_id = str(report.report_id)
    _confirm(client, report_id)
    status, _, view = client.request("POST", f"/api/reports/{report_id}/drafts", {"target": "npm"})
    assert status == 201, view
    draft = view["draft"]
    assert draft["public_summary"].startswith("Version 1.1.11 of this package ")
    assert "Version 1.1.11 of this package" in draft["body"]
    assert RATIONALE not in draft["body"] and EXCERPT not in draft["body"]
    # Asking again reopens the same draft rather than making another.
    again = client.request("POST", f"/api/reports/{report_id}/drafts", {"target": "npm"})
    assert again[0] == 200 and again[2]["draft"]["id"] == draft["id"]


def test_a_draft_needs_a_confirmed_review(app, report) -> None:
    client = _signed_in(app)
    status, _, body = client.request(
        "POST",
        f"/api/reports/{report.report_id}/drafts",
        {"target": "npm", "public_summary": "A synthetic summary of what was observed."},
    )
    assert status == 409 and body["error"] == "not_confirmed"


def test_the_draft_flow_from_template_to_submission(app, report) -> None:
    client = _signed_in(app)
    report_id = str(report.report_id)
    _confirm(client, report_id)
    base = f"/api/reports/{report_id}/drafts"

    status, _, body = client.request(
        "POST", base, {"target": "pypi", "public_summary": "Summary text."}
    )
    assert status == 422 and body["error"] == "invalid_target"
    token = "ghp_" + "A1b2C3d4E5" * 3 + "F6g7H8"
    status, _, body = client.request(
        "POST", base, {"target": "npm", "public_summary": f"Leaked {token}"}
    )
    assert status == 422 and body["error"] == "summary_rejected"

    status, _, view = client.request(
        "POST",
        base,
        {"target": "npm", "public_summary": "The loader decodes and runs a hidden payload."},
    )
    assert status == 201, view
    draft = view["draft"]
    assert draft["state"] == "draft" and draft["updated_by"] == "Lee Reviewer"
    assert "Version: 1.1.11" in view["locked"]
    assert RATIONALE not in draft["body"] and EXCERPT not in draft["body"]
    assert "private note" not in draft["body"]
    assert view["open_url"].startswith("https://www.npmjs.com/package/")
    path = f"{base}/{draft['id']}"

    tampered = draft["body"].replace("Version: 1.1.11", "Version: 9.9.9")
    token = "ghp_" + "A1b2C3d4E5" * 3 + "F6g7H8"
    status, _, body = client.request(
        "PUT",
        path,
        {"body": tampered, "public_summary": draft["public_summary"], "version": draft["version"]},
    )
    assert status == 422 and body["problems"][0]["expected"] == "Version: 1.1.11"

    token = "ghp_" + "A1b2C3d4E5" * 3 + "F6g7H8"
    status, _, body = client.request(
        "PUT",
        path,
        {
            "body": draft["body"] + f"\nLeaked {token}\n",
            "public_summary": draft["public_summary"],
            "version": draft["version"],
        },
    )
    assert status == 422 and body["error"] == "body_rejected"

    edited = draft["body"] + "\nThe decoded payload was not executed outside the sandbox."
    status, _, view = client.request(
        "PUT",
        path,
        {
            "body": edited,
            "public_summary": draft["public_summary"],
            "edit_reason": "context",
            "version": draft["version"],
        },
    )
    assert status == 200, view
    assert any(mark["mark"] == "added" for mark in view["marks"])
    assert view["template"] is not None
    saved = view["draft"]

    status, _, body = client.request(
        "PUT",
        path,
        {"body": edited, "public_summary": saved["public_summary"], "version": draft["version"]},
    )
    assert status == 409 and body["error"] == "conflict"

    status, headers, text = client.request("GET", f"{path}/download")
    assert status == 200 and "attachment" in headers["content-disposition"] and "sandbox" in text

    assert client.request("POST", f"{path}/submit", {"body_sha256": "0" * 64})[0] == 409
    status, _, view = client.request(
        "POST", f"{path}/submit", {"body_sha256": saved["body_sha256"], "external_ref": "ticket 1"}
    )
    assert status == 200 and view["draft"]["state"] == "submitted"
    assert view["draft"]["submitted_by"] == "Lee Reviewer"

    status, _, body = client.request(
        "PUT",
        path,
        {
            "body": edited,
            "public_summary": saved["public_summary"],
            "version": view["draft"]["version"],
        },
    )
    assert status == 409 and body["error"] == "submitted"

    status, _, follow = client.request("POST", f"{path}/follow-up")
    assert status == 201 and follow["draft"]["follows_draft_id"] == draft["id"]
    assert follow["draft"]["body"] == edited


def test_an_openssf_draft_downloads_as_a_valid_osv_document(app, report) -> None:
    client = _signed_in(app)
    report_id = str(report.report_id)
    _confirm(client, report_id)
    status, _, view = client.request(
        "POST",
        f"/api/reports/{report_id}/drafts",
        {"target": "openssf", "public_summary": "The loader decodes and runs a hidden payload."},
    )
    assert status == 201
    status, _, document = client.request(
        "GET", f"/api/reports/{report_id}/drafts/{view['draft']['id']}/download"
    )
    assert status == 200 and document["details"] == view["draft"]["body"]
    assert document["affected"][0]["package"]["ecosystem"] == "npm"


def test_a_draft_is_blocked_when_the_review_turns_false_positive(app, report) -> None:
    client = _signed_in(app)
    report_id = str(report.report_id)
    review = _confirm(client, report_id)
    status, _, view = client.request(
        "POST",
        f"/api/reports/{report_id}/drafts",
        {"target": "npm", "public_summary": "Summary text here."},
    )
    client.request(
        "PUT",
        f"/api/reports/{report_id}/review",
        {
            "status": "completed",
            "outcome": "false_positive",
            "note": None,
            "version": review["version"],
        },
    )
    path = f"/api/reports/{report_id}/drafts/{view['draft']['id']}"
    status, _, current = client.request("GET", path)
    assert current["draft"]["state"] == "blocked"
    status, _, _ = client.request(
        "POST", f"{path}/submit", {"body_sha256": current["draft"]["body_sha256"]}
    )
    assert status == 409


def test_a_visitor_reads_every_report_but_manages_nothing(app, report) -> None:
    reviewer = _signed_in(app)
    report_id = str(report.report_id)
    _confirm(reviewer, report_id)
    _, _, view = reviewer.request("POST", f"/api/reports/{report_id}/drafts", {"target": "npm"})
    draft_path = f"/api/reports/{report_id}/drafts/{view['draft']['id']}"

    visitor = Client(app, address="192.0.2.20")
    for path in (
        "/",
        "/assets/app.js",
        "/assets/admin.js",
        "/api/reports",
        "/api/reports/summary",
        f"/api/reports/{report_id}",
        f"/api/reports/{report_id}/dast-context",
    ):
        assert visitor.request("GET", path)[0] == 200, path
    status, _, me = visitor.request("GET", "/api/me")
    assert status == 200 and me["authenticated"] is False and "csrf_token" not in me
    # The decision is visible; who made it, their note and the drafts are not.
    status, _, decided = visitor.request("GET", "/api/reviews")
    assert status == 200
    assert decided == {
        report_id: {"report_id": report_id, "status": "completed", "outcome": "confirmed_malicious"}
    }
    # History, drafts and downloads are management.
    for path in (f"/api/reports/{report_id}/review", draft_path, f"{draft_path}/download"):
        assert visitor.request("GET", path)[0] == 401, path
    for path in ("/legacy", "/docs", "/openapi.json"):
        assert visitor.request("GET", path)[0] == 303, path
    payload = {"status": "in_progress", "outcome": None, "note": None, "version": None}
    assert visitor.request("PUT", f"/api/reports/{report_id}/review", payload)[0] == 401
    assert visitor.request("POST", f"/api/reports/{report_id}/drafts", {"target": "npm"})[0] == 401
    assert visitor.request("POST", f"{draft_path}/submit", {"body_sha256": "0"})[0] == 401
    # There is no login page; an old bookmark opens the popup on the dashboard.
    status, headers, _ = visitor.request("GET", "/login")
    assert status == 303 and headers["location"] == "/#login"


def test_the_web_font_is_kept_rather_than_downloaded_on_every_visit(app) -> None:
    visitor = Client(app, address="192.0.2.30")
    status, headers, _ = visitor.request("GET", "/assets/fonts/PretendardVariable.woff2")
    assert status == 200 and "immutable" in headers["cache-control"]
    assert visitor.request("GET", "/assets/app.js")[1]["cache-control"] == "no-cache"


def test_the_client_address_counts_back_past_trusted_proxies(monkeypatch) -> None:
    from starlette.requests import Request

    def request(forwarded: str) -> Request:
        return Request(
            {
                "type": "http",
                "headers": [(b"x-forwarded-for", forwarded.encode())],
                "client": ("10.20.30.16", 1),
            }
        )

    assert admin.client_address(request("1.2.3.4, 203.0.113.7, 169.254.1.1")) == "10.20.30.16"
    monkeypatch.setenv(admin.TRUSTED_PROXIES_VARIABLE, "2")
    # The first entry is whatever the client sent; the last two were added by the relays.
    assert admin.client_address(request("1.2.3.4, 203.0.113.7, 169.254.1.1")) == "203.0.113.7"
    assert admin.client_address(request("203.0.113.7")) == "10.20.30.16"


def test_dashboard_queries_are_public_bounded_and_apply_saved_reviews(app, report, monkeypatch):
    # The screen queries do not read private notes or all submission drafts.
    def forbidden(*args, **kwargs):
        raise AssertionError("dashboard query read private bulk reviews")

    monkeypatch.setattr(reviews, "all_reviews", forbidden)
    visitor = Client(app)
    reviewer = _signed_in(app)
    report_id = str(report.report_id)
    _confirm(reviewer, report_id)
    for route in ("overview", "reports", "packages", f"reports/{report_id}/context"):
        status, headers, body = visitor.request(
            "GET", f"/api/dashboard/{route}", query={"period": "all"}
        )
        assert status == 200
        assert body["scope"]["counted"]["malicious"] == 1
        text = json.dumps(body)
        assert "private note" not in text and "reviewer_name" not in text
        assert "drafts" not in text and "csrf_token" not in text
        assert headers["cache-control"] == "private, no-cache"
        assert headers["etag"].startswith("W/")
    # An already-cached response must change as soon as a review is committed.
    _, before, _ = visitor.request("GET", "/api/dashboard/overview", query={"period": "all"})
    status, _, body = reviewer.request(
        "PUT",
        f"/api/reports/{report_id}/review",
        {"status": "completed", "outcome": "false_positive", "note": None, "version": 1},
    )
    assert status == 200
    status, after, body = visitor.request("GET", "/api/dashboard/overview", query={"period": "all"})
    assert after["etag"] != before["etag"]  # The validator follows the saved reviews.
    assert body["stats"]["counted"]["malicious"] == 0
    assert body["stats"]["counted"]["benign"] == 1
    assert visitor.request("GET", "/api/dashboard/reports", query={"limit": "101"})[0] == 422
    assert visitor.request("POST", "/api/dashboard/reports")[0] == 401
