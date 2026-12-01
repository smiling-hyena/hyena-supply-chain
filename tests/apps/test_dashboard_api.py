from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest
from fastapi import HTTPException
from hyena_contracts.io import dump_model
from hyena_dashboard_api import app as dashboard
from hyena_llm import apply_verified_adjudication, decide_raw
from hyena_reporter import build_report
from starlette.requests import Request

from tests.llm.test_local import make_input


def _write_report(directory: Path, name: str) -> None:
    value, _ = make_input()
    raw = decide_raw(value)
    final = apply_verified_adjudication(value, raw)
    report = build_report(value, raw, final, stage_timings_seconds={"sast": 0.01})
    dump_model(directory / name, report)


def _request(headers: dict[str, str] | None = None) -> Request:
    """Minimal ASGI scope -- enough for a handler that only reads request headers.

    The dashboard API's own test path cannot use fastapi's TestClient: it needs
    ``httpx``, which is not installed on this development host.
    """

    encoded = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    return Request(
        {
            "type": "http",
            "method": "GET",
            "headers": encoded,
            "path": "/api/reports",
            "query_string": b"",
        }
    )


@pytest.fixture(autouse=True)
def local_viewer(monkeypatch: pytest.MonkeyPatch) -> None:
    """These tests are the machine that produced the reports.

    ``create_app`` refuses to build an unauthenticated viewer unless the caller says
    it is local, so the tests say so. The tests that are about the password set it
    themselves and are unaffected.
    """

    monkeypatch.setenv(dashboard.DASHBOARD_ANONYMOUS_VARIABLE, "1")


@pytest.fixture
def reports_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "reports"
    directory.mkdir()
    monkeypatch.setenv("HYENA_REPORTS_DIR", str(directory))
    return directory


def test_reports_endpoint_returns_one_page_not_the_directory(reports_dir: Path) -> None:
    _write_report(reports_dir, "one.json")
    app = dashboard.create_app()
    handler = _endpoint(app, "/api/reports")

    response = handler(_request())

    payload = json.loads(response.body)
    assert payload["total"] == 1
    assert payload["offset"] == 0
    assert payload["limit"] == dashboard.DEFAULT_PAGE_SIZE
    assert len(payload["items"]) == 1
    assert payload["items"][0]["sast_signals"]["signals"], (
        "signals must survive -- the detail view needs them"
    )
    assert response.headers["etag"]


def test_a_page_is_capped_rather_than_widened_on_request(reports_dir: Path) -> None:
    """A caller asking for everything gets a page, not the directory.

    Returning every report in full is held in memory as well as sent. A default alone
    would not prevent that, because the client that breaks it is the one passing its
    own limit.
    """

    for index in range(3):
        _write_report(reports_dir, f"{index}.json")
    app = dashboard.create_app()
    handler = _endpoint(app, "/api/reports")

    payload = json.loads(handler(_request(), limit=dashboard.MAX_PAGE_SIZE + 500).body)

    assert payload["limit"] == dashboard.MAX_PAGE_SIZE
    assert payload["total"] == 3


def test_pages_partition_the_directory_newest_first(reports_dir: Path) -> None:
    for index in range(3):
        _write_report(reports_dir, f"{index}.json")
    app = dashboard.create_app()
    handler = _endpoint(app, "/api/reports")
    summary_handler = _endpoint(app, "/api/reports/summary")

    order = [row["report_id"] for row in json.loads(summary_handler(_request()).body)]
    first = json.loads(handler(_request(), limit=2, offset=0).body)
    second = json.loads(handler(_request(), limit=2, offset=2).body)

    assert [item["report_id"] for item in first["items"]] == order[:2]
    assert [item["report_id"] for item in second["items"]] == order[2:]
    assert second["total"] == 3


def test_two_pages_of_one_directory_do_not_share_a_validator(reports_dir: Path) -> None:
    """An ETag identifies what was sent, and different pages are different bodies."""

    for index in range(3):
        _write_report(reports_dir, f"{index}.json")
    app = dashboard.create_app()
    handler = _endpoint(app, "/api/reports")

    first = handler(_request(), limit=2, offset=0).headers["etag"]
    second = handler(_request(), limit=2, offset=2).headers["etag"]

    assert first != second


def test_a_page_reads_only_the_reports_it_returns(
    reports_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """What one request costs must not grow with the directory.

    This is the property the old endpoint did not have: it parsed and serialized
    every report in the directory, so a pod with a fixed memory limit had a report
    count it could not survive.
    """

    for index in range(5):
        _write_report(reports_dir, f"{index}.json")
    app = dashboard.create_app()
    handler = _endpoint(app, "/api/reports")
    handler(_request())  # warm the summary cache

    loads: list[Path] = []
    original = dashboard._load_report

    def counting_load(path: Path) -> object:
        loads.append(path)
        return original(path)

    monkeypatch.setattr(dashboard, "_load_report", counting_load)
    handler(_request(), limit=2)

    assert len(loads) == 2


def test_unchanged_directory_answers_304_without_a_body(reports_dir: Path) -> None:
    # The dashboard polls this endpoint every five seconds. Nothing changed means
    # nothing is sent.
    _write_report(reports_dir, "one.json")
    app = dashboard.create_app()
    handler = _endpoint(app, "/api/reports")
    etag = handler(_request()).headers["etag"]

    response = handler(_request({"if-none-match": etag}))

    assert response.status_code == 304
    assert not response.body


def test_a_new_report_changes_the_etag(reports_dir: Path) -> None:
    _write_report(reports_dir, "one.json")
    app = dashboard.create_app()
    handler = _endpoint(app, "/api/reports")
    first = handler(_request()).headers["etag"]

    _write_report(reports_dir, "two.json")
    second = handler(_request())

    assert second.headers["etag"] != first
    assert json.loads(second.body)["total"] == 2


def test_summaries_are_parsed_once_per_directory_change(
    reports_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_report(reports_dir, "one.json")
    app = dashboard.create_app()
    handler = _endpoint(app, "/api/reports/summary")
    handler(_request())

    loads: list[Path] = []
    original = dashboard._load_report

    def counting_load(path: Path) -> object:
        loads.append(path)
        return original(path)

    monkeypatch.setattr(dashboard, "_load_report", counting_load)
    handler(_request())
    handler(_request())

    assert loads == [], "an unchanged directory must not be re-read"


def test_unreadable_report_is_skipped_not_fatal(reports_dir: Path) -> None:
    _write_report(reports_dir, "one.json")
    (reports_dir / "broken.json").write_text("{not json", encoding="utf-8")
    app = dashboard.create_app()

    payload = json.loads(_endpoint(app, "/api/reports")(_request()).body)

    assert payload["total"] == 1
    assert len(payload["items"]) == 1


def test_missing_reports_directory_is_an_empty_page(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HYENA_REPORTS_DIR", str(tmp_path / "absent"))
    app = dashboard.create_app()

    response = _endpoint(app, "/api/reports")(_request())

    assert json.loads(response.body)["items"] == []
    assert json.loads(response.body)["total"] == 0


def test_one_report_is_served_on_its_own(reports_dir: Path) -> None:
    _write_report(reports_dir, "one.json")
    app = dashboard.create_app()
    listed = json.loads(_endpoint(app, "/api/reports/summary")(_request()).body)[0]

    report = _endpoint(app, "/api/reports/{report_id}")(listed["report_id"])

    assert report["report_id"] == listed["report_id"]
    assert report["sast_signals"]["signals"]


def test_an_unknown_report_id_is_not_found(reports_dir: Path) -> None:
    _write_report(reports_dir, "one.json")
    app = dashboard.create_app()

    with pytest.raises(HTTPException) as raised:
        _endpoint(app, "/api/reports/{report_id}")("00000000-0000-0000-0000-000000000000")

    assert raised.value.status_code == 404


def _endpoint(app: object, path: str):
    for route in app.routes:  # type: ignore[attr-defined]
        if getattr(route, "path", None) == path:
            return route.endpoint
    raise AssertionError(f"route {path} not registered")


def test_the_summary_endpoint_lists_reports_without_their_findings(reports_dir: Path) -> None:
    """A list view needs one line per report, not every finding in every report.

    This is what the dashboard's aggregation pages read, so it carries the numbers
    they used to compute by downloading every finding: risk, confidence, and the
    per-severity SAST counts.
    """

    _write_report(reports_dir, "one.json")
    app = dashboard.create_app()
    summary_handler = _endpoint(app, "/api/reports/summary")
    full_handler = _endpoint(app, "/api/reports")

    summary = json.loads(summary_handler(_request()).body)
    full = json.loads(full_handler(_request()).body)["items"]

    assert len(summary) == len(full) == 1
    row = summary[0]
    assert row["report_id"] == full[0]["report_id"]
    assert set(row) == {
        "report_id",
        "created_at",
        "ecosystem",
        "name",
        "version",
        "filename",
        "sha256",
        "collected_at",
        "published_at",
        "verdict_at",
        "is_live_collection",
        "review_status",
        "review_outcome",
        "raw_label",
        "raw_risk_score",
        "raw_confidence",
        "final_label",
        "risk_score",
        "confidence",
        "final_reason",
        "evidence_basis",
        "review_priority",
        "review_score",
        "sast_outcome",
        "sast_signal_count",
        "sast_finding_count",
        "sast_severity_counts",
        "sast_verdict_hint",
        "dast_outcome",
        "dast_error",
        "dast_finding_count",
        "dast_profile",
        "limitations",
        "error_stages",
        "total_processing_seconds",
    }
    # The point of the endpoint: the findings are counted, not carried.
    signals = full[0]["sast_signals"]["signals"]
    assert row["sast_signal_count"] == len(signals)
    assert sum(row["sast_severity_counts"].values()) == len(signals)
    assert len(summary_handler(_request()).body) < len(full_handler(_request()).body)


@pytest.mark.parametrize(
    ("rationale", "expected"),
    [
        (
            "Verified semantic rule R1: The sandbox saw it. Model rationale: Long story. More.",
            "Verified semantic rule R1: The sandbox saw it.",
        ),
        ("First sentence. Second sentence.", "First sentence."),
        ("No full stop at all", "No full stop at all"),
        ("   ", None),
    ],
)
def test_summary_reason_is_one_line(rationale: str, expected: str | None) -> None:
    """A list row carries the rule's sentence, or the model's first one -- not all of it."""

    assert dashboard._short_reason(rationale) == expected


def test_summary_carries_the_profile_and_a_bounded_limitation_list(reports_dir: Path) -> None:
    _write_report(reports_dir, "one.json")
    app = dashboard.create_app()
    (row,) = json.loads(_endpoint(app, "/api/reports/summary")(_request()).body)
    (full,) = json.loads(_endpoint(app, "/api/reports")(_request()).body)["items"]

    producer = full["dast_signals"]["producer"]
    assert row["dast_profile"].startswith(f"{producer['name']} {producer['version']}")
    assert row["limitations"] == full["limitations"][: dashboard.SUMMARY_LIMITATION_MAX_COUNT]
    assert row["error_stages"] == sorted(full["errors"])


def test_summary_limitations_are_capped() -> None:
    assert dashboard._capped("y" * 50, 300) == "y" * 50
    capped = dashboard._capped("y" * 1000, dashboard.SUMMARY_LIMITATION_MAX_CHARS)
    assert len(capped) == dashboard.SUMMARY_LIMITATION_MAX_CHARS and capped.endswith("…")


def test_summary_reason_is_capped() -> None:
    reason = dashboard._short_reason("x" * 1000)
    assert reason is not None
    assert len(reason) == dashboard.SUMMARY_REASON_MAX_CHARS
    assert reason.endswith("…")


def test_summary_severity_counts_match_the_signals_they_stand_for(reports_dir: Path) -> None:
    """The dashboard draws four numbers from this instead of every finding.

    An unrecognised severity is counted as ``low``, which is the bucketing the
    dashboard applied when it did this itself, so the numbers do not move.
    """

    _write_report(reports_dir, "one.json")
    app = dashboard.create_app()
    row = json.loads(_endpoint(app, "/api/reports/summary")(_request()).body)[0]
    signals = json.loads(_endpoint(app, "/api/reports")(_request()).body)["items"][0][
        "sast_signals"
    ]["signals"]

    expected = dict.fromkeys(dashboard.SAST_SEVERITY_BUCKETS, 0)
    for signal in signals:
        severity = str(signal.get("severity") or "").lower()
        expected[severity if severity in expected else "low"] += 1

    assert row["sast_severity_counts"] == expected


def test_the_summary_endpoint_has_its_own_etag(reports_dir: Path) -> None:
    _write_report(reports_dir, "one.json")
    app = dashboard.create_app()
    handler = _endpoint(app, "/api/reports/summary")

    first = handler(_request())
    etag = first.headers["etag"]
    unchanged = handler(_request({"if-none-match": etag}))

    assert unchanged.status_code == 304
    assert not unchanged.body

    _write_report(reports_dir, "two.json")
    assert handler(_request()).headers["etag"] != etag


def test_a_password_is_required_before_the_reports_leave_this_machine(monkeypatch, tmp_path):
    """Binding outward without a password stops rather than starts.

    Reports carry evidence excerpts -- attacker code, hardcoded addresses, the
    sandbox's own canary credential string. Serving that to the network is a
    decision, not something an operator should reach by forgetting a flag, so the
    runner refuses the combination instead of trusting the network to be friendly.
    """

    from hyena_dashboard_api import cli

    for variable in (
        dashboard.DASHBOARD_PASSWORD_VARIABLE,
        dashboard.DASHBOARD_PASSWORD_FILE_VARIABLE,
        dashboard.DASHBOARD_USER_VARIABLE,
    ):
        monkeypatch.delenv(variable, raising=False)

    started: list[str] = []
    monkeypatch.setattr(cli.uvicorn, "run", lambda *a, **k: started.append(k.get("host", "")))

    monkeypatch.setattr("sys.argv", ["hyena-dashboard-api", "--host", "0.0.0.0"])
    with pytest.raises(SystemExit) as refused:
        cli.main()
    assert refused.value.code == 2
    assert started == []

    # Loopback needs no password: it cannot be reached from anywhere else.
    monkeypatch.setattr("sys.argv", ["hyena-dashboard-api", "--host", "127.0.0.1"])
    cli.main()
    assert started == ["127.0.0.1"]

    # With a password the outward bind is allowed.
    password_file = tmp_path / "dashboard-password.txt"
    password_file.write_text("s3cret-for-the-team\n", encoding="utf-8")
    monkeypatch.setenv(dashboard.DASHBOARD_PASSWORD_FILE_VARIABLE, str(password_file))
    monkeypatch.setattr("sys.argv", ["hyena-dashboard-api", "--host", "0.0.0.0"])
    cli.main()
    assert started == ["127.0.0.1", "0.0.0.0"]


@pytest.mark.parametrize(
    "header,expected",
    [
        (None, False),
        ("", False),
        ("Bearer s3cret-for-the-team", False),
        ("Basic " + base64.b64encode(b"hyena:s3cret-for-the-team").decode(), True),
        ("Basic " + base64.b64encode(b"hyena:wrong").decode(), False),
        ("Basic " + base64.b64encode(b"wrong:s3cret-for-the-team").decode(), False),
        ("Basic " + base64.b64encode(b"no-colon").decode(), False),
        ("Basic not-base64!!", False),
    ],
)
def test_only_the_configured_credentials_are_accepted(header, expected):
    assert dashboard._authorized(header, "hyena", "s3cret-for-the-team") is expected


def test_the_password_is_read_from_a_file_by_preference(monkeypatch, tmp_path):
    """A password on a command line or in shell history is a password that leaks."""

    password_file = tmp_path / "dashboard-password.txt"
    password_file.write_text("  from-the-file\n", encoding="utf-8")
    monkeypatch.setenv(dashboard.DASHBOARD_PASSWORD_FILE_VARIABLE, str(password_file))
    monkeypatch.setenv(dashboard.DASHBOARD_PASSWORD_VARIABLE, "from-the-environment")
    monkeypatch.delenv(dashboard.DASHBOARD_USER_VARIABLE, raising=False)

    assert dashboard.configured_credentials() == ("hyena", "from-the-file")

    monkeypatch.delenv(dashboard.DASHBOARD_PASSWORD_FILE_VARIABLE)
    assert dashboard.configured_credentials() == ("hyena", "from-the-environment")

    monkeypatch.delenv(dashboard.DASHBOARD_PASSWORD_VARIABLE)
    assert dashboard.configured_credentials() is None


def test_the_password_guards_every_route_not_only_the_api(monkeypatch):
    """A viewer that authenticates only the API still hands the page to anyone.

    The middleware is registered on the application rather than on individual
    routes, so the page, the logo and the report endpoints are all covered.
    """

    monkeypatch.delenv(dashboard.DASHBOARD_PASSWORD_FILE_VARIABLE, raising=False)
    monkeypatch.setenv(dashboard.DASHBOARD_PASSWORD_VARIABLE, "s3cret-for-the-team")
    guarded = dashboard.create_app()
    assert any(
        getattr(middleware.cls, "__name__", "") == "BaseHTTPMiddleware"
        for middleware in guarded.user_middleware
    )

    # The default local workflow must not start demanding credentials.
    monkeypatch.delenv(dashboard.DASHBOARD_PASSWORD_VARIABLE)
    assert not any(
        getattr(middleware.cls, "__name__", "") == "BaseHTTPMiddleware"
        for middleware in dashboard.create_app().user_middleware
    )


def test_an_unauthenticated_viewer_has_to_be_asked_for(monkeypatch: pytest.MonkeyPatch) -> None:
    """The runner checks the bind address, but the runner is not the only way to start.

    A container command or a process manager can call the factory directly, and then
    nothing has looked at where the app is listening. Without a password the factory
    refuses unless the caller states that this is a local viewer.
    """

    for variable in (
        dashboard.DASHBOARD_PASSWORD_VARIABLE,
        dashboard.DASHBOARD_PASSWORD_FILE_VARIABLE,
        dashboard.DASHBOARD_ANONYMOUS_VARIABLE,
    ):
        monkeypatch.delenv(variable, raising=False)

    with pytest.raises(dashboard.DashboardConfigurationError, match="password"):
        dashboard.create_app()

    monkeypatch.setenv(dashboard.DASHBOARD_ANONYMOUS_VARIABLE, "1")
    dashboard.create_app()


def test_a_password_alone_is_enough_to_start(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv(dashboard.DASHBOARD_ANONYMOUS_VARIABLE, raising=False)
    password_file = tmp_path / "dashboard-password.txt"
    password_file.write_text("s3cret-for-the-team\n", encoding="utf-8")
    monkeypatch.setenv(dashboard.DASHBOARD_PASSWORD_FILE_VARIABLE, str(password_file))

    dashboard.create_app()


def _get(app, path: str, headers: dict[str, str] | None = None) -> tuple[int, bytes]:
    status, _, body = _get_with_headers(app, path, headers)
    return status, body


def _get_with_headers(
    app, path: str, headers: dict[str, str] | None = None
) -> tuple[int, dict[str, str], bytes]:
    """One GET through the whole ASGI stack -- middleware, routes and mounts."""

    import asyncio

    encoded = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": encoded,
        "client": ("127.0.0.1", 50000),
        "server": ("127.0.0.1", 8000),
    }
    status: list[int] = []
    response_headers: dict[str, str] = {}
    body: list[bytes] = []

    async def receive() -> dict:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict) -> None:
        if message["type"] == "http.response.start":
            status.append(message["status"])
            for key, value in message.get("headers", []):
                response_headers[key.decode().lower()] = value.decode()
        elif message["type"] == "http.response.body":
            body.append(message.get("body", b""))

    asyncio.run(app(scope, receive, send))
    return status[0], response_headers, b"".join(body)


def test_the_screen_scripts_are_revalidated_not_reused_blindly() -> None:
    # A browser that reused an old adapter against a new API showed stale screens.
    app = dashboard.create_app()

    status, headers, _ = _get_with_headers(app, "/assets/api.js")
    assert status == 200
    assert headers["cache-control"] == "no-cache"
    # Unchanged files still cost nothing: the ETag answers with a bodiless 304.
    status, headers, body = _get_with_headers(
        app, "/assets/api.js", {"If-None-Match": headers["etag"]}
    )
    assert status == 304 and body == b""
    assert headers["cache-control"] == "no-cache"


def test_the_review_screens_are_the_front_page_and_the_old_viewer_stays() -> None:
    app = dashboard.create_app()

    status, page = _get(app, "/")
    assert status == 200
    # The screens, reading the API through the adapter rather than a mock generator.
    assert b'src="assets/api.js?v=' in page
    assert b'href="assets/fonts/pretendardvariable-dynamic-subset.css?v=' in page
    status, legacy = _get(app, "/legacy")
    assert status == 200 and b"<html" in legacy.lower()
    status, script = _get(app, "/assets/api.js")
    assert status == 200 and b"api/dashboard/" in script
    assert b"api/reports/summary" not in script


def test_the_review_screen_assets_sit_behind_the_password(monkeypatch) -> None:
    monkeypatch.delenv(dashboard.DASHBOARD_PASSWORD_FILE_VARIABLE, raising=False)
    monkeypatch.setenv(dashboard.DASHBOARD_PASSWORD_VARIABLE, "s3cret-for-the-team")
    app = dashboard.create_app()
    credentials = base64.b64encode(b"hyena:s3cret-for-the-team").decode()

    for path in ("/", "/legacy", "/assets/app.js", "/assets/fonts/font-manifest.json"):
        assert _get(app, path)[0] == 401, path
    assert _get(app, "/assets/app.js", {"Authorization": f"Basic {credentials}"})[0] == 200


def test_the_screens_carry_no_generated_reports() -> None:
    # The redesign shipped a synthetic report generator. A reviewer must never be
    # shown a made-up report as if it were one of ours.
    assets = Path(dashboard.DASHBOARD_ASSETS)
    model = (assets / "model.js").read_text(encoding="utf-8")

    assert "const REPORTS=[];" in model
    assert "makeReport" not in model and "SPECS" not in model
    app = (assets / "app.js").read_text(encoding="utf-8")
    # The generator now lives in sample-data.js for the offline preview. The served screen must not
    # load it, and the preview-only controls must
    # stay behind the flag only that file sets.
    index = Path(dashboard.DASHBOARD_HTML).read_text(encoding="utf-8")
    assert "sample-data.js" not in index and "api.js" in index
    assert "preview" not in (assets / "api.js").read_text(encoding="utf-8")
    assert "preview:true" in (assets / "sample-data.js").read_text(encoding="utf-8")
    position = app.index('data-action="demo"')
    assert "window.HyenaData&&window.HyenaData.preview?" in app[max(0, position - 200) : position]
    assert "Sample data" not in app
    # Wording written for the mock that would now describe real results as fake.
    for leftover in ("Mock data", "Mock identifier hash", "Mock SHA-256", "smiling-hyena-mock-"):
        assert leftover not in app, leftover
    # The redesign's browser-only "change review state" demo was left out; its help text
    # must not promise it (the server has nowhere to record a review).
    assert "Saved in this browser only" not in app


def test_a_reviewed_false_positive_leaves_the_finding_counts() -> None:
    """A person who concluded "false positive" has answered the verdict.

    The analysis keeps saying what it said -- the report file is never rewritten -- but
    the screens stop counting it as a finding, so the overview counts no longer include
    false positives.
    """

    assets = Path(dashboard.DASHBOARD_ASSETS)
    model = (assets / "model.js").read_text(encoding="utf-8")
    app_js = (assets / "app.js").read_text(encoding="utf-8")

    # The rule itself: a completed review whose outcome is false_positive.
    rule = "reviewedFalsePositive=r=>r.review==='completed'"
    assert rule in model and "r.reviewOutcome==='false_positive'" in model
    # Counted separately from what the analysis decided, and the analysis counts stay.
    assert "verdicts,counted," in model and "falsePositives:falsePositives.length" in model
    # The trend chart and the verdict filter follow the same rule.
    assert "c[bucket(countedLabel(r))]++" in model
    assert "countedLabel(r)===f.verdict" in model
    # A false positive counts as benign; the false-positive set stays reachable.
    assert "reviewedFalsePositive(r)?'benign'" in model
    assert "f.verdict==='false_positive'?reviewedFalsePositive(r)" in model
    # Reviews reach every row, not only the report being opened.
    assert "window.HyenaAdmin.overlay(r)" in app_js
    assert "if(p.verdict==='false_positive'&&!isReviewer())delete p.verdict;" in app_js


def test_a_reviewed_confirmation_counts_as_a_finding() -> None:
    """The other direction of the same idea, and the one that was missing.

    A reviewer who confirms a report as malicious has answered the verdict too. A
    package confirmed by hand -- say an install-time beacon the
    rules had not yet learnt -- and the screens went on counting them as `suspicious`,
    which is the number a person reads when asking what this pipeline found.
    """

    assets = Path(dashboard.DASHBOARD_ASSETS)
    model = (assets / "model.js").read_text(encoding="utf-8")

    rule = "reviewedMalicious=r=>r.review==='completed'"
    assert rule in model and "r.reviewOutcome==='confirmed_malicious'" in model
    # The counted label is what the screens use: a confirmation reads as malicious.
    assert "reviewedMalicious(r)?'malicious'" in model
    # Recorded separately from the original model verdict.
    assert "promoted:promoted.length" in model
    # A confirmation that agrees with the analysis adds nothing to that number.
    assert "reviewedMalicious(r)&&r.final?.label!=='malicious'" in model


def _asgi_get(app, path: str, headers: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
    """One GET through the whole middleware stack, without an HTTP client."""

    import asyncio

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
        "client": ("127.0.0.1", 1),
        "server": ("127.0.0.1", 8000),
    }
    sent: list[dict[str, object]] = []

    async def receive() -> dict[str, object]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, object]) -> None:
        sent.append(message)

    asyncio.run(app(scope, receive, send))
    start = next(m for m in sent if m["type"] == "http.response.start")
    response_headers = {k.decode(): v.decode() for k, v in start["headers"]}  # type: ignore[union-attr]
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")  # type: ignore[misc]
    return int(start["status"]), response_headers, body  # type: ignore[arg-type]


def test_large_responses_are_compressed_for_the_relay(reports_dir: Path) -> None:
    """The relay caps buffered responses; a very large report opens only once gzipped."""

    import gzip

    for index in range(3):
        _write_report(reports_dir, f"{index}.json")
    app = dashboard.create_app()
    report_id = json.loads(_endpoint(app, "/api/reports/summary")(_request()).body)[0]["report_id"]

    status, headers, body = _asgi_get(app, f"/api/reports/{report_id}", {"accept-encoding": "gzip"})
    assert status == 200
    assert headers.get("content-encoding") == "gzip"
    assert json.loads(gzip.decompress(body))["report_id"] == report_id

    status, headers, body = _asgi_get(app, f"/api/reports/{report_id}", {})
    assert status == 200 and "content-encoding" not in headers
    assert json.loads(body)["report_id"] == report_id


# --- retention: compressed reports -------------------------------------------------------


def _compress(path: Path) -> Path:
    """What the retention pass does: gzip in place, keep the mtime, drop the plain file."""

    import gzip
    import os

    info = path.stat()
    target = path.with_name(path.name + ".gz")
    target.write_bytes(gzip.compress(path.read_bytes()))
    os.utime(target, ns=(info.st_atime_ns, info.st_mtime_ns))
    path.unlink()
    return target


def test_a_compressed_report_is_still_listed_and_opened(reports_dir: Path) -> None:
    _write_report(reports_dir, "old.json")
    _write_report(reports_dir, "new.json")
    report_id = json.loads((reports_dir / "old.json").read_text(encoding="utf-8"))["report_id"]
    _compress(reports_dir / "old.json")
    app = dashboard.create_app()

    listing = json.loads(_endpoint(app, "/api/reports")(_request()).body)
    summary = json.loads(_endpoint(app, "/api/reports/summary")(_request()).body)
    opened = _endpoint(app, "/api/reports/{report_id}")(report_id)

    assert listing["total"] == 2 and len(listing["items"]) == 2
    assert {row["report_id"] for row in summary} >= {report_id}
    assert opened["report_id"] == report_id


def test_a_report_restored_beside_its_compressed_copy_is_counted_once(reports_dir: Path) -> None:
    _write_report(reports_dir, "one.json")
    plain = (reports_dir / "one.json").read_bytes()
    _compress(reports_dir / "one.json")
    (reports_dir / "one.json").write_bytes(plain)

    listing = json.loads(_endpoint(dashboard.create_app(), "/api/reports")(_request()).body)

    assert listing["total"] == 1


def test_a_new_report_costs_one_parse_and_compression_costs_none(
    reports_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A month of reports cannot be re-read every time one more arrives."""

    for index in range(3):
        _write_report(reports_dir, f"{index}.json")
    app = dashboard.create_app()
    handler = _endpoint(app, "/api/reports/summary")
    handler(_request())

    reads: list[str] = []
    original = dashboard._load_report

    def counting(path: Path) -> object:
        reads.append(path.name)
        return original(path)

    monkeypatch.setattr(dashboard, "_load_report", counting)
    _write_report(reports_dir, "3.json")
    handler(_request())
    assert reads == ["3.json"]

    reads.clear()
    _compress(reports_dir / "0.json")
    rows = json.loads(handler(_request()).body)
    assert reads == []
    assert len(rows) == 4


def test_a_restart_reuses_the_summaries_it_wrote(
    reports_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HYENA_DASHBOARD_SUMMARY_CACHE", str(tmp_path / "summary-cache.json"))
    monkeypatch.setattr(dashboard, "SUMMARY_CACHE_WRITE_SECONDS", 0.0)
    for index in range(3):
        _write_report(reports_dir, f"{index}.json")
    _endpoint(dashboard.create_app(), "/api/reports/summary")(_request())
    assert (tmp_path / "summary-cache.json").exists()

    reads: list[str] = []
    original = dashboard._load_report

    def counting(path: Path) -> object:
        reads.append(path.name)
        return original(path)

    monkeypatch.setattr(dashboard, "_load_report", counting)
    _write_report(reports_dir, "3.json")
    rows = json.loads(_endpoint(dashboard.create_app(), "/api/reports/summary")(_request()).body)

    assert reads == ["3.json"]
    assert len(rows) == 4


def test_a_restart_reads_again_what_an_older_summary_shape_wrote(
    reports_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rows cached before a field was added or recomputed are not served."""

    cache = tmp_path / "summary-cache.json"
    monkeypatch.setenv("HYENA_DASHBOARD_SUMMARY_CACHE", str(cache))
    monkeypatch.setattr(dashboard, "SUMMARY_CACHE_WRITE_SECONDS", 0.0)
    for index in range(2):
        _write_report(reports_dir, f"{index}.json")
    _endpoint(dashboard.create_app(), "/api/reports/summary")(_request())
    stored = json.loads(cache.read_text(encoding="utf-8"))
    assert stored["row_version"] == dashboard.SUMMARY_ROW_VERSION

    # What an older release left behind: no row version, rows without review_priority.
    del stored["row_version"]
    for entry in stored["entries"].values():
        entry[3].pop("review_priority", None)
    cache.write_text(json.dumps(stored), encoding="utf-8")

    reads: list[str] = []
    original = dashboard._load_report

    def counting(path: Path) -> object:
        reads.append(path.name)
        return original(path)

    monkeypatch.setattr(dashboard, "_load_report", counting)
    rows = json.loads(_endpoint(dashboard.create_app(), "/api/reports/summary")(_request()).body)

    assert sorted(reads) == ["0.json", "1.json"]
    assert all("review_priority" in row for row in rows)


def test_a_large_directory_is_not_relisted_on_every_poll(
    reports_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(dashboard, "LARGE_DIRECTORY", 2)
    for index in range(2):
        _write_report(reports_dir, f"{index}.json")
    handler = _endpoint(dashboard.create_app(), "/api/reports")
    handler(_request())

    _write_report(reports_dir, "2.json")
    assert json.loads(handler(_request()).body)["total"] == 2

    monkeypatch.setattr(dashboard, "LARGE_DIRECTORY_REFRESH_SECONDS", 0.0)
    assert json.loads(handler(_request()).body)["total"] == 3


def test_a_reviewed_report_reads_as_what_the_review_concluded() -> None:
    """Counting followed the review, the badges did not.

    Packages confirmed malicious by review went into the malicious count, while every badge on the
    list still said Suspicious. The
    badge now shows the reviewed label and keeps the analysis label beside it.

    Refined the same day: the badge reads as a transition -- "Malicious → Benign (review complete)",
    "Suspicious → Malicious (review complete)" -- and only a reviewer sees that a Benign was a
    false positive.
    """

    assets = Path(dashboard.DASHBOARD_ASSETS)
    app_js = (assets / "app.js").read_text(encoding="utf-8")

    assert "const shownVerdict=r=>{const from=M.reviewedFrom(r),shown=M.countedLabel(r);" in app_js
    assert (
        '<span class="review-from">' in app_js
        and "Review done{2}" in app_js
        and "isReviewer()&&M.reviewedFalsePositive(r)" in app_js
    )
    # No list, preview or decision panel renders the analysis label on its own any more.
    assert "verdict(r.final.label,r.evidenceBasis)" not in app_js
    assert app_js.count("shownVerdict(r)") >= 4
    assert ".review-verdict-note" in (assets / "workspace.css").read_text(encoding="utf-8")


def test_reports_can_be_narrowed_to_a_risk_floor() -> None:
    """ "Risk 90 or higher" is a filter: known scores at or above the floor, nothing unrecorded."""

    assets = Path(dashboard.DASHBOARD_ASSETS)
    model = (assets / "model.js").read_text(encoding="utf-8")
    app_js = (assets / "app.js").read_text(encoding="utf-8")

    assert "90:$t('90 or higher')" in model
    assert "(riskFloor(f)===null||(knownScore(r.final?.risk)&&r.final.risk>=riskFloor(f)))" in model
    # Out-of-range or non-numeric values do not filter anything.
    assert "Number.isFinite(n)&&n>=0&&n<=100?n:null" in model
    assert "filterSelect('risk_min',$t('Risk'),maps.risk_min,$t('All risk levels'))" in app_js
    assert "risk_min:$t('Risk')" in app_js


def test_the_review_queue_opens_in_review_order() -> None:
    """Ordering only: labels stay, the queue shows what runs on its own first."""

    assets = Path(dashboard.DASHBOARD_ASSETS)
    model = (assets / "model.js").read_text(encoding="utf-8")
    app_js = (assets / "app.js").read_text(encoding="utf-8")
    api_js = (assets / "api.js").read_text(encoding="utf-8")

    assert "reviewPriority: row.review_priority ?? null" in api_js
    assert "const rank={high:0,low:2},pa=rank[a.reviewPriority]??1" in model
    assert "reviewPriority==='low'" in app_js and "Lowest priority" in app_js
    assert "p.sort=parts[0]==='review'?'priority':'newest'" in app_js
    assert "priority:$t('Review priority')" in app_js and "Priority review" in app_js


def test_the_screen_shows_additional_code_context_without_build_notices() -> None:
    """Spare the reviewer from having to reopen the original.

    Shows surrounding-code candidates (`hyena_sast.guards`) and does not show a guess at the build
    method.
    It does not assert that the surrounding lines actually limit the risk, and does not repeat what
    is already in the code window.
    """

    assets = Path(dashboard.DASHBOARD_ASSETS)
    api_js = (assets / "api.js").read_text(encoding="utf-8")
    app_js = (assets / "app.js").read_text(encoding="utf-8")
    css = (assets / "workspace.css").read_text(encoding="utf-8")

    assert "guard: text(payload.guard_context)" in api_js
    assert "bundler: text(payload.bundle.bundler)" in api_js
    assert "buildOutput: payload.build_output === true" in api_js
    assert "function signalContext(s)" in app_js
    assert "Code to check together" in app_js
    assert "Line that limits this signal" not in app_js
    assert "bundled and minified" not in app_js
    assert "bundler output" not in app_js
    assert "attribution is uncertain" not in app_js
    # A classification inferred from the path alone is not shown in the signal popup.
    assert "Classified as a build artifact based on the file path" not in app_js
    assert "No bundler traces were found in the file" not in app_js
    assert "notes=signalContext(s)" in app_js
    assert '<div class="signal-notes">${notes}</div>' in app_js
    assert ".signal-context{" in css


def test_overview_clock_fields_do_not_invent_legacy_times(reports_dir: Path) -> None:
    _write_report(reports_dir, "legacy.json")
    path = reports_dir / "legacy.json"
    raw = json.loads(path.read_text())
    raw.pop("created_at", None)
    raw["final_verdict"].pop("created_at", None)
    path.write_text(json.dumps(raw))
    row = json.loads(_endpoint(dashboard.create_app(), "/api/reports/summary")(_request()).body)[0]
    assert row["created_at"] is None
    assert row["verdict_at"] is None


@pytest.mark.parametrize(
    "source,expected",
    [("npm-seq-42", True), ("pypi-rss-new-fixture", True), ("offline-replay", False)],
)
def test_overview_latency_identifies_registry_collection(reports_dir: Path, source, expected):
    _write_report(reports_dir, "source.json")
    path = reports_dir / "source.json"
    raw = json.loads(path.read_text())
    raw["artifact"]["source_event_id"] = source
    path.write_text(json.dumps(raw))
    row = json.loads(_endpoint(dashboard.create_app(), "/api/reports/summary")(_request()).body)[0]
    assert row["is_live_collection"] is expected


def test_a_compatible_earlier_row_version_is_shown_while_the_index_rebuilds(
    reports_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A row-version bump re-reads every report. Rows of a version listed as compatible are
    served meanwhile (a long rebuild must not answer 503 throughout), never reused."""

    monkeypatch.setenv("HYENA_DASHBOARD_SUMMARY_CACHE", str(tmp_path / "summary.json"))
    _write_report(reports_dir, "one.json")
    fresh = dashboard._ReportCache()
    fresh.refresh(force=True)
    row = dict(fresh._summary_rows[0])
    entries = {"one.json": (*fresh._entries["one.json"][:3], {**row, "final_reason": "earlier"})}
    dashboard._ReportCache._write_summary_cache(reports_dir, entries)
    path = tmp_path / "summary.json"
    stored = json.loads(path.read_text(encoding="utf-8"))
    earlier = next(iter(dashboard.STALE_SERVABLE_ROW_VERSIONS))
    path.write_text(json.dumps({**stored, "row_version": earlier}), encoding="utf-8")

    assert dashboard._ReportCache._read_summary_cache(reports_dir) == {}
    restored = dashboard._ReportCache()
    assert restored.restore() is not None
    assert restored.stale
    assert restored._summary_rows[0]["final_reason"] == "earlier"

    restored.refresh(force=True)
    assert not restored.stale
    assert restored._summary_rows[0]["final_reason"] == row["final_reason"]


def test_an_incompatible_row_version_is_not_shown(
    reports_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HYENA_DASHBOARD_SUMMARY_CACHE", str(tmp_path / "summary.json"))
    _write_report(reports_dir, "one.json")
    fresh = dashboard._ReportCache()
    fresh.refresh(force=True)
    dashboard._ReportCache._write_summary_cache(reports_dir, fresh._entries)
    path = tmp_path / "summary.json"
    stored = json.loads(path.read_text(encoding="utf-8"))
    path.write_text(json.dumps({**stored, "row_version": "2000-01-01.unknown"}), encoding="utf-8")

    assert dashboard._ReportCache().restore() is None


def test_the_rebuilding_mark_is_a_header_only_wrapper() -> None:
    import asyncio

    sent: list[dict] = []

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    async def collect(message):
        sent.append(message)

    for stale, path, marked in (
        (True, "/api/x", True),
        (False, "/api/x", False),
        (True, "/", False),
    ):
        sent.clear()
        wrapper = dashboard._StaleIndexHeader(app, is_stale=lambda stale=stale: stale)
        asyncio.run(wrapper({"type": "http", "path": path}, None, collect))
        headers = dict(sent[0]["headers"])
        assert (headers.get(b"x-hyena-index") == b"rebuilding") is marked
        assert sent[1]["body"] == b"{}"


def test_the_page_shows_the_rebuilding_mark() -> None:
    """The header alone told nobody: the screens never read it."""

    root = Path(__file__).resolve().parents[2] / "apps" / "dashboard"
    api = (root / "assets" / "api.js").read_text(encoding="utf-8")
    page = (root / "index.html").read_text(encoding="utf-8")
    assert "get?.('X-Hyena-Index') === 'rebuilding'" in api
    assert "markIndexState(response);" in api
    assert 'id="index-status"' in page and 'role="status" hidden' in page


def test_priority_view_returns_only_saved_score_without_evidence_builder(
    reports_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_report(reports_dir, "priority.json")
    path = reports_dir / "priority.json"
    payload = json.loads(path.read_text())
    artifact = payload["artifact"]
    artifact["metadata_risk_score"] = 20
    artifact["priority_reasons"] = ["publisher_changed:+20"]
    artifact["metadata"]["collector_priority_details"] = {
        "schema_version": 1,
        "package_name": artifact["package"]["name"],
        "package_version": artifact["package"]["version"],
        "items": [
            {
                "rule": "publisher_changed",
                "name": "publisher",
                "before": "alice",
                "after": "bob",
                "previous_available": True,
            }
        ],
    }
    path.write_text(json.dumps(payload))
    app = dashboard.create_app()

    def forbidden(*args, **kwargs):
        raise AssertionError("priority tab invoked the large evidence builder")

    monkeypatch.setattr(dashboard.ReportDisplay, "prepare", forbidden)
    monkeypatch.setattr(dashboard.ReportDisplay, "read", forbidden)
    handler = _endpoint(app, "/api/reports/{report_id}/view/{part}")
    response = handler(payload["report_id"], "priority")
    result = json.loads(response.body)
    assert set(result) == {"artifact"}
    assert result["artifact"]["metadata_risk_score"] == 20
    assert result["artifact"]["metadata"] == artifact["metadata"]
    assert len(response.body) < 2048
