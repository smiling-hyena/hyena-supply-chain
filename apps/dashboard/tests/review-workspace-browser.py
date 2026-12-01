# /// script
# dependencies = ["playwright"]
# ///
# pyright: reportMissingImports=false
"""Exercise the review workspace with synthetic reports and intercepted writes."""

from __future__ import annotations

import copy
import os
import shutil
from urllib.parse import parse_qs, urlparse

from hyena_dashboard_api.queries import QueryIndex
from playwright.sync_api import expect, sync_playwright

BASE = os.environ.get("HYENA_PREVIEW_URL", "http://127.0.0.1:8766")


def main() -> None:
    rows = [
        {
            "report_id": f"work-{i}",
            "name": f"@fixture/review-{i}",
            "ecosystem": "npm",
            "version": "1.0.0",
            "created_at": f"2026-09-{29 - i:02}T00:00:00Z",
            "final_label": label,
            "raw_label": label,
            "review_status": "completed" if i == 4 else "pending",
            "review_outcome": "false_positive" if i == 4 else None,
            "final_reason": "Synthetic test verdict reason",
            "risk_score": 0.95 if label == "malicious" else 0.6,
            "review_priority": "high",
        }
        for i, label in enumerate(
            ["malicious", "malicious", "suspicious", "inconclusive", "malicious"]
        )
    ]
    state = {"authenticated": True, "failure": None}
    records: dict[str, dict] = {}
    writes: list[dict] = []
    requests: list[dict] = []
    errors: list[str] = []

    def full_report(row: dict) -> dict:
        verdict = {
            "label": row["final_label"],
            "risk_score": row["risk_score"],
            "confidence": 0.8,
            "rationale": "Synthetic test verdict reason",
            "evidence_signal_ids": ["fixture-signal"],
        }
        return {
            "report_id": row["report_id"],
            "created_at": row["created_at"],
            "artifact": {"package": {k: row[k] for k in ("name", "version", "ecosystem")}},
            "raw_llm_verdict": verdict,
            "final_verdict": verdict,
            "human_review_status": row["review_status"],
            "human_review_outcome": row["review_outcome"],
            "sast_signals": {
                "outcome": "succeeded",
                "signals": [
                    {
                        "signal_id": "fixture-signal",
                        "signal_type": "reads-env-vars",
                        "severity": "low",
                        "confidence": 0.3,
                        "payload": {"rule_id": "reads-env-vars"},
                        "evidence": [
                            {
                                "location": "index.js",
                                "line_start": 1,
                                "excerpt": "const mode = process.env.NODE_ENV;",
                            }
                        ],
                    }
                ],
            },
            "dast_signals": {"outcome": "skipped", "signals": []},
            "limitations": [],
            "errors": {},
            "adjudication_records": [],
        }

    def handler(route) -> None:
        request = route.request
        path = urlparse(request.url).path
        query = {k: v[0] for k, v in parse_qs(urlparse(request.url).query).items()}
        if path == "/api/me":
            route.fulfill(
                json={
                    "authenticated": state["authenticated"],
                    "reviewer_name": "Test reviewer",
                    "csrf_token": "test-csrf",
                }
            )
        elif path == "/api/dashboard/reports":
            requests.append(query)
            route.fulfill(json=QueryIndex(copy.deepcopy(rows)).query("reports", query, {}, 1, 10))
        elif path.endswith("/context") and path.startswith("/api/dashboard/reports/"):
            row = next(r for r in rows if r["report_id"] == path.split("/")[-2])
            route.fulfill(json={"report": row, "items": []})
        elif path.endswith("/review"):
            report_id = path.split("/")[-2]
            if request.method == "PUT":
                payload = request.post_data_json
                assert request.headers["x-csrf-token"] == "test-csrf"
                writes.append({"id": report_id, **payload})
                if state["failure"]:
                    route.fulfill(status=state["failure"], json={"message": "Test save error"})
                    return
                record = {
                    **payload,
                    "version": (payload["version"] or 0) + 1,
                    "reviewer_name": "Test reviewer",
                    "updated_at": "2026-09-30T01:00:00Z",
                }
                records[report_id] = record
                row = next(r for r in rows if r["report_id"] == report_id)
                row.update(review_status=record["status"], review_outcome=record["outcome"])
                route.fulfill(json={"review": record})
            else:
                route.fulfill(json={"review": records.get(report_id), "events": [], "drafts": []})
        elif "/sast-rules/" in path or path.endswith("/dast-context"):
            route.fulfill(json={"status": "unavailable"})
        elif path.startswith("/api/reports/"):
            row = next(r for r in rows if r["report_id"] == path.split("/")[-1])
            route.fulfill(json=full_report(row))
        else:
            route.fulfill(status=404, json={"detail": "not found"})

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, executable_path=shutil.which("google-chrome"))
        page = browser.new_page(viewport={"width": 1440, "height": 1100})
        page.on("pageerror", lambda err: errors.append(str(err)))
        page.route("**/api/**", handler)
        page.goto(f"{BASE}/#/review")
        expect(page.locator(".review-work-item")).to_have_count(2)
        expect(page.locator(".review-work-verdicts .active")).to_have_text("Malicious")
        expect(page.locator(".review-work-status .active")).to_have_text("Pending")
        note = page.locator("#review-work-note")
        expect(note).to_be_enabled()
        note.fill("First internal note")
        page.get_by_role("link", name="Static analysis", exact=True).click()
        expect(note).to_have_value("First internal note")
        page.locator("[data-signal-open]").first.click()
        expect(page.locator("#signal-dialog")).to_be_visible()
        assert "#/review?" in page.url
        page.keyboard.press("Escape")
        expect(page.locator("#signal-dialog")).not_to_be_visible()
        expect(note).to_have_value("First internal note")
        page.get_by_role("link", name="Dynamic analysis", exact=True).click()
        expect(page.locator(".review-work-tabs .active")).to_have_text("Dynamic analysis")
        page.get_by_role("link", name="Verdict details", exact=True).click()
        expect(page.locator(".review-work-evidence .analysis-heading h2")).to_have_text("Verdict")
        page.get_by_role("link", name="Verdict evidence", exact=True).click()
        expect(note).to_have_value("First internal note")
        page.locator(".review-work-item").nth(1).click()
        expect(page.locator(".review-work-detail-head h2")).to_have_text("@fixture/review-1")
        page.locator(".review-work-item").first.click()
        expect(note).to_have_value("First internal note")
        page.get_by_label("Confirm malicious", exact=True).check()
        page.get_by_role("button", name="Save and review next").click()
        expect(page.locator(".review-work-detail-head h2")).to_have_text("@fixture/review-1")
        expect(page.locator(".review-work-item")).to_have_count(1)
        assert records["work-0"]["outcome"] == "confirmed_malicious"
        assert records["work-0"]["note"] == "First internal note"
        expect(note).to_be_enabled()
        note.fill("Note to keep reviewing")
        page.get_by_role("button", name="Save as in review").click()
        expect(page.locator(".review-work-status .active")).to_have_text("In review")
        expect(note).to_be_enabled()
        assert records["work-1"]["outcome"] is None
        assert records["work-1"]["version"] == 1
        note.fill("Note to keep despite the conflict")
        page.get_by_label("False positive", exact=True).check()
        state["failure"] = 409
        records["work-1"].update(version=2, note="Another reviewer's note")
        page.get_by_role("button", name="Save and review next").click()
        expect(page.locator(".review-work-error")).to_contain_text("Another reviewer")
        expect(note).to_have_value("Note to keep despite the conflict")
        assert writes[-1]["version"] == 1
        state["failure"] = None
        page.get_by_role("button", name="Load latest record").click()
        expect(note).to_be_enabled()
        expect(page.locator(".review-work-saved-note")).to_contain_text("Another reviewer's note")
        expect(note).to_have_value("Note to keep despite the conflict")
        state["failure"] = 500
        page.get_by_role("button", name="Save and review next").click()
        expect(page.locator(".review-work-error")).to_contain_text("Test save error")
        expect(note).to_have_value("Note to keep despite the conflict")
        assert writes[-1]["version"] == 2
        state["failure"] = None
        page.get_by_role("button", name="Save and review next").click()
        expect(page.locator(".review-work-item")).to_have_count(0)
        page.get_by_role("link", name="Done", exact=True).click()
        expect(page.locator(".review-work-item")).to_have_count(3)
        expect(page.locator(".review-work-item").filter(has_text="review-1")).to_contain_text(
            "Benign"
        )
        page.get_by_role("link", name="Pending", exact=True).click()
        page.locator(".review-work-verdicts").get_by_role("link", name="suspicious").click()
        expect(page.locator(".review-work-item")).to_have_count(1)
        expect(page.locator(".review-work-detail-head h2")).to_have_text("@fixture/review-2")
        assert requests[-1]["analysis_verdict"] == "suspicious"
        assert "verdict" not in requests[-1]
        for width in (800, 390, 320):
            page.set_viewport_size({"width": width, "height": 950})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), width
        assert not errors, errors
        state["authenticated"] = False
        visitor = browser.new_page()
        visitor.route("**/api/**", handler)
        visitor.goto(f"{BASE}/#/review")
        expect(visitor.get_by_role("heading", name="Sign in to review")).to_be_visible()
        expect(visitor.locator(".review-workspace")).to_have_count(0)
        expect(visitor.locator('.sidebar a[href^="#/review"]')).to_have_count(0)
        browser.close()


if __name__ == "__main__":
    main()
