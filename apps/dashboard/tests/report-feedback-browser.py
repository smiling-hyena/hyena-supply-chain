# /// script
# dependencies = ["playwright"]
# ///
# pyright: reportMissingImports=false
"""Check the synthetic preview against the real API and UI on localhost:8766."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

BASE = os.environ.get("HYENA_PREVIEW_URL", "http://127.0.0.1:8766")
NPM_NEW = "a33acad1-e02b-5ba4-8a1e-f1a0c5c2fbeb"
NPM_EXISTING = "1685bde1-3fe6-5656-9efa-4395e9c85447"
PYPI = "1fd8b619-29dd-5681-9917-6bb0d59e5979"


def main() -> None:
    output = Path("data/report-feedback-browser")
    output.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True, executable_path=shutil.which("google-chrome") or shutil.which("chromium")
        )
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        context_requests = []
        checking_links = False
        include_aggregate = False
        only_aggregate = False
        page.on(
            "request",
            lambda request: (
                context_requests.append(request.url)
                if request.url.endswith("/package-context")
                else None
            ),
        )

        def separate_context(route):
            response = route.fetch()
            payload = response.json()
            if "artifact" in payload:
                payload["artifact"]["metadata"].pop("package_context", None)
                if checking_links:
                    payload["artifact"]["metadata"]["dashboard_sample"] = False
                if include_aggregate:
                    aggregate = next(
                        signal
                        for signal in payload["sast_signals"]["signals"]
                        if signal["signal_type"] == "sast-summary"
                    )
                    for key in ("raw_llm_verdict", "final_verdict"):
                        ids = payload[key]["evidence_signal_ids"]
                        payload[key]["evidence_signal_ids"] = [*ids, aggregate["signal_id"]]
                    if only_aggregate:
                        payload["sast_signals"]["signals"] = [aggregate]
                        aggregate["payload"]["sast_score"] = 0
                        aggregate["payload"]["tier_counts"] = {}
                        for key in ("raw_llm_verdict", "final_verdict"):
                            payload[key]["evidence_signal_ids"] = [aggregate["signal_id"]]
            route.fulfill(response=response, json=payload)

        page.route("**/api/reports/*", separate_context)
        for report_id, label in (
            (NPM_NEW, "First seen in this package"),
            (NPM_EXISTING, "Earlier release history exists"),
            (PYPI, "Not comparable"),
        ):
            page.goto(f"{BASE}/#/report/{report_id}")
            page.wait_for_load_state("networkidle")
            report = page.request.get(f"{BASE}/api/reports/{report_id}").json()
            signal_ids = [s["signal_id"] for s in report["sast_signals"]["signals"]]
            expect(page.locator(".package-facts")).to_contain_text(label)
            expect(page.locator(".detail-heading")).not_to_contain_text(report_id)
            expect(page.locator(".detail-heading")).to_contain_text("analysis ")
            producer = report["sast_signals"]["producer"]
            expect(page.locator(".report-analysis-tool")).to_have_text(
                f"Static analysis tool {producer['name']} {producer['version']}"
            )
            expect(page.locator(".evidence-entry")).to_have_count(0)
            expect(page.locator("main [data-signal-open]")).to_have_count(0)
            expect(page.locator(".summary-run-line")).not_to_contain_text("Code execution:")
            page.get_by_role("link", name="Verdict", exact=True).click()
            citation = page.locator(
                ".decision-shared a.citation, .compare-card.final a.citation"
            ).first
            target = next(
                sid for sid in signal_ids if f"signal={sid}" in citation.get_attribute("href")
            )
            citation.click()
            expect(page.locator("#signal-dialog")).to_have_attribute(
                "data-key", f"{report_id}:{target}"
            )
            page.get_by_role("button", name="Close signal details").click()
            page.get_by_role("link", name="Overview", exact=True).click()
            expect(
                page.locator(".info-banner").filter(
                    has_text="Package and release info is synthetic data"
                )
            ).to_have_count(0)
            expect(page.locator("main")).not_to_contain_text("Preview")
            expect(page.locator("main")).not_to_contain_text("synthetic")
            expect(page.locator(".registry-link")).to_be_disabled()
            page.locator("[data-report-info-open=releases]").click()
            expect(page.locator("#report-info-dialog .current-release")).to_have_count(1)
            expect(page.locator("#report-info-dialog")).to_contain_text("33 days")
            page.get_by_role("button", name="Close details").click()
            expect(page.locator("#report-info-dialog")).not_to_be_visible()
            page.screenshot(path=str(output / f"summary-{report_id}.png"), full_page=True)
            page.locator(".detail-tabs").get_by_role("link", name="Static analysis").click()
            expected_count = sum(
                s["signal_type"] != "sast-summary" for s in report["sast_signals"]["signals"]
            )
            expect(page.locator(".signal-card")).to_have_count(expected_count)
            expect(page.locator(".detail-tab.active .tab-count")).to_have_text(str(expected_count))
            expect(
                page.locator(".signal-card").filter(
                    has_text="Static analysis summary (score and grade totals)"
                )
            ).to_have_count(0)
            rule_id = "py-reads-secret-env" if report_id == PYPI else "install-lifecycle-trigger"
            label = (
                "Sensitive environment variable access"
                if report_id == PYPI
                else "Install script declaration"
            )
            row = page.locator(".signal-card").filter(has_text=label).first
            expect(row).not_to_contain_text(rule_id)
            for signal_id in signal_ids:
                expect(row).not_to_contain_text(signal_id)
            row.locator(".signal-open").click()
            card = page.locator("#signal-dialog")
            expect(card.locator(".rule-implementation-code")).to_be_visible(timeout=20000)
            expect(card.locator(".rule-source-basis")).to_have_count(0)
            expect(card).not_to_contain_text("Check code at analysis time ·")
            expect(card).not_to_contain_text("Recorded detection path")
            expect(card.locator(".matched-line")).not_to_have_count(0)
            expect(card).to_contain_text("Detected package code")
            if report_id == PYPI:
                expect(card).to_contain_text("def configure():")
                expect(card).to_contain_text("return token")
            else:
                expect(card.locator(".rule-implementation-code")).to_contain_text(
                    "def extract_install_scripts"
                )
                expect(card.locator(".rule-implementation-code")).not_to_contain_text(
                    "has_implicit_node_gyp"
                )
                expect(card.locator(".rule-implementation-code")).not_to_contain_text(
                    "The registry holds a non-string"
                )
            expect(card.locator(".rule-references")).to_have_count(0)
            # Refresh keeps the dialog and its reading position intact.
            page.evaluate("window.HyenaData.refresh()")
            expect(card.locator(".rule-implementation-code")).to_be_visible()
            expect(card.locator(".rule-references")).to_have_count(0)
            page.screenshot(path=str(output / f"sast-{report_id}.png"), full_page=True)
            if report_id == NPM_NEW:
                page.get_by_role("button", name="Next signal").click()
                expect(card.locator("#signal-dialog-title")).to_have_text(
                    "Environment variable access"
                )
                code = card.locator(".rule-implementation-code")
                expect(code).to_contain_text(r"process\.env\b|import\.meta\.env\b")
                expect(code).not_to_contain_text("Benign packages also read environment variables")
        page.set_viewport_size({"width": 390, "height": 844})
        page.screenshot(path=str(output / "sast-mobile.png"), full_page=True)
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        # Legacy reports still display evidence when rule snapshots are absent.
        page.route(
            "**/sast-rules/*",
            lambda route: route.fulfill(
                json={
                    "status": "unavailable",
                    "reason": "The rule code from the time of analysis was not stored.",
                }
            ),
        )
        page.reload()
        page.wait_for_load_state("networkidle")
        card = page.locator("#signal-dialog")
        expect(card.locator(".rule-unavailable")).to_be_visible()
        expect(card.locator(".matched-line")).not_to_have_count(0)
        assert not errors, errors
        assert len(context_requests) == 4, context_requests
        checking_links = True
        page.get_by_role("button", name="Close signal details").click()
        page.reload()
        expect(page.locator("a.registry-link")).to_have_attribute(
            "href", "https://pypi.org/project/hyena-preview-demo/1.0.3/"
        )
        page.goto(f"{BASE}/#/report/{NPM_NEW}")
        expect(page.locator("a.registry-link")).to_have_attribute(
            "href", "https://www.npmjs.com/package/%40hyena-preview/report-demo/v/1.0.3"
        )
        # Aggregate verdict citations remain accessible from the decision tab.
        page.unroute("**/sast-rules/*")
        checking_links = False
        include_aggregate = True
        page.reload()
        page.wait_for_load_state("networkidle")
        page.get_by_role("link", name="Verdict", exact=True).click()
        page.locator(
            ".decision-shared .aggregate-citation, .compare-card.final .aggregate-citation"
        ).first.click()
        expect(page.get_by_role("dialog")).to_contain_text("2 static analysis signals")
        page.get_by_role("button", name="Close dialog").click()
        raw = page.request.get(f"{BASE}/api/reports/{NPM_NEW}").json()
        aggregate_id = next(
            s["signal_id"]
            for s in raw["sast_signals"]["signals"]
            if s["signal_type"] == "sast-summary"
        )
        page.goto(f"{BASE}/#/report/{NPM_NEW}?tab=sast&signal={aggregate_id}")
        expect(page.get_by_role("dialog")).to_contain_text("Static analysis run summary")
        page.get_by_role("button", name="Close dialog").click()
        only_aggregate = True
        page.goto(f"{BASE}/#/report/{NPM_NEW}?tab=sast")
        page.reload()
        expect(page.locator(".signal-card")).to_have_count(0)
        expect(page.locator(".detail-tab.active .tab-count")).to_have_text("0")
        expect(page.locator(".empty-state")).to_contain_text(
            "No static analysis signals were recorded"
        )
        assert not errors, errors
        browser.close()
    print("Report feedback browser checks passed (desktop, mobile, legacy report).")


if __name__ == "__main__":
    main()
