# /// script
# dependencies = ["playwright"]
# ///
# pyright: reportMissingImports=false
"""Overview content and citations available from the decision tab."""

from __future__ import annotations

import copy
import os
import shutil
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

BASE = os.environ.get("HYENA_PREVIEW_URL", "http://127.0.0.1:8766")
REPORT = "a33acad1-e02b-5ba4-8a1e-f1a0c5c2fbeb"
KOREAN_REASON = (
    "No external transmission of credentials was confirmed, and only token access signals were"
    " observed. Without an execution path linked to the install script, the package cannot be "
    "declared malicious. No external requests were confirmed either, so the verdict should "
    "wait until more evidence is available."
)
ENGLISH_REASON = (
    "Although the package reads a token, no external transfer was observed. "
    "Without an install-linked execution path, it cannot be called malicious; "
    "the verdict should be reviewed if further evidence becomes available."
)


def main() -> None:
    output = Path("data/report-overview-content-browser")
    output.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True, executable_path=shutil.which("google-chrome") or shutil.which("chromium")
        )
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        mode = "korean-reason"
        ids = []

        def variant(route):
            nonlocal ids
            response = route.fetch(url=f"{BASE}/api/reports/{REPORT}")
            report = response.json()
            signal = next(
                s for s in report["sast_signals"]["signals"] if s["signal_type"] == "reads-env-vars"
            )
            copies = []
            for i in (1, 2):
                clone = copy.deepcopy(signal)
                clone["signal_id"] = f"00000000-0000-4000-8000-00000000000{i}"
                clone["evidence"][0].update(
                    location=f"fixture-{i}.js", excerpt=f"process.env.FIXTURE_{i}"
                )
                clone["payload"].pop("code_contexts", None)
                clone["payload"].pop("guard_context", None)
                copies.append(clone)
            report["sast_signals"]["signals"].extend(copies)
            ids = [signal["signal_id"], *(s["signal_id"] for s in copies)]
            report["raw_llm_verdict"].update(
                evidence_signal_ids=ids,
                label="suspicious",
                rationale="An English initial rationale that differs from the final verdict.",
            )
            report["final_verdict"].update(
                evidence_signal_ids=ids,
                label=None if mode == "missing-verdict" else "suspicious",
                rationale=(
                    ENGLISH_REASON
                    if mode == "english-reason"
                    else None
                    if mode in {"missing-reason", "missing-verdict"}
                    else KOREAN_REASON
                ),
            )
            report["raw_llm_verdict"]["risk_score"] = 0.8
            report["final_verdict"]["risk_score"] = 0.89
            report["limitations"] = []
            report["errors"] = {}
            dast = report["dast_signals"]
            dast.update(outcome="succeeded", error=None)
            observation = copy.deepcopy(signal)
            observation.update(
                signal_id="00000000-0000-4000-8000-000000000003",
                signal_type="dast.npm.module.require",
                producer=dast["producer"],
                run_id=dast["run_id"],
                payload={"detail": {"module": "fixture-module"}},
            )
            aggregate = copy.deepcopy(observation)
            aggregate.update(
                signal_id="00000000-0000-4000-8000-000000000004",
                signal_type="dast-summary",
                payload={"reason": "Synthetic dynamic analysis summary"},
            )
            dast["signals"] = [observation, aggregate]
            if mode == "aggregate":
                report["final_verdict"]["evidence_signal_ids"] = [aggregate["signal_id"]]
            elif mode == "empty-citations":
                report["final_verdict"]["evidence_signal_ids"] = []
            elif mode == "unknown":
                report.pop("limitations")
            elif mode == "limited":
                report["limitations"] = [
                    "The observation scope was limited to a subset",
                    "The observation scope was limited to a subset",
                ]
            route.fulfill(response=response, json=report)

        page.route(f"**/api/reports/{REPORT}", variant)
        page.route(f"**/api/reports/{REPORT}/overview", variant)
        page.route(f"**/api/reports/{REPORT}/view/*", variant)
        page.goto(f"{BASE}/#/report/{REPORT}?tab=summary")
        expect(page.locator(".evidence-entry")).to_have_count(0)
        expect(page.locator("#decision-citations, .decision-evidence-link")).to_have_count(0)
        expect(page.locator("main [data-signal-open]")).to_have_count(0)
        expect(page.locator(".summary-run-line")).not_to_contain_text("Code execution:")
        expect(page.locator(".decision-reason")).to_have_text(KOREAN_REASON)
        expect(page.locator(".decision-panel")).not_to_contain_text("Initial verdict kept")
        expect(page.locator(".detail-heading")).not_to_contain_text(REPORT)
        expect(page.locator(".detail-heading")).to_contain_text("analysis ")
        expect(page.locator(".overview-limitations")).to_have_count(0)
        expect(page.locator(".overview-detail-links [data-report-info-open]")).to_have_count(1)
        expect(page.locator("[data-report-info-open=profile]")).to_have_count(0)
        expect(page.locator("[data-report-info-open=pipeline]")).to_have_count(0)
        expect(page.locator(".package-facts")).to_contain_text("33 days")
        expect(page.locator(".package-facts")).not_to_contain_text("Maintainers")
        expect(page.locator(".package-context-panel")).to_be_visible()
        page.get_by_role("link", name="Verdict", exact=True).click()
        citation = page.locator(".decision-shared a.citation, .compare-card.final a.citation").first
        expect(citation).to_have_count(1)
        expect(page.locator(".decision-shared")).to_contain_text("3")
        cited_id = citation.get_attribute("href").split("signal=")[1].split("&")[0]
        citation.click()
        popup = page.locator("#signal-dialog")
        expect(popup).to_have_attribute("data-key", f"{REPORT}:{cited_id}")
        assert cited_id in ids
        expect(popup.locator(".evidence-description")).to_contain_text(
            "references environment variables"
        )
        popup.get_by_role("button", name="Close signal details").click()
        expect(popup).not_to_be_visible()
        expect(citation).to_be_focused()
        assert "citation_group=" not in page.url

        page.locator(".detail-tabs").get_by_role("link", name="Overview", exact=True).click()
        page.locator(".decision-change").click()
        expect(page.locator(".comparison")).to_contain_text("80")
        expect(page.locator(".comparison")).to_contain_text("89")
        expect(page.locator(".compare-card.initial .compare-reason")).to_contain_text(
            "An English initial rationale"
        )
        expect(page.locator(".compare-card.final .compare-reason")).to_have_text(KOREAN_REASON)
        page.locator(".detail-tabs").get_by_role("link", name="Overview", exact=True).click()
        page.locator("[data-report-info-open=releases]").click()
        info = page.locator("#report-info-dialog")
        expect(info).to_contain_text("Author")
        expect(info).to_contain_text("Current owner and maintainers")
        expect(info.locator(".current-release")).to_have_count(1)
        page.keyboard.press("Escape")
        expect(info).not_to_be_visible()
        expect(page.locator('.detail-tab[href*="tab=dast"] .tab-count')).to_have_text("1")
        page.locator('.detail-tab[href*="tab=dast"]').click()
        expect(page.locator(".dast-results h2")).to_have_text("Dynamic analysis results")
        expect(
            page.get_by_role("navigation", name="Dynamic analysis result sections")
        ).to_be_visible()

        for mode in ("unknown", "limited", "aggregate", "empty-citations"):
            page.goto(f"{BASE}/#/report/{REPORT}?tab=summary")
            page.reload()
            if mode == "unknown":
                expect(page.locator(".overview-limitations")).to_contain_text(
                    "No analysis limitation information was recorded"
                )
            elif mode == "limited":
                expect(page.locator(".overview-limitations p")).to_have_count(1)
                expect(page.locator(".overview-limitations")).to_contain_text(
                    "The observation scope was limited to a subset"
                )
            elif mode == "aggregate":
                page.get_by_role("link", name="Verdict", exact=True).click()
                page.locator(
                    ".decision-shared .aggregate-citation, .compare-card.final .aggregate-citation"
                ).first.click()
                expect(page.locator("#dialog")).to_contain_text("Dynamic analysis run summary")
                page.get_by_role("button", name="Close dialog").click()
            else:
                page.get_by_role("link", name="Verdict", exact=True).click()
                expect(
                    page.locator(
                        ".decision-shared .no-citations, .compare-card.final .no-citations"
                    ).first
                ).to_contain_text("no recorded signal citations")
        for reason_mode, expected in (
            ("english-reason", ENGLISH_REASON),
            ("missing-reason", "No verdict reason was recorded"),
            ("missing-verdict", "No final verdict was recorded"),
        ):
            mode = reason_mode
            page.goto(f"{BASE}/#/report/{REPORT}?tab=summary")
            page.reload()
            expect(page.locator(".decision-reason")).to_have_text(expected)
        mode = "korean-reason"
        for width in (390, 320):
            page.set_viewport_size({"width": width, "height": 844})
            page.goto(f"{BASE}/#/report/{REPORT}?tab=summary")
            page.reload()
            reason = page.locator(".decision-reason")
            expect(reason).to_have_text(KOREAN_REASON)
            clamp = reason.evaluate(
                "el => ({lines:getComputedStyle(el).getPropertyValue('-webkit-line-clamp'),"
                "height:el.getBoundingClientRect().height,"
                "lineHeight:parseFloat(getComputedStyle(el).lineHeight),text:el.textContent})"
            )
            assert clamp["lines"] == "4", clamp
            assert abs(clamp["height"] - clamp["lineHeight"] * 4) <= 2, clamp
            assert clamp["text"] == KOREAN_REASON, clamp
            if width == 390:
                page.locator(".decision-change").click()
                expect(page.locator(".compare-card.final .compare-reason")).to_have_text(
                    KOREAN_REASON
                )
                page.locator(".detail-tabs").get_by_role(
                    "link", name="Overview", exact=True
                ).click()
            expect(page.locator(".evidence-entry")).to_have_count(0)
            expect(page.locator("main [data-signal-open]")).to_have_count(0)
            assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
            expect(page.locator(".related-section")).not_to_contain_text("Current report")
            page.screenshot(path=str(output / f"overview-{width}.png"), full_page=True)
        assert not errors, errors
        browser.close()
    print("Overview passed: clean summary, decision citations, counts, missing data and mobile")


if __name__ == "__main__":
    main()
