# /// script
# dependencies = ["playwright"]
# ///
# pyright: reportMissingImports=false
"""Check localized rule records, recorded score facts, and citation navigation."""

from __future__ import annotations

import copy
import os
import shutil

from playwright.sync_api import expect, sync_playwright

BASE = os.environ.get("HYENA_PREVIEW_URL", "http://127.0.0.1:8766")
REPORT = "a33acad1-e02b-5ba4-8a1e-f1a0c5c2fbeb"
HIGH = "HIGH_PROBABILITY_SCORE_SUSPICIOUS_PRIORITY"
CAP = "SUSPICIOUS_RISK_BELOW_VERIFIED_MALICIOUS"
VERSION = "hyena-verdict-consistency-v47"
HIGH_REASON = (
    "probability_score was at or above the exploratory high-probability threshold "
    "(0.85) without a verified complete chain; risk_score/confidence were raised for "
    "review priority and the label was not escalated to malicious."
)
CAP_REASON = (
    "risk_score 0.905 was capped at 0.89: without a verified harmful chain a suspicious "
    "verdict stays below the 0.9 floor of a verified malicious one. The model likelihood "
    "is kept as probability_score."
)
SIGNAL_IDS = [
    "00000000-0000-4000-8000-000000000101",
    "00000000-0000-4000-8000-000000000102",
    "00000000-0000-4000-8000-000000000103",
]


def rule_record(rule_id: str, reason: str, signal_ids: list[str], **extra) -> dict:
    return {
        "rule_id": rule_id,
        "rule_version": VERSION,
        "before_label": "suspicious",
        "after_label": "suspicious",
        "reason": reason,
        "evidence_signal_ids": signal_ids,
        "applied": True,
        **extra,
    }


def main() -> None:
    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True,
            executable_path=shutil.which("google-chrome") or shutil.which("chromium"),
        )
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        errors: list[str] = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        mode = "shared"

        def synthetic_report(route) -> None:
            response = route.fetch()
            report = response.json()
            source = next(
                signal
                for signal in report["sast_signals"]["signals"]
                if signal["signal_type"] == "reads-env-vars"
            )
            original_ids = [
                signal["signal_id"]
                for signal in report["sast_signals"]["signals"]
                if signal["signal_type"] != "sast-summary"
            ][:2]
            signals = []
            for index, signal_id in enumerate(SIGNAL_IDS):
                clone = copy.deepcopy(source)
                clone["signal_id"] = signal_id
                clone["evidence"][0]["location"] = f"synthetic-rule-{index + 1}.js"
                clone["evidence"][0]["line_start"] = 31 + index
                clone["evidence"][0]["line_end"] = 31 + index
                clone["evidence"][0]["excerpt"] = f"process.env.SYNTHETIC_{index + 1}"
                for context in clone["payload"].get("code_contexts", []):
                    context["location"] = f"synthetic-rule-{index + 1}.js"
                    context["line_start"] = 30 + index
                    context["line_end"] = 33 + index
                    context["match_start"] = 31 + index
                    context["match_end"] = 31 + index
                    context["scope_start"] = 30 + index
                    context["scope_end"] = 33 + index
                signals.append(clone)
            report["sast_signals"]["signals"].extend(signals)
            for verdict_key in ("raw_llm_verdict", "final_verdict"):
                report[verdict_key].update(
                    label="suspicious",
                    risk_score=0.89,
                    rationale="Checks the verification rule display with synthetic data.",
                    evidence_signal_ids=SIGNAL_IDS if mode == "shared" else original_ids,
                )

            records = [
                rule_record(HIGH, HIGH_REASON, SIGNAL_IDS),
                rule_record(CAP, CAP_REASON, SIGNAL_IDS),
            ]
            if mode == "failed":
                records = [
                    rule_record(
                        CAP,
                        CAP_REASON,
                        SIGNAL_IDS,
                        before_label="suspicious",
                        after_label="malicious",
                        applied=False,
                        failure_reason="synthetic adjudication failure",
                    )
                ]
            elif mode == "not-applied":
                records = [
                    rule_record(
                        HIGH,
                        HIGH_REASON,
                        SIGNAL_IDS,
                        before_label="suspicious",
                        after_label="malicious",
                        applied=False,
                    )
                ]
            report["adjudication_records"] = records
            route.fulfill(response=response, json=report)

        page.route(f"**/api/reports/{REPORT}", synthetic_report)
        page.goto(f"{BASE}/#/report/{REPORT}?tab=decision")
        page.wait_for_load_state("networkidle")
        expect(page.locator(".detail-tab.active")).to_contain_text("Verdict")
        expect(page.locator(".rules-section > h2")).to_have_text("Verdict verification results")
        expect(page.locator("main")).not_to_contain_text("This is a separate metric from risk")
        expect(page.locator("main")).not_to_contain_text(
            "Shows whether each rule applied and why it failed, exactly as recorded in the report"
        )
        rules = page.locator(".rule-card")
        expect(rules).to_have_count(2)

        high = page.locator(f'.rule-card[data-rule="{HIGH}"]')
        # Both records retain their contract IDs while showing localized headings/copy.
        for card, rule_id, title in (
            (
                page.locator(f'.rule-card[data-rule="{HIGH}"]'),
                HIGH,
                "Review priority adjustment",
            ),
            (
                page.locator(f'.rule-card[data-rule="{CAP}"]'),
                CAP,
                "Risk cap applied to suspicious verdicts",
            ),
        ):
            heading = card.locator("h3")
            expect(heading).to_have_text(title)
            expect(heading).not_to_contain_text(rule_id)
            assert heading.inner_text().strip()
            expect(card.locator(".rule-state")).to_contain_text("Applied")
            description = card.locator(":scope > p").first
            expect(description).to_be_visible()
            assert description.inner_text().strip()
            expect(card.locator(".located-citations .citation")).to_have_count(0)
            expect(card.locator(".rule-citation-reference")).to_have_text(
                "Cited 3 signals from the shared evidence"
            )

        shared = page.locator(".decision-shared .located-citations .citation")
        expect(shared).to_have_count(3)
        for index, citation in enumerate(shared.all()):
            expect(citation.locator(".citation-location")).to_contain_text(
                f"synthetic-rule-{index + 1}.js"
            )
            href = citation.get_attribute("href")
            assert f"signal={SIGNAL_IDS[index]}" in href
            assert "citation_scope=final" in href, href
            assert "citation_group=" not in href, href

        expect(high.locator(".rule-effect")).to_have_text("Keep suspicious")
        expect(high.locator(".rule-effect")).not_to_contain_text("→")
        expect(high.locator(".rule-facts")).to_contain_text("Model score 0.85 or higher")
        cap = page.locator(f'.rule-card[data-rule="{CAP}"]')
        expect(cap.locator(".rule-facts")).to_contain_text("Risk adjustment")
        expect(cap.locator(".rule-facts")).to_contain_text("90.5 → 89")

        original = high.locator("button[data-rule-record]")
        expect(original).to_have_count(1)
        original.click()
        dialog = page.locator("#dialog")
        expect(dialog).to_be_visible()
        for text in (HIGH, VERSION, HIGH_REASON):
            expect(dialog).to_contain_text(text)
        page.get_by_role("button", name="Close dialog").click()
        expect(dialog).not_to_be_visible()

        citations = page.locator(".decision-shared .located-citations .citation")
        expect(citations).to_have_count(3)
        signal_dialog = page.locator("#signal-dialog")
        citations.nth(0).click()
        expect(signal_dialog).to_be_visible()
        for index in range(3):
            expect(signal_dialog).to_have_attribute("data-key", f"{REPORT}:{SIGNAL_IDS[index]}")
            expect(signal_dialog.locator(".evidence-snippet .code-title")).to_have_text(
                f"synthetic-rule-{index + 1}.js"
            )
            expect(signal_dialog.locator(".matched-line .line-number")).to_have_text(
                str(31 + index)
            )
            expect(signal_dialog.locator(".signal-dialog-footer")).to_contain_text(
                f"Cited signal {index + 1} / 3"
            )
            if index < 2:
                signal_dialog.get_by_role("button", name="Next signal").click()
        expect(signal_dialog.get_by_role("button", name="Next signal")).to_be_disabled()
        signal_dialog.get_by_role("button", name="Previous signal").click()
        expect(signal_dialog).to_have_attribute("data-key", f"{REPORT}:{SIGNAL_IDS[1]}")
        expect(signal_dialog.locator(".signal-dialog-footer")).to_contain_text("Cited signal 2 / 3")
        signal_dialog.get_by_role("button", name="Close signal details").click()
        for index in (1, 2):
            citations.nth(index).click()
            expect(signal_dialog).to_have_attribute("data-key", f"{REPORT}:{SIGNAL_IDS[index]}")
            expect(signal_dialog.locator(".evidence-snippet .code-title")).to_have_text(
                f"synthetic-rule-{index + 1}.js"
            )
            expect(signal_dialog.locator(".matched-line .line-number")).to_have_text(
                str(31 + index)
            )
            expect(signal_dialog.locator(".signal-dialog-footer")).to_contain_text(
                f"Cited signal {index + 1} / 3"
            )
            signal_dialog.get_by_role("button", name="Close signal details").click()

        # Different final and rule citations keep independent location lists.
        mode = "distinct"
        page.goto(f"{BASE}/#/report/{REPORT}?tab=decision")
        page.wait_for_load_state("networkidle")
        page.reload()
        page.wait_for_load_state("networkidle")
        expect(page.locator(".decision-shared .located-citations .citation")).to_have_count(2)
        expect(page.locator(".decision-shared .rule-citation-reference")).to_have_count(0)
        for rule_id, scope in ((HIGH, "rule-0"), (CAP, "rule-1")):
            card = page.locator(f'.rule-card[data-rule="{rule_id}"]')
            expect(card.locator(".rule-citation-reference")).to_have_count(0)
            links = card.locator(".located-citations .citation")
            expect(links).to_have_count(3)
            hrefs = []
            for index, link in enumerate(links.all()):
                location = link.locator(".citation-location")
                expect(location).to_contain_text(f"synthetic-rule-{index + 1}.js")
                expect(location).to_contain_text(str(31 + index))
                href = link.get_attribute("href")
                assert f"citation_scope={scope}" in href, href
                assert "citation_group=" not in href, href
                hrefs.append(href)
            assert len(set(hrefs)) == 3

        separate_rule_links = page.locator(
            f'.rule-card[data-rule="{HIGH}"] .located-citations .citation'
        )
        separate_rule_links.nth(1).click()
        expect(signal_dialog).to_have_attribute("data-key", f"{REPORT}:{SIGNAL_IDS[1]}")
        expect(signal_dialog.locator(".evidence-snippet .code-title")).to_have_text(
            "synthetic-rule-2.js"
        )
        expect(signal_dialog.locator(".matched-line .line-number")).to_have_text("32")
        expect(signal_dialog.locator(".signal-dialog-footer")).to_contain_text("Cited signal 2 / 3")
        signal_dialog.get_by_role("button", name="Close signal details").click()

        # Failed and not-applied states cannot imply that scores changed.
        for record_mode, status in (
            ("failed", "Apply failed"),
            ("not-applied", "Not applied"),
        ):
            mode = record_mode
            page.goto(f"{BASE}/#/report/{REPORT}?tab=decision")
            page.wait_for_load_state("networkidle")
            page.reload()
            expect(page.locator(".rule-card")).to_have_count(1)
            card = page.locator(".rule-card")
            expect(card.locator(".rule-state")).to_contain_text(status)
            expect(card.locator(".rule-effect")).to_have_count(0)
            expect(card.locator(".rule-facts")).to_have_count(0)

        assert not errors, errors
        browser.close()
    print(
        "Decision rule browser checks passed (localized summaries, recorded facts and citations)."
    )


if __name__ == "__main__":
    main()
