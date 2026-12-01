# /// script
# dependencies = ["playwright"]
# ///
# pyright: reportMissingImports=false
"""Check concise report content without merging distinct findings or missing data."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

BASE = os.environ.get("HYENA_PREVIEW_URL", "http://127.0.0.1:8766")
REPORT = "a33acad1-e02b-5ba4-8a1e-f1a0c5c2fbeb"


def main() -> None:
    output = Path("data/report-information-browser")
    output.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True, executable_path=shutil.which("google-chrome") or shutil.which("chromium")
        )
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        mode = "original"

        def report_variant(route):
            response = route.fetch()
            report = response.json()
            initial, final = report["raw_llm_verdict"], report["final_verdict"]
            ids = [
                s["signal_id"]
                for s in report["sast_signals"]["signals"]
                if s["signal_type"] != "sast-summary"
            ]
            report["adjudication_records"] = [
                {
                    "rule_id": "FIXTURE_INTERNAL_RULE",
                    "rule_version": "1",
                    "applied": True,
                    "reason": "Synthetic verdict handling",
                    "evidence_signal_ids": ids,
                }
            ]
            if mode in {"shared", "different", "shared_reason", "shared_citations", "missing"}:
                initial["rationale"] = "Synthetic review reason for the initial verdict"
                final["rationale"] = (
                    initial["rationale"]
                    if mode in {"shared", "shared_reason"}
                    else "Separate synthetic review reason for the final verdict"
                )
                initial["evidence_signal_ids"] = ids
                final["evidence_signal_ids"] = (
                    list(reversed(ids)) if mode in {"shared", "shared_citations"} else ids[:1]
                )
                initial["risk_score"], final["risk_score"] = 0.3, 0.6
                if mode == "missing":
                    initial["evidence_signal_ids"] = None
                    final["evidence_signal_ids"] = []
                    initial["rationale"] = final["rationale"] = None
                report["adjudication_records"] = [
                    {
                        "rule_id": "fixture-review-rule",
                        "rule_version": "1",
                        "applied": False,
                        "reason": "Synthetic verification failure reason",
                        "failure_reason": "Synthetic verification failure reason",
                        "evidence_signal_ids": [],
                    }
                ]
            elif mode == "dast_zero":
                report["dast_signals"]["outcome"] = "succeeded"
                report["dast_signals"]["error"] = None
                report["dast_signals"]["execution"] = None
            elif mode == "dast_unknown":
                report["dast_signals"].pop("signals", None)
                report["dast_signals"]["outcome"] = "failed"
                report["dast_signals"]["error"] = "Synthetic missing execution info reason"
            elif mode == "custom_signal_reason":
                signal = next(
                    s
                    for s in report["sast_signals"]["signals"]
                    if s["signal_type"] == "reads-env-vars"
                )
                signal["payload"]["reason"] = (
                    "Detailed environment variable description stored in the report."
                )
            elif mode in {"packed_context", "long_readable_context"}:
                signal = next(
                    s
                    for s in report["sast_signals"]["signals"]
                    if s["signal_type"] == "reads-env-vars"
                )
                context = signal["payload"]["code_contexts"][0]
                excerpt = signal["evidence"][0]["excerpt"]
                if mode == "packed_context":
                    context.update(
                        {
                            "excerpt": "unrelatedCode();" * 400
                            + excerpt
                            + "unrelatedCode();" * 400,
                            "line_start": 2,
                            "line_end": 2,
                            "partial_start": True,
                            "partial_end": True,
                            "truncated": True,
                        }
                    )
                else:
                    context.update(
                        {
                            "excerpt": "function configure() {\n"
                            + excerpt
                            + "\n"
                            + "  const ordinaryValue = 'text';\n" * 100
                            + "}",
                            "line_start": 1,
                            "line_end": 103,
                            "truncated": False,
                        }
                    )
            elif mode in {"guard_outside", "guard_other_file", "guard_mismatch"}:
                signal = next(
                    s
                    for s in report["sast_signals"]["signals"]
                    if s["signal_type"] == "reads-env-vars"
                )
                context = signal["payload"]["code_contexts"][0]
                if mode == "guard_outside":
                    context["excerpt"] = "\n".join(context["excerpt"].splitlines()[:2])
                    context["line_end"] = 2
                    context["truncated"] = True
                elif mode == "guard_other_file":
                    context["location"] = "other.js"
                else:
                    context["excerpt"] = context["excerpt"].replace(
                        "return mode || 'development';", "return mode;"
                    )
            route.fulfill(response=response, json=report)

        page.route(f"**/api/reports/{REPORT}", report_variant)

        def visit(tab):
            page.goto(f"{BASE}/#/report/{REPORT}?tab={tab}")
            page.reload()
            page.wait_for_load_state("networkidle")

        visit("sast")
        expect(page.locator(".detail-tab.active")).to_contain_text("Static analysis")
        expect(
            page.get_by_role("heading", name="Static analysis signals", exact=True)
        ).to_be_visible()
        expect(page.locator("main")).not_to_contain_text("SAST")
        expect(page.locator(".evidence-toolbar .result-summary")).to_have_text("Signals 2")
        expect(page.locator(".signal-list")).not_to_contain_text("package.json")
        expect(page.locator(".signal-list")).not_to_contain_text("index.js")
        env_row = page.locator(".signal-card").filter(has_text="Environment variable access")
        expect(env_row.locator(".signal-description")).to_have_text(
            "The code contains a statement that references environment variables"
        )
        expect(page.locator(".signal-description").first).to_have_text(
            "The package defines a postinstall script that runs after installation"
        )
        env_row.locator(".signal-open").click()
        popup = page.locator("#signal-dialog")
        expect(popup.locator(".rule-code-section .code-title").first).to_have_text("Pattern")
        expect(popup.locator(".evidence-snippet")).to_contain_text("return mode || 'development';")
        expect(popup.locator(".signal-context")).to_have_count(0)
        expect(popup.locator(".citation-status")).to_contain_text(
            "Citation: Initial LLM verdict, Final verdict"
        )
        expect(popup.locator(".citation-status")).not_to_contain_text("FIXTURE_INTERNAL_RULE")
        page.get_by_role("button", name="Close signal details").click()
        page.locator("#signal-type-filter").select_option("install")
        expect(page.locator(".evidence-toolbar .result-summary")).to_have_text("Signals 1 / 2")
        page.locator(".signal-open").first.click()
        popup = page.locator("#signal-dialog")
        expect(popup.locator(".rule-code").first).to_be_visible(timeout=20000)
        expect(popup.locator(".citation-marker")).to_have_count(0)
        expect(popup.locator(".citation-status")).to_contain_text("Final verdict")
        expect(popup).not_to_contain_text("Signal confidence")
        expect(popup.locator(".signal-dialog-overview .signal-meta")).to_have_count(0)
        page.screenshot(path=str(output / "signal.png"))
        mode = "custom_signal_reason"
        visit("sast")
        expect(env_row.locator(".signal-description")).to_have_text(
            "Detailed environment variable description stored in the report"
        )
        for mode in ("packed_context", "long_readable_context"):
            visit("sast")
            env_row.locator(".signal-open").click()
            code = popup.locator(".evidence-snippet")
            expect(code.locator("pre")).to_have_count(1)
            expect(code).to_contain_text("process.env.NODE_ENV")
            expect(code).not_to_contain_text("unrelatedCode")
            expect(code.locator(".code-caption,.excerpt-original")).to_have_count(0)
            if mode == "packed_context":
                expect(code.locator(".recorded-code")).to_have_count(1)
                expect(code.locator(".numbered-code")).to_have_count(0)
            else:
                expect(code).to_contain_text("ordinaryValue")
                expect(code.locator(".numbered-code")).to_have_count(1)
        for guard_mode in ("guard_outside", "guard_other_file", "guard_mismatch"):
            mode = guard_mode
            visit("sast")
            env_row.locator(".signal-open").click()
            expect(popup.locator(".signal-context")).to_contain_text("Code to check together")
            expect(popup.locator(".signal-context")).to_contain_text(
                "L3: return mode || 'development';"
            )
            expect(popup).not_to_contain_text("Line that limits this signal")

        for mode in ("shared", "different", "shared_reason", "shared_citations", "missing"):
            visit("decision")
            common = page.locator(".decision-shared")
            expect(page.locator(".comparison .risk-score").first).to_contain_text("30")
            expect(page.locator(".comparison .risk-score").last).to_contain_text("60")
            expect(page.locator(".comparison .score-note")).to_have_count(0)
            expect(page.locator(".view-definition")).to_contain_text(
                "This is not the probability of being malicious"
            )
            shared_reason = mode in {"shared", "shared_reason"}
            shared_citations = mode in {"shared", "shared_citations"}
            expect(common).to_have_count(1 if shared_reason or shared_citations else 0)
            expect(page.locator(".comparison .compare-reason")).to_have_count(
                0 if shared_reason else 2
            )
            expect(page.locator(".comparison .citation-row")).to_have_count(
                0 if shared_citations or mode == "missing" else 2
            )
            if shared_reason:
                expect(common.locator(".compare-reason")).to_have_text(
                    "Synthetic review reason for the initial verdict"
                )
            if shared_citations:
                expect(common.locator("a.citation")).to_have_count(2)
            if mode == "shared":
                page.set_viewport_size({"width": 390, "height": 844})
                common.scroll_into_view_if_needed()
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                page.screenshot(path=str(output / "comparison-mobile.png"))
                page.set_viewport_size({"width": 1440, "height": 1000})
            if mode == "missing":
                expect(page.locator(".compare-card.initial .no-citations")).to_contain_text(
                    "No information"
                )
                expect(page.locator(".compare-card.final .no-citations")).to_contain_text(
                    "no recorded signal citations"
                )
            rule_text = page.locator(".rule-card").inner_text()
            assert "fixture-review-rule" not in rule_text
            page.locator(".rule-card [data-rule-record]").click()
            expect(page.locator("#dialog")).to_be_visible()
            expect(page.locator("#dialog")).to_contain_text("fixture-review-rule")
            expect(page.locator("#dialog")).to_contain_text("Synthetic verification failure reason")
            page.keyboard.press("Escape")
            expect(page.locator("#dialog")).not_to_be_visible()
            assert rule_text.count("Synthetic verification failure reason") == 1
            page.locator("main").focus()
            page.evaluate("window.scrollTo({top:0,behavior:'instant'})")
            page.screenshot(path=str(output / f"comparison-{mode}.png"), full_page=True)

        mode = "original"
        visit("dast")
        expect(page.locator(".empty-state")).to_contain_text("Dynamic analysis was not run")
        expect(page.locator(".dast-observation-overview, .dast-coverage")).to_have_count(0)
        visit("dast&dast_view=events")
        expect(page.locator(".detail-tab.active")).to_contain_text("Dynamic analysis")
        expect(
            page.get_by_role("heading", name="Dynamic analysis results", exact=True)
        ).to_be_visible()
        expect(page.locator(".dast-more-tabs [data-dast-view=events].active")).to_be_visible()
        expect(page.locator("main")).not_to_contain_text("DAST")
        expect(page.locator(".empty-state")).to_contain_text("Dynamic analysis was not run")
        expect(page.locator(".type-tabs,.evidence-toolbar,.execution-note")).to_have_count(0)
        for card in page.locator(".coverage-card").all():
            expect(card.locator(".count-pill")).to_have_count(0)
            expect(card.locator("p")).to_have_text("Not recorded in the report")
        page.screenshot(path=str(output / "dast-skipped.png"), full_page=True)
        mode = "dast_zero"
        visit("dast&dast_view=events")
        expect(page.locator(".empty-state")).to_contain_text("No observation signals were recorded")
        mode = "dast_unknown"
        visit("dast&dast_view=events")
        expect(page.locator("main .dast-data-table")).to_have_count(0)
        expect(page.locator(".empty-state")).to_contain_text("No observation signal info")
        expect(page.locator(".info-banner.error")).to_contain_text(
            "Synthetic missing execution info reason"
        )
        assert not errors, errors
        browser.close()
    print("Report information checks passed: shared/distinct evidence, counts and missing data.")


if __name__ == "__main__":
    main()
