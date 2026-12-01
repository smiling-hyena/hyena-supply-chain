# /// script
# dependencies = ["playwright"]
# ///
# pyright: reportMissingImports=false
"""Review report spacing, code scrolling and empty evidence with synthetic inputs."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

BASE = os.environ.get("HYENA_PREVIEW_URL", "http://127.0.0.1:8766")
REPORT = "a33acad1-e02b-5ba4-8a1e-f1a0c5c2fbeb"


def main() -> None:
    output = Path("data/report-layout-browser")
    output.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True, executable_path=shutil.which("google-chrome") or shutil.which("chromium")
        )
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(f"{BASE}/#/report/{REPORT}?tab=sast")
        page.wait_for_load_state("networkidle")
        page.locator(".signal-card").filter(has_text="Install script declaration").locator(
            ".signal-open"
        ).click()
        card = page.locator("#signal-dialog")
        expect(card.locator(".rule-implementation-code")).to_be_visible(timeout=20000)
        expect(card.get_by_role("heading", name="Detection condition", exact=True)).to_have_count(1)
        expect(
            card.get_by_role("heading", name="Detection rule implementation", exact=True)
        ).to_have_count(0)
        expect(card).not_to_contain_text("line is the detection location.")
        for width, height in ((1440, 1000), (768, 1000), (390, 844), (320, 780)):
            page.set_viewport_size({"width": width, "height": height})
            for theme in ("light", "dark"):
                page.evaluate("t => document.documentElement.dataset.theme = t", theme)
                evidence = card.locator(".package-evidence-section")
                evidence.scroll_into_view_if_needed()
                metrics = evidence.evaluate("""el => {
                    const header=el.querySelector('.evidence-section-heading');
                    const frame=el.querySelector('.code-frame');
                    const location=frame.querySelector('.code-location');
                    return {
                        gap:frame.getBoundingClientRect().top-header.getBoundingClientRect().bottom,
                        metadataVisible:location.getBoundingClientRect().height>0,
                        inside:frame.getBoundingClientRect().right<=document.documentElement.clientWidth+1,
                        codeAdjacent:frame.querySelector('.code-header').nextElementSibling.matches('pre')
                    };
                }""")
                assert metrics["gap"] >= 12, metrics
                assert metrics["metadataVisible"] and metrics["inside"] and metrics["codeAdjacent"]
                expect(card.locator(".rule-code-section .code-location").first).to_be_visible()
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                page.screenshot(path=str(output / f"evidence-{width}-{theme}.png"))
            # A code window can be reached and scrolled without a mouse.
            code = card.locator(".rule-code").first
            code.focus()
            expect(code).to_be_focused()
            assert code.get_attribute("aria-label")
            assert code.locator("code").get_attribute("translate") == "no"
            if code.evaluate("el => el.scrollWidth > el.clientWidth"):
                code.evaluate("el => el.scrollLeft = 0")
                code.press("ArrowRight")
                page.wait_for_function("el => el.scrollLeft > 0", arg=code.element_handle())

        # The 15-second poll must not discard focus or scroll while code is being read.
        page.evaluate("""() => {
            window.layoutRefreshes=0;
            const refresh=window.HyenaData.refresh;
            window.HyenaData.refresh=()=>{window.layoutRefreshes++;return refresh();};
        }""")
        code.focus()
        page.wait_for_timeout(16000)
        assert page.evaluate("window.layoutRefreshes") == 0
        page.get_by_role("button", name="Close signal details").click()
        expect(page.locator("#signal-dialog")).not_to_be_visible()
        page.wait_for_function("window.layoutRefreshes > 0", timeout=17000)

        # Missing/long excerpts use the same layout and do not add a stray unknown reason.
        def edge_evidence(route):
            response = route.fetch()
            report = response.json()
            signal = next(
                s
                for s in report["sast_signals"]["signals"]
                if s["signal_type"] == "install-lifecycle-trigger"
            )
            for key in ("reason", "description", "via", "code_contexts"):
                signal["payload"].pop(key, None)
            signal["payload"]["guard_context"] = "if (ready) return;"
            signal["payload"]["bundle"] = {"bundler": "fixture-bundler", "minified": True}
            signal["evidence"][0]["location"] = "source/" + "long-path-" * 24 + "/package.json"
            signal["evidence"][0]["excerpt"] = None
            report["dast_signals"]["outcome"] = "succeeded"
            report["dast_signals"]["error"] = None
            report["dast_signals"]["signals"] = [
                {
                    "signal_id": "11111111-2222-4333-8444-555555555555",
                    "signal_type": "file-read",
                    "severity": "info",
                    "confidence": 1,
                    "payload": {"title": "File read", "description": "Synthetic execution log"},
                    "evidence": [
                        {
                            "location": "runtime.log",
                            "excerpt": '{"event":"read","path":"config.json"}',
                        }
                    ],
                }
            ]
            route.fulfill(response=response, json=report)

        page.route(f"**/api/reports/{REPORT}", edge_evidence)
        page.reload()
        page.wait_for_load_state("networkidle")
        page.locator(".signal-card").filter(has_text="Install script declaration").locator(
            ".signal-open"
        ).click()
        card = page.locator("#signal-dialog")
        expect(card.locator(".code-empty")).to_be_visible()
        expect(card.locator(".evidence-description")).to_have_text(
            "The package defines a postinstall script that runs after installation"
        )
        expect(card.locator(".signal-body > p")).to_have_count(0)
        expect(card.locator(".signal-notes")).to_contain_text("Code to check together")
        expect(card.locator(".signal-notes")).not_to_contain_text("fixture-bundler")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        page.get_by_role("button", name="Close signal details").click()
        page.locator(".detail-tabs").get_by_role("link", name="Dynamic analysis").click()
        page.locator(".signal-card").filter(has_text="File read").locator(".signal-open").click()
        observation = page.locator("#signal-dialog")
        expect(observation.get_by_role("heading", name="Observation log")).to_be_visible()
        expect(observation.locator(".rule-source-entry")).to_have_count(0)
        expect(observation.locator(".code-frame pre")).to_contain_text('"event":"read"')
        assert not errors, errors
        browser.close()
    print(
        "Report layout checks passed: four widths, both themes, keyboard scrolling, "
        "polling focus, missing/long evidence and DAST logs."
    )


if __name__ == "__main__":
    main()
