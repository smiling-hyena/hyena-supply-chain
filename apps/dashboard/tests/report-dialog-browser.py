# /// script
# dependencies = ["playwright"]
# ///
# pyright: reportMissingImports=false
"""Verify evidence dialog navigation and focus against the synthetic report API."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

BASE = os.environ.get("HYENA_PREVIEW_URL", "http://127.0.0.1:8766")
REPORT = "a33acad1-e02b-5ba4-8a1e-f1a0c5c2fbeb"


def main() -> None:
    output = Path("data/report-dialog-browser")
    output.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True, executable_path=shutil.which("google-chrome") or shutil.which("chromium")
        )
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        errors, rule_requests = [], []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.on(
            "request",
            lambda r: rule_requests.append(r.url) if "/sast-rules/" in r.url else None,
        )
        page.goto(f"{BASE}/#/report/{REPORT}?tab=sast")
        page.wait_for_load_state("networkidle")
        row = page.locator(".signal-open").filter(has_text="Install script declaration")
        expect(row).to_have_count(1)
        expect(row).not_to_contain_text("install-lifecycle-trigger")
        expect(page.get_by_role("button", name="Expand all")).to_have_count(0)
        assert not rule_requests
        for width in (320, 390, 1440):
            page.set_viewport_size({"width": width, "height": 1000})
            cards = page.locator(".signal-list .signal-card")
            heights = cards.evaluate_all(
                "nodes => nodes.map(n => n.getBoundingClientRect().height)"
            )
            assert max(heights) - min(heights) <= 1, heights
            title_offsets = cards.evaluate_all("""nodes => nodes.map(n =>
                n.querySelector('.signal-title').getBoundingClientRect().top
                - n.getBoundingClientRect().top)
            """)
            assert max(title_offsets) - min(title_offsets) <= 1, title_offsets
            assert cards.evaluate_all(
                "nodes => nodes.every(n => parseFloat(getComputedStyle(n).borderBottomWidth) === 0)"
            )
            expect(page.locator(".signal-list")).not_to_contain_text("View evidence")
            page.locator(".signal-list").screenshot(path=str(output / f"list-rows-{width}.png"))
        row.scroll_into_view_if_needed()
        position = page.evaluate("scrollY")
        page.screenshot(path=str(output / "list-desktop.png"))
        row.click()
        popup = page.locator("#signal-dialog")
        expect(popup).to_be_visible()
        expect(page.locator("#signal-dialog-title")).to_be_focused()
        expect(popup).not_to_contain_text("Signal confidence")
        expect(popup.locator(".evidence-snippet .code-title")).to_have_text("package.json")
        expect(popup.locator(".matched-line .line-number")).to_have_text("5")
        expect(popup.locator(".rule-code").first).to_be_visible(timeout=20000)
        assert len(rule_requests) == 1
        first_url = page.url
        page.screenshot(path=str(output / "detail-desktop.png"))

        # Native dialogs allow focus into browser chrome, but never into the inert page.
        for _ in range(12):
            page.keyboard.press("Tab")
            assert popup.evaluate(
                "el => !document.hasFocus() || el.contains(document.activeElement)"
            )
        page.get_by_role("button", name="Next signal").click()
        expect(page.locator("#signal-dialog-title")).to_have_text("Environment variable access")
        expect(popup.locator(".rule-code").first).to_be_visible()
        second_url = page.url
        assert first_url != second_url
        assert len(rule_requests) == 2

        # Changing evidence replaces the modal entry; Back returns to the original list.
        page.go_back()
        expect(popup).not_to_be_visible()
        expect(row).to_be_focused()
        assert abs(page.evaluate("scrollY") - position) <= 1
        page.go_forward()
        expect(popup).to_be_visible()
        expect(page.locator("#signal-dialog-title")).to_have_text("Environment variable access")
        page.keyboard.press("Escape")
        expect(popup).not_to_be_visible()
        expect(row).to_be_focused()

        # A click outside closes it, and a direct/reloaded link does not leave the report.
        row.click()
        expect(popup).to_be_visible()
        page.mouse.click(5, 5)
        expect(popup).not_to_be_visible()
        page.goto(first_url)
        expect(popup).to_be_visible()
        page.reload()
        expect(popup.locator(".rule-code").first).to_be_visible()
        popup.locator(".rule-code").first.evaluate("el => el.dataset.readingMarker='keep'")
        page.evaluate("window.HyenaData.refresh()")
        expect(popup.locator(".rule-code").first).to_have_attribute("data-reading-marker", "keep")
        page.get_by_role("button", name="Close signal details").click()
        expect(popup).not_to_be_visible()
        assert "signal=" not in page.url and REPORT in page.url

        # The sibling list respects filters, and closing preserves those filters.
        page.locator("#severity-filter").select_option("low")
        row.click()
        expect(page.get_by_role("button", name="Next signal")).to_be_enabled()
        page.get_by_role("button", name="Close signal details").click()
        expect(page.locator("#severity-filter")).to_have_value("low")
        page.locator("#signal-type-filter").select_option("install")
        expect(page.locator(".signal-card")).to_have_count(1)
        row.click()
        expect(page.get_by_role("button", name="Next signal")).to_be_disabled()
        page.get_by_role("button", name="Close signal details").click()

        # Citations live in the decision tab and return focus to their source.
        page.goto(f"{BASE}/#/report/{REPORT}?tab=summary")
        expect(page.locator(".evidence-entry")).to_have_count(0)
        expect(page.locator("main [data-signal-open]")).to_have_count(0)
        page.get_by_role("link", name="Verdict", exact=True).click()
        citation = page.locator(".decision-shared a.citation, .compare-card.final a.citation").first
        citation.click()
        expect(popup).to_be_visible()
        expect(page.locator(".detail-tab.active")).to_contain_text("Verdict")
        page.get_by_role("button", name="Close signal details").click()
        expect(citation).to_be_focused()
        expect(page.locator(".detail-tab.active")).to_contain_text("Verdict")
        citation.click()
        popup.get_by_role("link", name="View verdict details").click()
        expect(popup).not_to_be_visible()
        assert "tab=decision" in page.url

        # Failed source requests can be retried without closing or losing package evidence.
        attempts = 0

        def fail_once(route):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                route.abort()
            else:
                route.continue_()

        page.route("**/sast-rules/*", fail_once)
        page.goto(first_url)
        page.reload()  # Discard the in-memory source cache.
        expect(popup.get_by_role("button", name="Reload")).to_be_visible()
        expect(popup.locator(".matched-line")).not_to_have_count(0)
        popup.get_by_role("button", name="Reload").click()
        expect(popup.locator(".rule-code").first).to_be_visible()
        assert attempts == 2

        for theme in ("light", "dark"):
            page.evaluate("t => document.documentElement.dataset.theme=t", theme)
            page.set_viewport_size({"width": 390, "height": 844})
            expect(popup).to_be_visible()
            assert popup.evaluate("el => el.clientWidth === innerWidth")
            assert popup.evaluate("el => el.scrollWidth <= el.clientWidth")
            page.screenshot(path=str(output / f"detail-mobile-{theme}.png"))
        page.keyboard.press("Escape")
        expect(popup).not_to_be_visible()
        assert not errors, errors
        browser.close()
    print("Evidence dialog checks passed: history, deep links, focus, filters, retry and mobile.")


if __name__ == "__main__":
    main()
