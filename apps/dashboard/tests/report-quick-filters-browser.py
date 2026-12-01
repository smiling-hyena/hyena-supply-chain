# /// script
# dependencies = ["playwright"]
# ///
# pyright: reportMissingImports=false
"""Verify one-click report filters and detailed-filter query semantics."""

from __future__ import annotations

import os
import shutil
from urllib.parse import parse_qs, urlparse

from playwright.sync_api import expect, sync_playwright

BASE = os.environ.get("HYENA_PREVIEW_URL", "http://127.0.0.1:8766")


def query(page) -> dict[str, list[str]]:
    fragment = urlparse(page.url).fragment
    return parse_qs(fragment.partition("?")[2])


def settle_layout(page) -> None:
    page.evaluate(
        "() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))"
    )


def click_visible_summary(page, summary) -> None:
    # Locator.click() may scroll an expanded disclosure before clicking it.
    box = summary.bounding_box()
    assert box is not None and box["y"] >= 0
    page.mouse.click(box["x"] + 30, box["y"] + 20)
    settle_layout(page)


def position_summary(page, top: int) -> None:
    page.evaluate(
        """top => {
          const summary = document.querySelector('details.advanced-filters > summary');
          window.scrollTo(0, scrollY + summary.getBoundingClientRect().top - top);
        }""",
        top,
    )
    settle_layout(page)


def verify_filter_layout(page, route: str, width: int) -> None:
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(f"{BASE}/#/{route}?period=all")
    page.wait_for_load_state("networkidle")
    expect(page.locator(".result-toolbar .result-summary")).to_be_visible()
    details = page.locator("details.advanced-filters")
    summary = details.locator("summary")
    expect(details).not_to_have_attribute("open", "")
    measure = """() => {
      const box = selector => {
        const r = document.querySelector(selector).getBoundingClientRect();
        return [r.x, r.y, r.width, r.height];
      };
      return {
        search: box('.search-row'),
        verdict: box('.quick-filter-row'),
        verdictButtons: box('.quick-filter-group[aria-label="Final verdict"]'),
        summary: box('details.advanced-filters > summary'),
      };
    }"""
    position_summary(page, 160)
    before = page.evaluate(measure)
    before_scroll = page.evaluate("scrollY")
    assert before_scroll > 0, (route, width, before_scroll)
    assert before["search"][1] < before["verdict"][1] < before["summary"][1], before
    click_visible_summary(page, summary)
    expect(details).to_have_attribute("open", "")
    expect(details.locator(".advanced-filter-content")).to_be_visible()
    opened = page.evaluate(measure)
    assert page.evaluate("scrollY") == before_scroll, (route, width, "open")
    for key in before:
        assert all(abs(a - b) <= 1 for a, b in zip(before[key], opened[key], strict=True)), (
            route,
            width,
            key,
            before[key],
            opened[key],
        )
    content_top = details.locator(".advanced-filter-content").evaluate(
        "el => el.getBoundingClientRect().top"
    )
    assert content_top >= opened["summary"][1] + opened["summary"][3] - 1

    # Scroll farther while expanded: collapsing must not clamp a short page upward.
    position_summary(page, 120)
    before_close = page.evaluate(measure)
    before_close_scroll = page.evaluate("scrollY")
    click_visible_summary(page, summary)
    expect(details).not_to_have_attribute("open", "")
    assert page.evaluate("scrollY") == before_close_scroll, (route, width, "close")
    closed = page.evaluate(measure)
    for key in before_close:
        assert all(abs(a - b) <= 1 for a, b in zip(before_close[key], closed[key], strict=True)), (
            route,
            width,
            key,
            before_close[key],
            closed[key],
        )

    summary.evaluate("el => el.focus({preventScroll: true})")
    for key, expected_open in (("Space", True), ("Enter", False)):
        page.keyboard.press(key)
        settle_layout(page)
        assert details.evaluate("el => el.open") is expected_open
        assert page.evaluate("scrollY") == before_close_scroll, (route, width, key)

    # Temporary bottom space disappears when the user returns upward.
    page.evaluate("window.scrollTo(0, 0)")
    page.wait_for_function("document.getElementById('app').style.minHeight === ''")
    click_visible_summary(page, summary)
    expect(details).to_have_attribute("open", "")
    position_summary(page, 100)
    click_visible_summary(page, summary)
    expect(details).not_to_have_attribute("open", "")
    # Navigation must also discard any retained height.
    page.evaluate("location.hash = '#/overview'")
    page.wait_for_function("document.getElementById('app').style.minHeight === ''")


def main() -> None:
    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True,
            executable_path=shutil.which("google-chrome") or shutil.which("chromium"),
        )
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))

        page.goto(f"{BASE}/#/reports?period=30")
        page.wait_for_load_state("networkidle")
        period = page.get_by_role("group", name="Period")
        ecosystem = page.get_by_role("group", name="Ecosystem")
        verdict = page.get_by_role("group", name="Final verdict")
        expect(period.get_by_role("button", name="Last 30 days")).to_have_attribute(
            "aria-pressed", "true"
        )
        expect(ecosystem.get_by_role("button", name="All ecosystems")).to_have_attribute(
            "aria-pressed", "true"
        )
        expect(verdict.get_by_role("button", name="No information")).to_have_count(1)
        expect(verdict.get_by_role("button", name="Undecidable")).to_have_count(1)
        period_button = period.get_by_role("button", name="Last 7 days")
        period_button.focus()
        page.keyboard.press("Space")
        expect(period_button).to_have_attribute("aria-pressed", "true")
        expect(period_button).to_be_focused()
        assert query(page).get("period") == ["7"]
        ecosystem_button = ecosystem.get_by_role("button", name="npm", exact=True)
        ecosystem_button.focus()
        page.keyboard.press("Enter")
        expect(ecosystem_button).to_have_attribute("aria-pressed", "true")
        expect(ecosystem_button).to_be_focused()
        assert query(page).get("eco") == ["npm"]
        verdict_button = verdict.get_by_role("button", name="Malicious", exact=True)
        verdict_button.focus()
        page.keyboard.press("Space")
        expect(verdict_button).to_have_attribute("aria-pressed", "true")
        expect(verdict_button).to_be_focused()
        assert query(page).get("verdict") == ["malicious"]
        assert query(page).get("period") == ["7"]
        assert query(page).get("eco") == ["npm"]

        # Every less common verdict remains directly selectable, including unknown.
        for label in (
            "Benign",
            "Suspicious",
            "Insufficient evidence",
            "Undecidable",
            "No information",
        ):
            expect(verdict.get_by_role("button", name=label, exact=True)).to_be_visible()

        details = page.locator("details.advanced-filters")
        details.evaluate("el => { el.open = true; }")
        expect(details.locator("#date-basis-filter")).to_be_visible()
        expect(details.locator("#filter-risk_min")).to_be_visible()
        expect(details.locator("#filter-review")).to_be_visible()
        expect(details.locator("#filter-sast option[value=unknown]")).to_have_count(1)
        expect(details.locator("#filter-dast option[value=unknown]")).to_have_count(1)
        details.locator("#filter-review").select_option("pending")
        assert query(page).get("review") == ["pending"]
        expect(page.locator(".filter-chip").filter(has_text="Review status")).to_be_visible()

        # Custom dates and date basis remain under the same disclosure.
        page.goto(f"{BASE}/#/reports?period=30")
        page.wait_for_load_state("networkidle")
        details = page.locator("details.advanced-filters")
        details.evaluate("el => { el.open = true; }")
        details.get_by_role("button", name="Custom period").click()
        expect(details.locator("#date-from")).to_be_visible()
        expect(details.locator("#date-to")).to_be_visible()
        details.locator("#date-basis-filter").select_option("collected")
        assert query(page).get("date_basis") == ["collected"]
        details.locator("#date-from").fill("2026-09-01")
        assert query(page).get("period") == ["custom"]
        assert query(page).get("from") == ["2026-09-01"]

        # The review workspace now exposes status directly, outside report filters.
        page.goto(f"{BASE}/#/review?period=all")
        page.wait_for_load_state("networkidle")
        expect(page.locator("details.advanced-filters")).to_have_count(0)
        expect(page.locator(".review-work-verdicts .active")).to_have_text("Malicious")
        expect(page.locator(".review-work-status .active")).to_have_text("Pending")
        page.locator(".review-work-status").get_by_role("link", name="Done", exact=True).click()
        page.wait_for_load_state("networkidle")
        assert query(page).get("review") == ["completed"]

        page.set_viewport_size({"width": 390, "height": 844})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        for width in (1440, 390):
            for route in ("reports",):
                layout_page = browser.new_page()
                layout_page.on("pageerror", lambda error: errors.append(str(error)))
                verify_filter_layout(layout_page, route, width)
                layout_page.close()
        assert not errors, errors
        browser.close()
    print("Report quick filter checks passed (direct choices, detailed filters and mobile).")


if __name__ == "__main__":
    main()
