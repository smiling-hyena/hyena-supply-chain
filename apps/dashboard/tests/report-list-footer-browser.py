# /// script
# dependencies = ["playwright"]
# ///
# pyright: reportMissingImports=false
"""Verify list footers keep pagination and top totals without repeating result ranges."""

from __future__ import annotations

import os
import shutil

from playwright.sync_api import expect, sync_playwright

BASE = os.environ.get("HYENA_PREVIEW_URL", "http://127.0.0.1:8766")


def check_list(page, url: str, *, has_risk_note: bool = False) -> None:
    page.goto(f"{BASE}/{url}")
    page.wait_for_load_state("networkidle")
    footer = page.locator(".table-footer")
    expect(footer).to_have_count(1)
    expect(footer.locator("nav.pagination")).to_have_count(1)
    expect(footer.locator("span").filter(has_text="/")).to_have_count(0)
    expect(footer).not_to_contain_text(" reports")
    expect(footer).not_to_contain_text(" packages")
    expect(page.locator(".result-toolbar .result-summary")).to_be_visible()
    expect(page.locator(".list-footnote")).to_have_count(0)
    expect(footer.locator(".table-footer-note")).to_have_count(1 if has_risk_note else 0)
    previous = footer.get_by_role("button", name="Previous page")
    following = footer.get_by_role("button", name="Next page")
    expect(previous).to_be_disabled()
    expect(following).to_be_disabled()
    expect(footer.locator('.pagination [aria-current="page"]')).to_have_text("1")
    expect(previous).to_have_attribute("data-page", "0")
    expect(following).to_have_attribute("data-page", "2")


def main() -> None:
    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True,
            executable_path=shutil.which("google-chrome") or shutil.which("chromium"),
        )
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        check_list(page, "#/reports?sort=risk_desc", has_risk_note=True)
        check_list(page, "#/review")
        check_list(page, "#/reports?group=packages")
        browser.close()
    print("Report list footer checks passed (reports, review and package groups).")


if __name__ == "__main__":
    main()
