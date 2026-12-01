# /// script
# dependencies = ["playwright"]
# ///
# pyright: reportMissingImports=false
"""Overview details use accessible dialogs with history, focus and stable background scroll."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

BASE = os.environ.get("HYENA_PREVIEW_URL", "http://127.0.0.1:8766")
REPORT = "a33acad1-e02b-5ba4-8a1e-f1a0c5c2fbeb"


def main() -> None:
    output = Path("data/report-overview-dialog-browser")
    output.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True, executable_path=shutil.which("google-chrome") or shutil.which("chromium")
        )
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(f"{BASE}/#/report/{REPORT}?tab=summary")
        expect(page.locator("[data-report-info-open]")).to_have_count(2)
        expect(page.locator("[data-report-info-open=profile]")).to_have_count(0)
        expect(page.locator("[data-report-info-open=pipeline]")).to_have_count(0)
        expect(page.locator("main details")).to_have_count(0)
        popup = page.locator("#report-info-dialog")
        titles = {
            "releases": "Release information and history",
            "metadata": "File and report information",
        }
        for kind, title in titles.items():
            trigger = page.locator(f"[data-report-info-open={kind}]")
            trigger.scroll_into_view_if_needed()
            trigger.focus()
            origin_hash, origin_y = page.evaluate("[location.hash,scrollY]")
            trigger.press("Enter")
            expect(popup).to_be_visible()
            expect(popup.get_by_role("heading", name=title, exact=True)).to_be_focused()
            assert page.evaluate("document.body.classList.contains('report-info-is-open')")
            expect(page.locator("main details")).to_have_count(0)
            for _ in range(8):
                page.keyboard.press("Tab")
                assert page.evaluate(
                    "document.activeElement===document.body||document.getElementById('report-info-dialog').contains(document.activeElement)"
                )
            if kind == "releases":
                expect(popup.locator(".current-release")).to_have_count(1)
                expect(popup).to_contain_text("33 days")
            elif kind == "metadata":
                expect(popup).to_contain_text(REPORT)
                expect(popup.locator("[data-copy-hash]")).to_have_count(1)
                page.evaluate(
                    "Object.defineProperty(navigator,'clipboard',{value:undefined,configurable:true})"
                )
                popup.locator("[data-copy-hash]").click()
                expect(page.locator("#toast")).to_have_text("SHA-256 copied")
            page.screenshot(path=str(output / f"{kind}-1440.png"))
            if kind == "releases":
                page.keyboard.press("Escape")
            elif kind == "metadata":
                page.go_back()
            else:
                popup.get_by_role("button", name="Close details").click()
            expect(popup).not_to_be_visible()
            expect(trigger).to_be_focused()
            assert page.evaluate("location.hash") == origin_hash
            restored_y = page.evaluate("scrollY")
            assert abs(restored_y - origin_y) < 3, (kind, origin_y, restored_y)
            assert not page.evaluate("document.body.classList.contains('report-info-is-open')")

        # Browser forward restores the dialog; a pasted URL closes on the report itself.
        page.go_forward()
        expect(popup).to_be_visible()
        expect(
            popup.get_by_role("heading", name="File and report information", exact=True)
        ).to_be_visible()
        page.mouse.click(8, 8)
        expect(popup).not_to_be_visible()
        page.goto(f"{BASE}/#/report/{REPORT}?tab=summary&detail=metadata")
        page.reload()
        expect(popup).to_be_visible()
        popup.get_by_role("button", name="Close details").click()
        expect(popup).not_to_be_visible()
        assert "detail=" not in page.url
        expect(page.locator(".detail-tab.active")).to_have_text("Overview")

        # A data refresh must keep the active dialog and its reading position.
        page.set_viewport_size({"width": 1440, "height": 600})
        page.locator("[data-report-info-open=releases]").click()
        expect(
            popup.get_by_role("heading", name="Release information and history", exact=True)
        ).to_be_visible()
        body = popup.locator(".report-info-body")
        body.focus()
        page.keyboard.press("End")
        page.wait_for_function(
            "e=>Math.abs(e.scrollTop-(e.scrollHeight-e.clientHeight))<2",
            arg=body.element_handle(),
        )
        saved_scroll = body.evaluate("e=>{e.scrollTop=150;return e.scrollTop}")
        assert saved_scroll > 0
        awaitable = "async()=>{await window.HyenaData.refresh();}"
        page.evaluate(awaitable)
        expect(popup).to_be_visible()
        actual_scroll = body.evaluate("e=>e.scrollTop")
        assert abs(actual_scroll - saved_scroll) < 2, (saved_scroll, actual_scroll)
        page.keyboard.press("Escape")

        for width in (390, 320):
            page.set_viewport_size({"width": width, "height": 844})
            for kind in titles:
                page.locator(f"[data-report-info-open={kind}]").click()
                expect(popup).to_be_visible()
                assert popup.evaluate("e=>e.scrollWidth<=e.clientWidth+1")
                assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
                page.screenshot(path=str(output / f"{kind}-{width}.png"))
                page.keyboard.press("Escape")
                expect(popup).not_to_be_visible()
        # A related version's file details must also open in a dialog and return here.
        page.set_viewport_size({"width": 1440, "height": 1000})
        peer_id = page.evaluate(
            """id=>{
            const report=HyenaModel.REPORTS.find(r=>r.id===id);
            const peer=HyenaModel.REPORTS.find(r=>r.id!==id&&r.name===report.name);
            peer.artifactVariants=true;
            dispatchEvent(new HashChangeEvent('hashchange'));
            return peer.id;
        }""",
            REPORT,
        )

        def variant_context(route):
            response = route.fetch()
            data = response.json()
            rows = [*data["items"], data.get("report"), data.get("latest")]
            for row in rows:
                if row and row.get("report_id") == peer_id:
                    row["artifact_variants"] = True
            route.fulfill(response=response, json=data)

        page.route("**/api/dashboard/reports/*/context?*", variant_context)
        page.evaluate("async()=>{await window.HyenaData.refresh();}")
        expect(page.locator("main details")).to_have_count(0)
        peer_link = page.locator(f"#artifact-info-{peer_id}")
        peer_link.click()
        expect(popup).to_be_visible()
        expect(popup).to_contain_text(peer_id)
        page.keyboard.press("Escape")
        expect(popup).not_to_be_visible()
        assert page.evaluate("location.hash").startswith(f"#/report/{REPORT}")
        expect(peer_link).to_be_focused()
        assert not errors, errors
        browser.close()
    print("Overview dialogs passed: two sections, history, focus, scrolling, refresh and mobile")


if __name__ == "__main__":
    main()
