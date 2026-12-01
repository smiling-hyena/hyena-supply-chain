# /// script
# dependencies = ["playwright"]
# ///
# pyright: reportMissingImports=false
"""Exercise the public wiki, catalog, deep links, and API-independent rendering."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

BASE = os.environ.get("HYENA_PREVIEW_URL", "http://127.0.0.1:8768")
ARTIFACTS = Path(__file__).resolve().parents[3] / "data/dashboard-wiki-check"


def main() -> None:
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True,
            executable_path=shutil.which("google-chrome") or shutil.which("chromium"),
        )
        page = browser.new_page(viewport={"width": 1440, "height": 1100})
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(f"{BASE}/preview.html#/overview")
        page.wait_for_load_state("networkidle")
        page.get_by_role("link", name="Pipeline wiki", exact=True).click()
        expect(page.locator("h1")).to_have_text("Pipeline overview")
        expect(page.locator('.sidebar [aria-current="page"]')).to_have_text("Pipeline wiki")
        # Only the selected chapter's children are exposed in the left navigation.
        nav = page.get_by_role("navigation", name="Pipeline docs", exact=True)
        for parent in ("static-analysis", "dynamic-analysis"):
            expect(nav.locator(f'a[href="#/pipeline/{parent}"]')).to_have_attribute(
                "aria-expanded", "false"
            )
            expect(nav.locator(f'a[href="#/pipeline/{parent}-npm"]')).to_be_hidden()
            expect(nav.locator(f'a[href="#/pipeline/{parent}-pypi"]')).to_be_hidden()
        for parent, other in (
            ("static-analysis", "dynamic-analysis"),
            ("dynamic-analysis", "static-analysis"),
        ):
            nav.locator(f'a[href="#/pipeline/{parent}"]').click()
            expect(nav.locator(f'a[href="#/pipeline/{parent}"]')).to_have_attribute(
                "aria-expanded", "true"
            )
            expect(nav.locator(f'a[href="#/pipeline/{parent}-npm"]')).to_be_visible()
            expect(nav.locator(f'a[href="#/pipeline/{other}-npm"]')).to_be_hidden()
            nav.locator(f'a[href="#/pipeline/{parent}-pypi"]').click()
            page.reload()
            expect(nav.locator(f'a[href="#/pipeline/{parent}"]')).to_have_attribute(
                "aria-expanded", "true"
            )
            expect(nav.locator(f'a[href="#/pipeline/{parent}-pypi"]')).to_have_attribute(
                "aria-current", "page"
            )
        page.goto(f"{BASE}/preview.html#/pipeline/overview")
        expect(page.locator(".page-footer")).to_have_count(0)
        expect(nav.locator('a[href="#/pipeline/dynamic-analysis-npm"]')).to_be_hidden()
        chapters = page.locator(".wiki-chapters a").evaluate_all(
            "links => links.map(link => link.getAttribute('href'))"
        )
        for chapter in chapters:
            page.goto(f"{BASE}/preview.html{chapter}")
            expect(page.locator(".wiki-article h1")).to_be_visible()
            expect(page.locator(".wiki-section")).not_to_have_count(0)
            expect(page.locator('.wiki-chapters [aria-current="page"]')).to_have_count(1)
            # The visible contents and the article must follow the same reading order.
            assert page.locator(".wiki-toc a:not(.wiki-toc-sub)").evaluate_all(
                "links => links.map(a => 'wiki-' + "
                "new URLSearchParams(a.hash.split('?')[1]).get('section'))"
            ) == page.locator(".wiki-article h2").evaluate_all(
                "headings => headings.map(h => h.id)"
            )

        # Diagram links open real chapters/sections, including by keyboard.
        for chapter in (
            "overview",
            "architecture",
            "static-analysis",
            "static-analysis-npm",
            "static-analysis-pypi",
            "dynamic-analysis",
            "dynamic-analysis-npm",
            "dynamic-analysis-pypi",
            "verdict",
            "data",
        ):
            page.goto(f"{BASE}/preview.html#/pipeline/{chapter}")
            figure = page.locator(".wiki-diagram")
            expect(figure).to_have_count(1)
            expect(figure.locator("svg desc")).not_to_be_empty()
            target = figure.locator("a.diagram-node").first
            destination = target.get_attribute("href")
            target.focus()
            page.keyboard.press("Enter")
            expect(page).to_have_url(f"{BASE}/preview.html{destination}")
            expect(page.locator("h1")).not_to_have_text("Document not found")
            if "section=" in destination:
                anchor = destination.split("section=")[1]
                expect(page.locator(f"#wiki-{anchor}")).to_be_focused()
        page.goto(f"{BASE}/preview.html#/pipeline/static-analysis?section=npm-2")
        expect(page.locator("#wiki-npm-2")).to_be_focused()
        expect(page.locator("#wiki-npm-2")).to_contain_text("Package entry point analysis")
        for width in (390, 320):
            page.set_viewport_size({"width": width, "height": 844})
            for chapter in (
                "overview",
                "architecture",
                "static-analysis",
                "static-analysis-npm",
                "static-analysis-pypi",
                "dynamic-analysis",
                "dynamic-analysis-npm",
                "dynamic-analysis-pypi",
                "verdict",
                "data",
            ):
                page.goto(f"{BASE}/preview.html#/pipeline/{chapter}")
                diagram = page.locator(".wiki-diagram-scroll")
                expect(diagram).to_have_count(1)
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                assert diagram.evaluate("node => node.scrollWidth > node.clientWidth")
        page.set_viewport_size({"width": 1440, "height": 1100})
        page.goto(f"{BASE}/preview.html#/pipeline/overview?section=flow")
        page.screenshot(path=str(ARTIFACTS / "pipeline-flow.png"))
        page.goto(f"{BASE}/preview.html#/pipeline/static-analysis?section=inspect")
        page.screenshot(path=str(ARTIFACTS / "sast-flow.png"))

        page.goto(f"{BASE}/preview.html#/pipeline/static-analysis")
        expect(page.locator(".wiki-article h2").first).to_have_attribute("id", "wiki-inspect")
        expect(page.locator(".sast-catalog")).to_have_count(0)
        expect(page.locator(".wiki-reading-paths a")).to_have_count(2)
        page.wait_for_function("window.scrollY === 0")
        page.screenshot(path=str(ARTIFACTS / "sast-common-page.png"))
        page.get_by_role("navigation", name="Static analysis docs").get_by_role(
            "link", name="4.2 PyPI", exact=True
        ).click()
        expect(page.locator("h1")).to_have_text("PyPI static analysis")
        expect(page.locator('.wiki-chapters [aria-current="page"]')).to_have_text("4.2PyPI")
        assert page.evaluate("""() => {
            const structure = document.querySelector('#wiki-scope');
            const catalog = document.querySelector('#wiki-rules');
            const relation = structure.compareDocumentPosition(catalog);
            return !!(relation & Node.DOCUMENT_POSITION_FOLLOWING);
        }""")
        page.locator('.wiki-toc a[href$="section=rules"]').click()
        expect(page.locator("#wiki-rules")).to_be_focused()
        expect(page.locator("#wiki-rules")).to_be_in_viewport()
        expect(page.locator(".catalog-rule")).to_have_count(25)
        page.locator("#rule-search").fill("environment variable")
        expect(page.locator(".catalog-rule")).not_to_have_count(0)
        expect(page.locator(".catalog-rule").first).to_contain_text("environment variable")
        for row in page.locator(".catalog-rule-meta").all():
            expect(row).to_contain_text("PyPI")
        query_url = page.url
        page.reload()
        expect(page.locator("#rule-search")).to_have_value("environment variable")
        expect(page.locator("h1")).to_have_text("PyPI static analysis")
        expect(page.locator("#wiki-rules")).to_be_in_viewport()
        assert page.url == query_url
        page.locator("#rule-search").fill("no-matching-synthetic-rule")
        expect(page.locator(".catalog-rule")).to_have_count(0)
        expect(page.locator(".catalog-empty")).to_be_visible()
        page.get_by_role("button", name="Reset", exact=True).click()
        expect(page.locator(".catalog-rule")).to_have_count(25)
        page.locator("#rule-category").select_option("coverage")
        expect(page.locator(".catalog-rule")).not_to_have_count(0)
        expect(page.locator(".catalog-rule").first).to_contain_text("Analysis scope")
        page.get_by_role("button", name="Reset", exact=True).click()
        first = page.locator(".catalog-rule").first.get_attribute("id")
        page.get_by_role("navigation", name="Rule list pages").get_by_role(
            "button", name="Next", exact=True
        ).click()
        assert page.locator(".catalog-rule").first.get_attribute("id") != first
        expect(page.locator(".catalog-paging")).to_contain_text("2 /")
        page.locator(".catalog-rule summary").first.click()
        expect(page.locator(".catalog-rule[open]")).to_have_count(1)
        page.locator(".catalog-rule[open] .text-link").click()
        expect(page.locator(".catalog-rule[open]")).to_have_count(1)
        page.reload()
        expect(page.locator(".catalog-rule[open]")).to_have_count(1)

        for ecosystem in ("npm", "pypi"):
            page.goto(f"{BASE}/preview.html#/pipeline/static-analysis-{ecosystem}")
            expect(page.locator("#rule-eco")).to_have_count(0)
            expected = page.evaluate(
                "eco => window.HyenaSastCatalogData.rules.filter(r => r.ecosystems.includes(eco))"
                ".map(r => r.id)",
                ecosystem,
            )
            seen = []
            while True:
                seen.extend(
                    page.locator(".catalog-rule").evaluate_all(
                        "rows => rows.map(row => row.id.replace(/^rule-/, ''))"
                    )
                )
                next_page = page.locator(".catalog-paging").get_by_role(
                    "button", name="Next", exact=True
                )
                if next_page.is_disabled():
                    break
                next_page.click()
            assert seen == expected
            page.get_by_role("button", name="Reset", exact=True).click()
            expect(page).to_have_url(f"{BASE}/preview.html#/pipeline/static-analysis-{ecosystem}")
        page.goto(f"{BASE}/preview.html#/pipeline/static-analysis-npm")
        page.screenshot(path=str(ARTIFACTS / "sast-npm-page.png"))
        page.get_by_role("navigation", name="Static analysis docs").get_by_role(
            "link", name="4.2 PyPI", exact=True
        ).click()
        expect(page.locator("h1")).to_have_text("PyPI static analysis")
        page.screenshot(path=str(ARTIFACTS / "sast-pypi-page.png"))
        page.go_back()
        expect(page.locator("h1")).to_have_text("npm static analysis")
        page.goto(f"{BASE}/preview.html#/pipeline/static-analysis?rule_eco=pypi&rule_q=environment")
        expect(page.locator("h1")).to_have_text("PyPI static analysis")
        expect(page.locator("#rule-search")).to_have_value("environment")
        expect(page.locator("#wiki-rules")).to_be_in_viewport()
        page.goto(f"{BASE}/preview.html#/pipeline/static-analysis-npm?rule=py-download-and-execute")
        expect(page.locator("h1")).to_have_text("PyPI static analysis")
        expect(page.locator("#rule-py-download-and-execute")).to_have_attribute("open", "")

        page.goto(f"{BASE}/preview.html#/pipeline/dynamic-analysis?section=states")
        expect(page.locator("#wiki-states")).to_be_focused()
        page.get_by_role("navigation", name="Previous and next pages").get_by_role(
            "link", name="Next page"
        ).click()
        expect(page.locator("h1")).to_have_text("npm dynamic analysis")
        page.go_back()
        expect(page.locator("#wiki-states")).to_be_focused()
        page.goto(f"{BASE}/preview.html#/pipeline/dynamic-analysis")
        page.get_by_role("navigation", name="Dynamic analysis docs").get_by_role(
            "link", name="5.1 npm", exact=True
        ).click()
        expect(page.locator("h1")).to_have_text("npm dynamic analysis")
        expect(page.locator("article")).to_contain_text("require-probe.json")
        page.screenshot(path=str(ARTIFACTS / "dast-npm-page.png"))
        page.get_by_role("navigation", name="Dynamic analysis docs").get_by_role(
            "link", name="5.2 PyPI", exact=True
        ).click()
        expect(page.locator("h1")).to_have_text("PyPI dynamic analysis")
        expect(page.locator("article")).to_contain_text("--help")
        expect(page.locator("article")).to_contain_text("report.json")
        page.screenshot(path=str(ARTIFACTS / "dast-pypi-page.png"))
        page.goto(f"{BASE}/preview.html#/pipeline/unknown-document")
        expect(page.locator("h1")).to_have_text("Document not found")
        page.goto(f"{BASE}/preview.html#/pipeline/static-analysis?rule=unknown-rule")
        expect(page.locator("#catalog-results")).to_contain_text("Not in the current list")

        page.goto(f"{BASE}/preview.html#/pipeline/static-analysis?rule=py-download-and-execute")
        page.screenshot(path=str(ARTIFACTS / "sast-rule-desktop.png"))
        for width in (390, 320):
            page.set_viewport_size({"width": width, "height": 844})
            page.goto(f"{BASE}/preview.html#/pipeline/static-analysis-npm")
            page.reload()
            expect(page.locator("h1")).to_be_visible()
            page.get_by_role("button", name="Open or close menu").click()
            expect(page.locator(".sidebar.open")).to_be_visible()
            page.keyboard.press("Escape")
            expect(page.locator(".sidebar.open")).to_have_count(0)
            page.locator(".catalog-rule summary").first.focus()
            page.keyboard.press("Enter")
            expect(page.locator(".catalog-rule[open]")).to_have_count(1)
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), (
                f"Horizontal overflow at {width}px"
            )
        page.get_by_role("button", name="Switch to dark mode").click()
        expect(page.locator("html")).to_have_attribute("data-theme", "dark")
        page.screenshot(path=str(ARTIFACTS / "sast-rule-mobile-dark.png"))

        # The served page must be readable before authentication or report requests succeed.
        live = browser.new_page()
        api_calls = []
        live.on(
            "request",
            lambda request: api_calls.append(request.url) if "/api/" in request.url else None,
        )
        live.on("pageerror", lambda error: errors.append(str(error)))
        live.route("**/api/**", lambda route: route.abort())
        live.goto(f"{BASE}/index.html#/pipeline/static-analysis")
        live.wait_for_load_state("networkidle")
        expect(live.locator(".catalog-rule")).to_have_count(0)
        expect(live.locator(".wiki-diagram")).to_have_count(1)
        live.goto(f"{BASE}/index.html#/pipeline/static-analysis-npm")
        expect(live.locator(".catalog-rule")).to_have_count(25)
        assert not api_calls, api_calls
        live.goto(f"{BASE}/index.html#/reports")
        expect(live.locator("h1")).to_have_text("Could not load the report")
        live.get_by_role("link", name="Pipeline wiki", exact=True).click()
        expect(live.locator("h1")).to_have_text("Pipeline overview")
        assert not errors, errors
        browser.close()
    print(
        "Pipeline wiki checks passed: chapters, rules, filters, links, mobile, dark and API errors."
    )


if __name__ == "__main__":
    main()
