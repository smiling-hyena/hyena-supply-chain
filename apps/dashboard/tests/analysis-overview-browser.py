# /// script
# dependencies = ["playwright"]
# ///
# pyright: reportMissingImports=false
"""Check the compact landing page using synthetic registration responses."""

from __future__ import annotations

import os
import re
import shutil
from urllib.parse import parse_qs, urlparse

from playwright.sync_api import expect, sync_playwright

BASE = os.environ.get("HYENA_PREVIEW_URL", "http://127.0.0.1:8766")
MAL_IDS = [
    "MAL-2026-11101",
    "MAL-2026-11102",
    "MAL-2026-11103",
    "MAL-2026-11104",
    "MAL-2026-11105",
    "MAL-2026-11106",
    "MAL-2026-11107",
    "MAL-2026-11108",
    "MAL-2026-11109",
]


def record(record_id: str, *, name: str | None = None, withdrawn: bool = False) -> dict:
    return {
        "id": record_id,
        "ecosystem": "npm",
        "name": name or f"fixture-{record_id[-2:]}",
        "versions": ["1.0.0"],
        "published_at": "2026-09-20T00:00:00Z",
        "url": "https://example.invalid/not-a-registration"
        if record_id == MAL_IDS[3]
        else f"https://github.com/ossf/malicious-packages/blob/main/osv/{record_id}.json",
        "withdrawn": withdrawn,
        "report_ids": [] if record_id == MAL_IDS[3] else ["report-" + record_id[-5:]],
    }


def query(page) -> dict[str, list[str]]:
    fragment = urlparse(page.url).fragment
    return parse_qs(fragment.partition("?")[2])


def response(state: dict) -> dict:
    records = [
        record(MAL_IDS[0], name="fixture-a"),
        record(MAL_IDS[0], name="fixture-a-shared"),  # Same MAL ID must count once.
        record(MAL_IDS[1]),
        record(MAL_IDS[2]),
        record(MAL_IDS[3]),
        *[record(record_id) for record_id in MAL_IDS[4 : state.get("mal_count", 4)]],
        record("MAL-2026-11999", withdrawn=True),
    ]
    status, total = state["registrations"], state.get("mal_count", 4)
    if status == "partial":
        records = records[:3]
        total = 2
    elif status == "unavailable":
        records = []
        total = None
    stats = {"packages": state["packages"], "reports": state["reports"], "required": 0}
    return {
        "scope": stats,
        "stats": stats,
        "total_reports": 4,
        "missing_collected": 0,
        "items": [
            {
                "report_id": f"recent-{i}",
                "name": name,
                "ecosystem": "pypi" if i == 1 else "npm",
                "version": "1.0.2",
                "created_at": "2026-09-29T00:15:00Z",
                "final_label": label,
            }
            for i, (name, label) in enumerate(
                [
                    ("@fixture/recent-package", "suspicious"),
                    ("fixture-python", "benign"),
                    ("fixture-very-long-package-name-for-mobile-layout", "malicious"),
                    *[(f"fixture-recent-{i}", "benign") for i in range(3, 9)],
                ]
            )
        ]
        if state.get("recent", True)
        else [],
        "trend": [
            {
                "date": f"2026-09-{i + 1:02}",
                "npm": 200,
                "pypi": 100,
                "malicious": i % 4,
                "suspicious": i % 3,
                "ecosystems": {
                    "npm": {"malicious": i % 4, "suspicious": i % 3},
                    "pypi": {"malicious": i % 3, "suspicious": i % 2},
                },
            }
            for i in range(30)
        ]
        if state.get("trend", "available") == "available"
        else (
            [
                {
                    "date": f"2026-09-{i + 1:02}",
                    "npm": 200,
                    "pypi": 100,
                    "malicious": 0,
                    "suspicious": 0,
                    "ecosystems": {
                        eco: {"malicious": 0, "suspicious": 0} for eco in ("npm", "pypi")
                    },
                }
                for i in range(30)
            ]
            if state.get("trend") == "empty"
            else None
        ),
        "insights": {
            "registrations": {
                "status": status,
                "records": records,
                "period_total": total,
                "total": total,
                "withdrawn_total": 1 if status != "unavailable" else None,
                "missing_published_at": 0 if status != "unavailable" else None,
            }
        },
    }


def main() -> None:
    state = {"registrations": "available", "packages": 4, "reports": 4}
    requests: list[str] = []
    errors: list[str] = []
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            headless=True,
            executable_path=shutil.which("google-chrome") or shutil.which("chromium"),
        )
        page = browser.new_page(viewport={"width": 1440, "height": 950})
        page.on("pageerror", lambda error: errors.append(str(error)))

        def overview(route) -> None:
            requests.append(route.request.url)
            route.fulfill(json=response(state))

        report_queries: list[str] = []

        def report_list(route) -> None:
            report_queries.append(route.request.url)
            route.fulfill(
                json={
                    "scope": {"packages": 0, "reports": 0, "required": 0},
                    "stats": {"packages": 0, "reports": 0, "required": 0},
                    "facets": {"packages": 0, "reports": 0, "required": 0},
                    "items": [],
                    "groups": [],
                    "total": 0,
                    "page": 1,
                    "limit": 50,
                }
            )

        page.route("**/api/dashboard/overview*", overview)
        page.route("**/api/dashboard/reports*", report_list)
        page.route("**/api/dashboard/packages*", report_list)
        # Stale period/ecosystem parameters must not scope MAL registrations.
        page.goto(f"{BASE}/#/overview?period=7&eco=npm")
        page.wait_for_load_state("networkidle")

        expect(page.locator(".brand")).to_contain_text("smiling hyena")
        expect(page.locator(".team-landing h1")).to_have_text("smiling hyena")
        assert page.locator(".team-landing p").first.inner_text().strip()
        expect(page).to_have_title("smiling hyena · Overview")
        header_logo = page.locator(".brand img")
        hero_logo = page.locator(".landing-hero img")
        expect(header_logo).to_have_count(1)
        expect(hero_logo).to_have_count(1)
        assert header_logo.get_attribute("src").endswith("assets/brands/smile-hyena-mark.svg")
        assert hero_logo.get_attribute("src").endswith("assets/brands/smile-hyena-mark.svg")
        expect(header_logo).to_have_attribute("alt", "")
        expect(hero_logo).to_have_attribute("aria-hidden", "true")
        cta = page.locator('.team-landing a[href^="#/reports"]').filter(has_text="View reports")
        expect(cta).to_be_visible()
        expect(page.locator(".landing-statistics")).to_have_count(0)
        expect(page.locator(".landing-trend-series")).to_have_count(2)
        expect(page.locator(".landing-trend-period")).to_have_text("Last 30 days")
        expect(page.locator(".landing-trend-series.npm h3")).to_have_text("npm")
        expect(page.locator(".landing-trend-series.pypi h3")).to_have_text("PyPI")
        graph_boxes = page.locator(".landing-trend-series").evaluate_all(
            """nodes => nodes.map(n => {
                const r=n.getBoundingClientRect();return {x:r.x,y:r.y,w:r.width};
            })"""
        )
        assert abs(graph_boxes[0]["y"] - graph_boxes[1]["y"]) < 1, graph_boxes
        assert graph_boxes[1]["x"] > graph_boxes[0]["x"] + graph_boxes[0]["w"], graph_boxes

        expect(page.locator(".npm .landing-trend-total.malicious")).to_have_text(
            "Malicious 43 reports"
        )
        expect(page.locator(".pypi .landing-trend-total.malicious")).to_have_text(
            "Malicious 30 reports"
        )
        expect(page.locator(".landing-chart-bar")).to_have_count(60)
        expect(page.locator(".landing-trend .suspicious")).to_have_count(0)
        expect(page.locator(".landing-trend")).not_to_contain_text("suspicious")
        for eco in ("npm", "pypi"):
            expect(page.locator(f".{eco} .landing-chart-day")).to_have_count(30)
            expect(page.locator(f".{eco} .landing-chart-date")).to_have_count(7)
            expect(page.locator(f".{eco} .landing-chart-date").first).to_have_text("09.01")
            expect(page.locator(f".{eco} .landing-chart-date").last).to_have_text("09.30")
        assert page.locator(".landing-chart-scroll").evaluate_all(
            "nodes => nodes.every(n => n.scrollWidth <= n.clientWidth + 1)"
        )
        assert page.evaluate("document.documentElement.scrollHeight") < 1650
        expect(page.locator('.npm .landing-chart-day[data-date="2026-09-01"]')).to_have_count(1)
        first_day = page.locator('.npm .landing-chart-day[data-date="2026-09-02"]')
        expect(first_day.locator(".landing-chart-value")).to_have_text(["1"])
        expect(first_day.locator(".landing-chart-date")).to_have_count(0)
        assert (
            first_day.locator(".landing-chart-bar").evaluate(
                "node => +node.getAttribute('y') + +node.getAttribute('height')"
            )
            == 140
        )
        assert (
            page.locator(".npm .landing-chart-day title").nth(1).text_content()
            == "2026-09-02 npm malicious 1 report"
        )
        records = page.locator(".landing-mal-list .landing-mal-record")
        expect(records).to_have_count(4)
        expect(page.locator(".overview-scope, [data-quick-filter]")).to_have_count(0)
        expect(page.locator(".insight-metrics, .insight-cases, .insight-latency")).to_have_count(0)

        recent = page.locator(".landing-recent-record")
        expect(recent).to_have_count(4)
        expect(recent.first).to_contain_text("@fixture/recent-package")
        expect(recent.first).to_contain_text("suspicious")
        expect(recent.first.locator("time")).to_have_text("2026.09.29 09:15")
        assert recent.first.get_attribute("href").startswith("#/report/recent-0?")
        assert "return=" in recent.first.get_attribute("href")
        expect(page.locator(".landing-all-link")).to_have_attribute(
            "href", "#/reports?period=all&eco=all&sort=newest"
        )
        left = page.locator(".landing-recent").bounding_box()
        right = page.locator(".landing-registrations").bounding_box()
        assert right["x"] > left["x"] + left["width"]
        assert abs(left["y"] - right["y"]) < 2
        assert all(row.bounding_box()["height"] < 85 for row in records.all())

        expect(page.locator("#landing-mal-title")).to_have_text("MAL ID registrations")
        registration_links = page.locator("a.landing-mal-record")
        expect(registration_links).to_have_count(4)
        for item in registration_links.all():
            href = item.get_attribute("href")
            assert href.startswith(
                (
                    "https://github.com/ossf/malicious-packages/blob/",
                    "https://osv.dev/vulnerability/",
                )
            ), href
            expect(item).to_have_attribute("target", "_blank")
            assert {"noopener", "noreferrer"} <= set(item.get_attribute("rel").split())
            expect(item).to_have_accessible_name(
                re.compile("View MAL registration source in a new tab")
            )
        expect(registration_links.last).to_have_attribute(
            "href", "https://osv.dev/vulnerability/" + MAL_IDS[3]
        )
        expect(page.locator(".landing-mal-record.unavailable")).to_have_count(0)
        cta.focus()
        expect(cta).to_be_focused()
        first_mal_link = records.first
        first_mal_link.focus()
        expect(first_mal_link).to_be_focused()

        for count in (6, 7, 9):
            state["mal_count"] = count
            page.reload()
            page.wait_for_load_state("networkidle")
            expect(records).to_have_count(count)
            expect(recent).to_have_count(count)
            left = page.locator(".landing-recent-list").bounding_box()
            right = page.locator(".landing-mal-list").bounding_box()
            assert abs(left["y"] - right["y"]) < 2
            assert abs(left["height"] - right["height"]) < 2

        # Partial data stays visibly partial; unavailable data never looks like zero records.
        state.update(registrations="partial", packages=None, reports=0)
        page.reload()
        page.wait_for_load_state("networkidle")
        expect(page.locator(".landing-mal-list .landing-mal-record")).to_have_count(2)
        expect(page.locator(".landing-status")).to_contain_text(
            "Only some registration records were checked"
        )
        expect(recent).to_have_count(3)

        state.update(registrations="unavailable", packages=None, reports=None)
        page.reload()
        page.wait_for_load_state("networkidle")
        expect(page.locator(".landing-status")).to_contain_text(
            "Could not load registration records"
        )
        expect(recent).to_have_count(3)

        state.update(registrations="available", mal_count=7)
        page.reload()
        page.wait_for_load_state("networkidle")
        expect(recent).to_have_count(7)

        for width in (390, 320):
            page.set_viewport_size({"width": width, "height": 844})
            for theme in ("light", "dark"):
                page.evaluate("theme => { document.documentElement.dataset.theme = theme; }", theme)
                expect(page.locator(".team-landing h1")).to_be_visible()
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), (
                    width,
                    theme,
                )
                colors = page.locator(".landing-chart-bar").evaluate_all(
                    "nodes => [getComputedStyle(nodes[0]).fill, getComputedStyle(nodes[1]).fill]"
                )
                assert colors[0] == colors[1], (theme, colors)
                expect(page.locator(".landing-trend-chart")).to_have_count(2)
                assert page.locator(".landing-trend-chart").evaluate_all(
                    """charts => charts.every(chart => {
                        const bounds=chart.getBoundingClientRect();
                        return [...chart.querySelectorAll('.landing-chart-date')].every(label => {
                            const box=label.getBoundingClientRect();
                            return box.left>=bounds.left-1 && box.right<=bounds.right+1;
                        });
                    })"""
                ), (width, theme)

                cta.focus()
                expect(cta).to_be_focused()

        state["trend"] = "empty"
        page.reload()
        page.wait_for_load_state("networkidle")
        expect(page.locator(".landing-chart-empty")).to_have_count(2)
        assert all(
            float(h) == 0
            for h in page.locator(".landing-chart-bar").evaluate_all(
                "nodes => nodes.map(n => n.getAttribute('height'))"
            )
        )
        state["trend"] = "unavailable"
        page.reload()
        page.wait_for_load_state("networkidle")
        expect(page.locator(".landing-trend-chart")).to_have_count(0)
        expect(page.locator(".landing-trend")).to_contain_text("Could not load the analysis trend")

        state["recent"] = False
        page.reload()
        page.wait_for_load_state("networkidle")
        expect(page.locator(".landing-recent-record")).to_have_count(0)
        expect(page.locator(".landing-recent")).to_contain_text("No packages analyzed yet")

        for url in requests:
            params = parse_qs(urlparse(url).query)
            assert params.get("period") == ["all"], url
            assert params.get("eco") == ["all"], url
        assert not errors, errors
        browser.close()


if __name__ == "__main__":
    main()
