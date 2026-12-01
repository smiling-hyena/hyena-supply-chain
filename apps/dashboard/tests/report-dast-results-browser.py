# /// script
# dependencies = ["playwright"]
# ///
# pyright: reportMissingImports=false
"""Exercise the DAST results overview, detail tables, and missing-data states."""

from __future__ import annotations

import os
import shutil

from playwright.sync_api import expect, sync_playwright

BASE = os.environ.get("HYENA_PREVIEW_URL", "http://127.0.0.1:8766")
REPORT = "a33acad1-e02b-5ba4-8a1e-f1a0c5c2fbeb"


def section(status: str, data: dict | None, *, reason: str | None = None) -> dict:
    return {
        "status": status,
        "data": data,
        "totals": {},
        "truncated_paths": [],
        "reason": reason,
    }


def snapshot() -> dict:
    commands = [
        {
            "pid": index,
            "ppid": 1,
            "pathname": f"/synthetic/bin/tool-{index:03d}",
            "argv": ["node", "tool.js", f"--item={index:03d}"],
        }
        for index in range(121)
    ]
    modules = [f"synthetic-module-{index:03d}" for index in range(121)]
    sections = {
        "process": section("partial", {"commands": commands}, reason="synthetic partial data"),
        "filesystem": section("available", {"changed_paths": []}),
        "network": section(
            "available",
            {
                "dns_queries": [
                    {
                        "kind": "query",
                        "time": "2026-09-27T03:00:00Z",
                        "domain": "fixture.invalid",
                        "q_type": "A",
                    }
                ]
            },
        ),
        "env": section("unavailable", None, reason="section_not_recorded"),
        "code": section(
            "available",
            {
                "requires": [
                    {
                        "specifier": f"synthetic-code-module-{index:03d}",
                        "caller_file": "/pkg/index.js",
                    }
                    for index in range(121)
                ]
            },
        ),
        "coverage": section(
            "partial",
            {
                "module_sweep_loaded": 300,
                "module_sweep_enumerated": 241,
                "module_sweep": modules,
                "called_functions": [
                    {
                        "path": f"fixture.fn_{index:03d}",
                        "module": "fixture",
                        "outcome": "returned" if index < 3 else "exception",
                        "error": "synthetic error" if index >= 3 else None,
                    }
                    for index in range(121)
                ],
                "entry_point_attempts": [
                    {"kind": "module", "declared": "./index.js", "path": "index.js", "ok": True}
                ],
                "stages": [
                    {
                        "name": "install",
                        "status": "succeeded",
                        "started_at": "2026-09-27T03:00:00Z",
                        "ended_at": "2026-09-27T03:00:02Z",
                    }
                ],
                "pid_count_at_end": 0,
            },
            reason="synthetic coverage partial",
        ),
        "timing": section("available", {"body_sample_count": 0, "pid_count_at_end": 0}),
        "evasion": section("unavailable", None, reason="not_recorded"),
        "reputation": section("unavailable", None, reason="not_recorded"),
        "correlations": section(
            "partial",
            {"chains": [{"title": "Synthetic chain", "gap_seconds": 0, "verified": False}]},
        ),
    }
    return {
        "artifact_id": "743420d2-89eb-4e55-89d6-b8a49014f10c",
        "ecosystem": "npm",
        "source_run_id": "20260927-030000-4",
        "bundle_run_id": "3bdc790f-0e52-4f99-b5cd-1a656b473e04",
        "sections": sections,
    }


def main() -> None:
    context_payload = {
        "status": "partial",
        "source": "report",
        "snapshot": snapshot(),
        "reason": "synthetic partial sections",
    }
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            headless=True,
            executable_path=shutil.which("google-chrome") or shutil.which("chromium"),
        )
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        errors: list[str] = []
        page.on("pageerror", lambda error: errors.append(str(error)))

        def synthetic_report(route) -> None:
            response = route.fetch()
            report = response.json()
            dast = report["dast_signals"]
            dast["outcome"] = "succeeded"
            dast["error"] = None
            dast["execution"] = {
                "install_succeeded": True,
                "import_or_require_succeeded": True,
                "entry_point_path": "src/index.js",
                "entry_point_kind": "module",
                "fallback_used": True,
                "stages": [
                    {"name": "install", "status": "succeeded", "event_count": 7},
                    {"name": "module_sweep", "status": "partial", "event_count": 10},
                ],
                "call_coverage": {
                    "call_candidates": 10,
                    "calls_completed": 3,
                    "calls_exception": 7,
                },
            }
            summary = next(
                (signal for signal in dast["signals"] if signal["signal_type"] == "dast-summary"),
                None,
            )
            if summary is None:
                summary = {
                    "signal_type": "dast-summary",
                    "severity": "info",
                    "confidence": 1.0,
                    "payload": {},
                    "evidence": [],
                }
                dast.setdefault("signals", []).append(summary)
            summary["payload"].update(
                {
                    "run_id": "20260927-030000-4",
                    "install_succeeded": True,
                    "require_or_import_succeeded": True,
                    "entry_point": "src/index.js",
                    "entry_point_kind": "module",
                    "fallback_used": True,
                    "counts": {
                        "modules_loaded": 300,
                        "modules_enumerated": 241,
                        "call_candidates": 10,
                        "exported_functions_called": 3,
                        "calls_completed": 3,
                        "calls_exception": 7,
                    },
                    "module_sweep": [f"synthetic-module-{index:03d}" for index in range(121)],
                    "called_functions": [
                        {
                            "path": f"fixture.fn_{index:03d}",
                            "module": "fixture",
                            "outcome": "returned" if index < 3 else "exception",
                            "error": "synthetic error" if index >= 3 else None,
                        }
                        for index in range(121)
                    ],
                    "entry_point_attempts": [
                        {"kind": "module", "declared": "./index.js", "path": "index.js", "ok": True}
                    ],
                    "module_sweep_budget_exhausted": True,
                    "behavior_flow": {
                        "source": "correlations",
                        "chains": [
                            {
                                "title": (
                                    "Environment variable check, then connection to an external "
                                    "destination"
                                ),
                                "verified": True,
                                "confidence": 0.8,
                                "verified_by": ["time_order", "actor_lineage"],
                                "steps": [
                                    {
                                        "stage": "install",
                                        "time": "2026-10-03T00:00:00Z",
                                        "source": "env",
                                        "action": "bulk_access",
                                        "owner": "package",
                                        "pid": 41,
                                        "target": {"kind": "name", "value": "environment"},
                                    },
                                    {
                                        "stage": "install",
                                        "time": "2026-10-03T00:00:00.4Z",
                                        "source": "network",
                                        "action": "sinkholed_request",
                                        "target": {"kind": "domain", "value": "example.invalid"},
                                    },
                                ],
                                "signal": {
                                    "title": (
                                        "Environment info lookup, then attempted external send"
                                    ),
                                    "type": "env-to-network",
                                    "severity": "medium",
                                    "description": "Observed in a row from the same PID",
                                },
                                "decision": {
                                    "label": "suspicious",
                                    "cited": True,
                                    "reason": "The final verdict cites this signal as evidence",
                                },
                            },
                            {
                                "title": "Network activity after a file read",
                                "verified": False,
                                "verification_reason": "Could not confirm a common acting process",
                                "steps": [],
                                "signal": {
                                    "title": "Link candidate between file and network activity",
                                    "type": "Link candidate",
                                    "severity": "medium",
                                },
                                "decision": {
                                    "label": "suspicious",
                                    "cited": False,
                                    "reason": "Unverified link, excluded from the verdict evidence",
                                },
                            },
                        ],
                        "omitted_chains": 1,
                    },
                }
            )
            route.fulfill(response=response, json=report)

        page.route(
            f"**/api/reports/{REPORT}/dast-context",
            lambda route: route.fulfill(json=context_payload),
        )
        page.route(f"**/api/reports/{REPORT}", synthetic_report)
        page.goto(f"{BASE}/#/report/{REPORT}?tab=dast")
        page.wait_for_load_state("networkidle")

        expect(page.locator(".dast-results")).to_be_visible()
        expect(page.locator(".dast-result-tabs [data-dast-view]")).to_have_count(5)
        assert page.locator(".dast-result-tabs [data-dast-view]").evaluate_all(
            "nodes => nodes.map(node => node.dataset.dastView)"
        ) == ["overview", "process", "filesystem", "network", "more"]
        expect(page.locator(".dast-coverage")).to_be_visible()
        expect(page.locator(".dast-observation-overview .dast-observation-item")).to_have_count(3)
        expect(page.locator(".dast-observation-overview")).to_contain_text("Executable")
        expect(page.locator(".dast-behavior-flow .dast-flow-card")).to_have_count(2)
        expect(page.locator(".dast-behavior-flow")).to_contain_text("From log to verdict")
        expect(page.locator(".dast-behavior-flow .dast-flow-node")).to_have_count(6)
        expect(page.locator(".dast-behavior-flow .dast-flow-node.event")).to_have_count(2)
        expect(page.locator(".dast-behavior-flow .dast-flow-node.signal")).to_have_count(2)
        expect(page.locator(".dast-behavior-flow .dast-flow-node.decision")).to_have_count(2)
        expect(page.locator(".dast-behavior-flow")).to_contain_text("Link evidence check")
        expect(page.locator(".dast-behavior-flow")).to_contain_text("Link unverified")
        expect(page.locator(".dast-behavior-flow")).to_contain_text("Cited as verdict evidence")
        expect(page.locator(".dast-behavior-flow")).to_contain_text("Not used as verdict evidence")
        expect(page.locator(".dast-behavior-flow")).to_contain_text(
            "Could not confirm a common acting process"
        )
        expect(page.locator(".dast-behavior-flow")).to_contain_text("1 flow omitted")
        expect(page.locator(".coverage-modules .dast-coverage-value")).to_contain_text(
            "300 modules"
        )
        expect(page.locator(".coverage-modules .dast-coverage-value")).to_contain_text(
            "241 modules"
        )
        expect(page.locator(".coverage-calls .dast-coverage-value")).to_contain_text("3 calls")
        expect(page.locator(".coverage-calls .dast-coverage-value")).to_contain_text("10 calls")
        expect(page.locator(".coverage-calls")).to_contain_text("7 exceptions")
        expect(page.locator(".dast-fallback-note")).to_be_visible()

        # Each section presents its own availability: populated, complete zero, partial, or unknown.
        for view in ("process", "filesystem", "network"):
            page.locator(f'.dast-result-tabs a[data-dast-view="{view}"]').click()
            expect(page.locator(".dast-result-tabs a.active")).to_have_attribute(
                "data-dast-view", view
            )
            if view == "filesystem":
                expect(page.locator(".dast-data-empty")).to_contain_text(
                    "No entries are recorded in the stored result"
                )
            else:
                expect(page.locator(".dast-data-table")).to_be_visible()

        page.locator('.dast-result-tabs a[data-dast-view="more"]').click()
        expect(page.locator(".dast-more-tabs")).to_be_visible()
        assert page.locator(".dast-more-tabs [data-dast-view]").evaluate_all(
            "nodes => nodes.map(node => node.dataset.dastView)"
        ) == ["env", "code", "correlations", "events"]
        for view in ("env", "code", "correlations", "events"):
            page.locator(f'.dast-more-tabs a[data-dast-view="{view}"]').click()
            expect(page.locator(".dast-more-tabs a.active")).to_have_attribute(
                "data-dast-view", view
            )
            if view == "events":
                expect(page.locator(".dast-results")).to_be_visible()
            elif view == "env":
                expect(page.locator(".dast-data-empty")).to_contain_text("not stored or")
                expect(page.locator(".dast-data-empty")).not_to_contain_text("0 items")
            else:
                expect(page.locator(".dast-data-table")).to_be_visible()
            if view == "code":
                headers = page.locator(".dast-data-table thead th")
                expect(headers).to_have_count(2)
                header_text = headers.all_text_contents()
                assert "Record" not in header_text, header_text
                search = page.locator("#dast-results-search")
                search.fill("synthetic-code-module-120")
                expect(search).to_be_focused()
                expect(page.locator(".dast-data-table tbody tr")).to_have_count(1)
                expect(page.locator(".dast-data-table thead th")).to_have_text(header_text)
                search.fill("")

        # Search is URL-backed, retains focus, and pagination follows the filtered set.
        page.locator('.dast-result-tabs a[data-dast-view="process"]').click()
        search = page.locator("#dast-results-search")
        search.fill("tool-120")
        expect(search).to_be_focused()
        expect(page.locator(".dast-data-table tbody tr")).to_have_count(1)
        expect(page.locator(".dast-data-table")).to_contain_text("tool-120")
        expect(page).to_have_url(__import__("re").compile(r"dast_result_q=tool-120"))
        search.fill("")
        page.locator('[data-dast-results-page="2"]').click()
        expect(page.locator(".dast-table-pagination")).to_contain_text("Page 2 / 3")
        expect(page.locator(".dast-data-table tbody tr")).to_have_count(50)

        # The modal uses the same search and 50-row paging; close returns to the report view.
        page.locator('.dast-result-tabs a[data-dast-view="overview"]').click()
        modules_button = page.locator('[data-dast-detail="modules"]')
        modules_button.focus()
        modules_button.press("Enter")
        dialog = page.locator("#dialog")
        expect(dialog).to_be_visible()
        expect(dialog.locator(".dast-data-table tbody tr")).to_have_count(50)
        modal_search = dialog.locator("#dast-detail-search")
        modal_search.fill("synthetic-module-120")
        expect(modal_search).to_be_focused()
        expect(dialog.locator(".dast-data-table tbody tr")).to_have_count(1)
        modal_search.fill("")
        dialog.locator('[data-dast-modal-page="2"]').click()
        expect(dialog.locator(".dast-table-pagination")).to_contain_text("Page 2 / 3")
        page.get_by_role("button", name="Close dialog").click()
        expect(dialog).not_to_be_visible()
        expect(page.locator(".dast-coverage")).to_be_visible()

        # Coverage detail buttons are wired to the corresponding recorded datasets.
        for kind in ("calls", "entry", "stages", "timing"):
            page.locator(f'[data-dast-detail="{kind}"]').click()
            expect(page.locator("#dialog .dast-data-table")).to_be_visible()
            page.get_by_role("button", name="Close dialog").click()

        # Raw snapshot access stays available as a separate dialog.
        page.locator('.dast-result-tabs a[data-dast-view="process"]').click()
        page.locator('[data-dast-section-raw="process"]').click()
        expect(page.locator("#dialog")).to_contain_text("/synthetic/bin/tool-000")
        expect(page.locator("#dialog pre")).to_be_visible()
        page.get_by_role("button", name="Close dialog").click()

        # Narrow screens keep the table inside a keyboard-accessible scroll region.
        page.set_viewport_size({"width": 390, "height": 844})
        page.locator('.dast-result-tabs a[data-dast-view="process"]').click()
        table_region = page.locator(".dast-result-table-wrap")
        expect(table_region).to_be_visible()
        dimensions = table_region.evaluate(
            """el => {
                const rect = el.getBoundingClientRect();
                return {
                    left: rect.left,
                    right: rect.right,
                    client: el.clientWidth,
                    scroll: el.scrollWidth,
                    tab: el.getAttribute('tabindex'),
                };
            }"""
        )
        assert dimensions["left"] >= -1 and dimensions["right"] <= 391, dimensions
        assert dimensions["tab"] == "0", dimensions
        table_region.focus()
        expect(table_region).to_be_focused()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), (
            "page should not overflow horizontally"
        )

        # The empty state for a complete zero remains different from unavailable data.
        page.locator('.dast-result-tabs a[data-dast-view="filesystem"]').click()
        expect(page.locator(".dast-data-empty")).to_contain_text(
            "No entries are recorded in the stored result"
        )
        assert not errors, errors
        browser.close()


if __name__ == "__main__":
    main()
