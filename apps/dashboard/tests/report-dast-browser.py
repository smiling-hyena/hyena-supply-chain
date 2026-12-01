# /// script
# dependencies = ["playwright"]
# ///
# pyright: reportMissingImports=false
"""Check synthetic DAST event summaries, exact review flags, and escaped source JSON."""

from __future__ import annotations

import os
import shutil

from playwright.sync_api import expect, sync_playwright

BASE = os.environ.get("HYENA_PREVIEW_URL", "http://127.0.0.1:8766")
REPORT = "a33acad1-e02b-5ba4-8a1e-f1a0c5c2fbeb"
MODULE_COUNT = 340
XSS_TEXT = '<img src=x onerror="window.__dastXss=1">'


def event(
    number: int,
    signal_type: str,
    detail,
    *,
    ecosystem: str = "npm",
    severity: str = "info",
    review_required: bool | None = False,
    phase: str = "install",
    time: str = "2026-09-27T03:00:00Z",
) -> dict:
    payload = {"ecosystem": ecosystem, "detail": detail, "phase": phase, "time": time}
    if review_required is not None:
        payload["severity_policy"] = {"review_required": review_required}
    return {
        "signal_id": f"00000000-0000-4000-8000-{number:012d}",
        "artifact_id": "743420d2-89eb-4e55-89d6-b8a49014f10c",
        "run_id": "3bdc790f-0e52-4f99-b5cd-1a656b473e04",
        "producer": {"schema_version": "1.0.0", "name": "synthetic-dast", "version": "1"},
        "signal_type": signal_type,
        "severity": severity,
        "confidence": 1.0,
        "payload_schema": "synthetic-dast/v1",
        "payload": payload,
        "evidence": [],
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

        events = [
            event(
                201,
                "dast.npm.process.execve",
                {
                    "pid": 0,
                    "ppid": 1,
                    "pathname": "/usr/bin/node",
                    "argv": ["node", "-e", "require('fixture-module')"],
                    "cwd": "/workspace/synthetic-package",
                },
                severity="critical",
                review_required=False,
            ),
            event(
                202,
                "dast.npm.process.execve",
                {
                    "pid": 23,
                    "ppid": 1,
                    "pathname": "/workspace/bin/missing",
                    "argv": ["missing-tool", "--fixture"],
                    "cwd": "/workspace/synthetic-package",
                    "exit_errorno": 2,
                    "exit_result": "synthetic ENOENT",
                },
                severity="info",
                review_required=True,
                phase="bin_probe",
            ),
            event(
                203,
                "dast.npm.gvisor_strace.chmod_attempt",
                {"pid": 24, "path": "bin/synthetic-tool", "mode": "0640", "harness": "False"},
                review_required=False,
            ),
            event(
                204,
                "dast.npm.gvisor_strace.chmod_result",
                {
                    "pid": 24,
                    "path": "bin/synthetic-tool",
                    "mode": "0640",
                    "succeeded": False,
                    "error": "synthetic permission error",
                },
                review_required=None,
            ),
            event(
                205,
                "dast.npm.env.get",
                {"pid": 25, "caller_file": "/pkg/index.js", "key": "SYNTHETIC_SERVICE_TOKEN"},
                severity="info",
                review_required=True,
            ),
            event(
                206,
                "dast.npm.dns.query",
                {"domain": "request.synthetic.invalid", "query_type": "A"},
                severity="critical",
                review_required=None,
            ),
            event(
                207,
                "dast.npm.network.sinkholed_request",
                {
                    "domain": XSS_TEXT,
                    "path": "/synthetic-collect",
                    "method": "POST",
                    "blocked": True,
                    "sinkholed": True,
                    "responded": True,
                    "status_code": 200,
                },
                severity="critical",
                review_required=False,
            ),
            event(
                208,
                "dast.pypi.process.process.exec",
                {
                    "pid": 40,
                    "stage": "probe:module",
                    "source": "gvisor",
                    "data": {
                        "comm": "python",
                        "exe": "/usr/bin/python3",
                        "argv": '"python3", "-c", "import fixture_module"',
                        "cwd": "/workspace/python-package",
                        "failed": True,
                        "errno": 2,
                        "error": "synthetic import error",
                    },
                },
                ecosystem="pypi",
                severity="info",
                review_required=False,
                phase="module_sweep",
            ),
        ]
        for index in range(MODULE_COUNT):
            events.append(
                event(
                    1000 + index,
                    "dast.npm.code.require",
                    {
                        "pid": 30 + index,
                        "specifier": f"synthetic-module-{index}",
                        "parent_module": "/pkg/index.js",
                    },
                    review_required=False,
                    phase="module_sweep",
                )
            )

        def synthetic_report(route) -> None:
            response = route.fetch()
            report = response.json()
            report["dast_signals"].update(
                outcome="succeeded",
                error=None,
                signals=events,
                execution={
                    "entry_point_kind": "script",
                    "entry_point_path": "/workspace/synthetic-package/index.js",
                    "entry_point_rationale": "synthetic fixture",
                    "install_succeeded": True,
                    "import_or_require_succeeded": False,
                    "stages": [
                        {"name": "install", "status": "succeeded", "event_count": 2},
                        {
                            "name": "module_sweep",
                            "status": "failed",
                            "event_count": 1,
                            "detail": "synthetic failure",
                        },
                    ],
                },
            )
            route.fulfill(response=response, json=report)

        page.route(f"**/api/reports/{REPORT}", synthetic_report)
        page.goto(f"{BASE}/#/report/{REPORT}?tab=dast&dast_view=events")
        page.wait_for_load_state("networkidle")
        rows = page.locator(".dast-event-list > a.dast-event-row[data-signal-open]")
        expect(rows).to_have_count(len(events))
        expect(page.locator(".dast-event-list img, .dast-event-list script")).to_have_count(0)

        process = page.locator(
            '.dast-event-row[href*="signal=00000000-0000-4000-8000-000000000201"]'
        )
        expect(process.locator(".dast-event-target")).to_contain_text("node")
        expect(process.locator(".dast-event-time")).to_be_visible()
        expect(process.locator(".dast-event-result")).to_contain_text("Result not recorded")
        expect(process.locator(".dast-review-flag")).to_have_count(0)
        failed = page.locator(
            '.dast-event-row[href*="signal=00000000-0000-4000-8000-000000000202"]'
        )
        expect(failed.locator(".dast-event-result")).to_contain_text("Failed")
        expect(failed.locator(".dast-review-flag")).to_contain_text("Review needed")
        unknown = page.locator(
            '.dast-event-row[href*="signal=00000000-0000-4000-8000-000000000206"]'
        )
        expect(unknown.locator(".dast-review-flag")).to_have_count(0)

        search = page.locator("#dast-search")
        search.fill("synthetic-module-339")
        expect(search).to_be_focused()
        expect(page.locator(".dast-event-list > .dast-event-row")).to_have_count(1)
        assert "dast_q=synthetic-module-339" in page.url
        expect(page.locator(".dast-event-list")).to_contain_text("synthetic-module-339")
        modules = page.locator('nav.type-tabs a[href*="type=module"]')
        expect(modules).to_be_visible()
        modules.click()
        expect(search).to_have_value("synthetic-module-339")
        expect(page.locator(".dast-event-list > .dast-event-row")).to_have_count(1)
        assert "type=module" in page.url and "dast_q=synthetic-module-339" in page.url
        search.fill("no-synthetic-event-matches-this")
        expect(page.locator(".dast-event-row")).to_have_count(0)
        search.fill("")
        expect(page.locator(".dast-event-list > .dast-event-row")).to_have_count(MODULE_COUNT)
        expect(search).to_have_value("")
        page.locator('nav.type-tabs a[href*="type=all"]').click()
        expect(page.locator(".dast-event-list > .dast-event-row")).to_have_count(len(events))

        # Execution information lists the recorded completed and incomplete stages.
        page.locator(".dast-execution-info[data-dast-execution]").click()
        execution_dialog = page.locator("#dialog")
        expect(
            execution_dialog.get_by_role("heading", name="Dynamic analysis run info")
        ).to_be_visible()
        expect(execution_dialog).to_contain_text("Completed steps")
        expect(execution_dialog).to_contain_text("Package install")
        expect(execution_dialog).to_contain_text("Steps not completed")
        expect(execution_dialog).to_contain_text("Module load test")
        expect(execution_dialog).to_contain_text("Failed")
        page.get_by_role("button", name="Close dialog").click()

        # Open a recorded sinkhole response, then switch between localized details and source JSON.
        sinkhole = page.locator(
            '.dast-event-row[href*="signal=00000000-0000-4000-8000-000000000207"]'
        )
        expect(sinkhole.locator(".dast-event-target")).to_contain_text(XSS_TEXT)
        expect(sinkhole).to_contain_text(XSS_TEXT)
        sinkhole.click()
        popup = page.locator("#signal-dialog")
        expect(popup).to_be_visible()
        details = popup.locator(".dast-observation-details")
        expect(details).to_be_visible()
        expect(details).to_contain_text("/synthetic-collect")
        expect(details).to_contain_text("POST")
        tabs = popup.locator(".dast-record-tabs")
        observation_tab = tabs.get_by_role("tab", name="Observations")
        raw_tab = tabs.get_by_role("tab", name="Raw JSON")
        expect(observation_tab).to_have_attribute("aria-selected", "true")
        expect(raw_tab).to_have_attribute("aria-selected", "false")
        raw_panel = popup.locator('[data-dast-panel="raw"]')
        expect(raw_panel).to_be_hidden()
        observation_tab.focus()
        page.keyboard.press("End")
        expect(raw_tab).to_have_attribute("aria-selected", "true")
        expect(raw_tab).to_be_focused()
        expect(raw_panel).to_be_visible()
        raw = popup.locator(".dast-original-json code")
        expect(raw).to_contain_text("<img src=x onerror=")
        expect(raw).to_contain_text("window.__dastXss=1")
        expect(raw_panel.locator("img,script")).to_have_count(0)
        expect(popup.locator(".dast-observation-details")).to_be_hidden()
        page.keyboard.press("Home")
        expect(observation_tab).to_have_attribute("aria-selected", "true")
        expect(details).to_be_visible()
        page.keyboard.press("ArrowRight")
        expect(raw_tab).to_have_attribute("aria-selected", "true")
        page.keyboard.press("ArrowLeft")
        expect(observation_tab).to_have_attribute("aria-selected", "true")
        expect(details.locator("img,script")).to_have_count(0)
        assert not errors, errors
        browser.close()
    print("DAST browser checks passed (event list, module filter, review flags and raw JSON).")


if __name__ == "__main__":
    main()
