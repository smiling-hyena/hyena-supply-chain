"""DAST presentation summarizes only recorded event data and preserves raw inputs."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def present(signals: list[dict]) -> tuple[list[dict], bool]:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is needed for dashboard presentation checks")
    program = """
        globalThis.$t=text=>text;
        globalThis.$tf=(text,...fields)=>text.replace(/\{(\d+)\}/g,(m,i)=>fields[i]);
        const fs=require('fs'),p=require('./apps/dashboard/assets/dast-presentation.js');
        const signals=JSON.parse(fs.readFileSync(0,'utf8'));
        const before=JSON.stringify(signals);
        const results=signals.map(signal=>p.describe(signal));
        process.stdout.write(JSON.stringify({results,unchanged:JSON.stringify(signals)===before}));
    """
    result = subprocess.run(
        [node, "-e", program],
        cwd=ROOT,
        input=json.dumps(signals),
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    )
    output = json.loads(result.stdout)
    return output["results"], output["unchanged"]


def field_text(description: dict) -> str:
    return "\n".join(str(field["value"]) for field in description["fields"])


def signal(
    signal_type: str,
    detail: object,
    *,
    ecosystem: str = "npm",
    severity: str = "critical",
    time: str | None = None,
    phase: str | None = None,
    review_required: bool | None = None,
) -> dict:
    payload = {"ecosystem": ecosystem, "detail": detail}
    if time is not None:
        payload["time"] = time
    if phase is not None:
        payload["phase"] = phase
    if review_required is not None:
        payload["severity_policy"] = {"review_required": review_required}
    return {
        "signal_id": f"synthetic-{signal_type}",
        "signal_type": signal_type,
        "severity": severity,
        "confidence": 1.0,
        "payload": payload,
    }


def test_npm_and_pypi_events_keep_recorded_process_and_target_details():
    signals = [
        signal(
            "dast.npm.process.execve",
            {
                "pid": 0,
                "ppid": 1,
                "pathname": "/usr/bin/node",
                "argv": ["node", "-e", "require('fixture-module')"],
                "cwd": "/workspace/synthetic-package",
            },
            time="2026-09-27T03:00:00Z",
            phase="install",
            review_required=False,
        ),
        signal(
            "dast.npm.process.execve",
            {
                "pid": 12,
                "pathname": "/workspace/bin/missing",
                "argv": ["missing-tool", "--synthetic"],
                "cwd": "/workspace/synthetic-package",
                "exit_errorno": 2,
                "exit_result": "synthetic ENOENT",
            },
            severity="info",
            review_required=True,
        ),
        signal(
            "dast.pypi.process.process.exec",
            {
                "type": "process.exec",
                "stage": "probe:module",
                "pid": 42,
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
            time="2026-09-27T03:01:00Z",
            phase="probe:module",
        ),
        signal(
            "dast.npm.gvisor_strace.chmod_attempt",
            {
                "pid": 7,
                "path": "bin/synthetic-tool",
                "mode": "0640",
                "harness": "False",
            },
        ),
        signal(
            "dast.npm.gvisor_strace.chmod_result",
            {
                "pid": 7,
                "path": "bin/synthetic-tool",
                "mode": "0640",
                "succeeded": False,
                "error": "permission denied in synthetic fixture",
            },
        ),
        signal(
            "dast.npm.code.require",
            {
                "pid": 7,
                "specifier": "fixture-module",
                "parent_module": "/pkg/index.js",
            },
            phase="module_sweep",
            review_required=False,
        ),
        signal(
            "dast.npm.env.get",
            {"pid": 7, "caller_file": "/pkg/index.js", "key": "SYNTHETIC_SERVICE_TOKEN"},
            severity="info",
            review_required=True,
        ),
    ]

    results, unchanged = present(signals)
    assert unchanged
    process, failed_process, pypi, chmod_attempt, chmod_result, module, env = results
    assert process["category"] == "process"
    assert "node" in field_text(process) and "fixture-module" in field_text(process)
    assert "0" in field_text(process)  # PID zero is a recorded value, not a missing value.
    assert "/workspace/synthetic-package" in field_text(process)
    assert any(field["kind"] == "code" for field in process["fields"])
    assert process["time"] == "2026-09-27T03:00:00Z"
    assert "install" in process["phase"].lower() or "install" in process["phase"]
    assert process["result"] is None
    assert "synthetic ENOENT" in field_text(failed_process)
    assert failed_process["result"]["label"] != "Result not recorded"
    assert pypi["category"] == "process"
    for value in ("python3", "/usr/bin/python3", "/workspace/python-package"):
        assert value in field_text(pypi)
    assert "synthetic import error" in field_text(pypi)
    assert pypi["result"]["label"] == "Failed"
    assert "0640" in field_text(chmod_attempt)
    assert "bin/synthetic-tool" in field_text(chmod_attempt)
    assert chmod_attempt["result"] is None
    assert "0640" in field_text(chmod_result)
    assert chmod_result["result"]["label"] == "Failed"
    assert "permission denied in synthetic fixture" in field_text(chmod_result)
    assert module["category"] == "module"
    assert "fixture-module" in field_text(module)
    assert "SYNTHETIC_SERVICE_TOKEN" in field_text(env)


def test_dns_request_and_sinkhole_result_are_presented_as_distinct_events():
    request = signal(
        "dast.npm.dns.query",
        {"domain": "synthetic.invalid", "query_type": "A", "stage": "install"},
    )
    sinkholed = signal(
        "dast.npm.network.sinkholed_request",
        {
            "domain": "synthetic.invalid",
            "path": "/collect",
            "method": "POST",
            "blocked": True,
            "sinkholed": True,
            "responded": True,
            "status_code": 200,
        },
    )
    results, unchanged = present([request, sinkholed])
    assert unchanged
    dns, network = results
    assert dns["category"] == "dns"
    assert network["category"] == "network"
    assert "synthetic.invalid" in field_text(dns)
    assert network["target"] == "synthetic.invalid"
    assert "/collect" in field_text(network)
    assert "analysis environment" in network["summary"] and "request" in network["summary"]
    assert "Sent to an external destination" not in network["summary"]
    assert dns["title"] != network["title"]
    assert dns["summary"] != network["summary"]


def test_malformed_truncated_and_unknown_details_fall_back_without_mutating_raw_data():
    malformed_excerpt = '{"pid":0,"argv":["node","-e"'
    malformed = signal(
        "dast.npm.process.execve",
        None,
    )
    malformed["evidence"] = [{"excerpt": malformed_excerpt}]
    truncated_excerpt = '{"comm":"python","argv":"python -c "'
    truncated_pypi = signal(
        "dast.pypi.process.process.exec",
        None,
        ecosystem="pypi",
    )
    truncated_pypi["payload"].pop("detail")
    truncated_pypi["evidence"] = [{"excerpt": truncated_excerpt}]
    unknown = signal(
        "dast.synthetic.unknown_event",
        {"raw": "<img src=x onerror=alert(1)>", "nested": {"value": "<script>fixture</script>"}},
    )
    unknown["evidence"] = [{"excerpt": json.dumps(unknown["payload"]["detail"])}]
    results, unchanged = present([malformed, truncated_pypi, unknown])
    assert unchanged
    for _raw, description in zip((malformed, truncated_pypi, unknown), results, strict=True):
        assert description["title"]
        assert description["summary"]
        assert isinstance(description["fields"], list)
        assert "result" in description
        assert "<script>fixture</script>" not in description["summary"]
    assert results[0]["category"] == "process" and results[0]["fields"] == []
    assert results[1]["category"] == "process" and results[1]["fields"] == []
    assert results[2]["category"] == "other" and results[2]["fields"] == []
    for description in results:
        assert description["result"] is None


def test_result_does_not_treat_false_empty_or_zero_error_fields_as_failure():
    descriptions, unchanged = present(
        [
            signal(
                "dast.npm.process.execve",
                {
                    "argv": ["node", "literal;argument"],
                    "error": False,
                    "errno": 0,
                    "exit_result": "",
                },
            ),
            signal(
                "dast.npm.network.connect_attempt", {"ip": "192.0.2.1", "error": False, "errno": 0}
            ),
            signal(
                "dast.npm.process.execve",
                {"pathname": "/bin/synthetic", "succeeded": True, "errno": "ENOENT"},
            ),
            signal("dast.npm.gvisor_strace.sleep_completed", {"succeeded": False, "success": True}),
        ]
    )
    assert unchanged
    assert descriptions[0]["result"] is None
    assert '"literal;argument"' in descriptions[0]["target"]
    assert descriptions[1]["result"]["tone"] == "neutral"
    assert descriptions[2]["result"]["tone"] == "failure"
    assert descriptions[3]["result"]["tone"] == "failure"
