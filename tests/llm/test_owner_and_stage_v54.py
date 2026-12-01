"""Policy v54: a chain is the package's, in one stage.

With a registry front on, dependencies install for real: their scripts run, installs take
seconds, and the sandbox records far more around the package. The rules read three things
that the extractor already tells apart:

* the stage (`trigger`) -- a postinstall shell paired with a request the CLI or its SDK
  made later under the require probe;
* the owner -- a request and DNS query a dependency's install script made, and environment
  enumerations by the installer's node-gyp and a dependency's `rc`;
* the harness -- its own `node -e` cited as the code that ran.

Plus a vendored copy of `debug` reading its switches.
"""

from __future__ import annotations

from typing import Any

from hyena_contracts import VerdictLabel
from hyena_llm import apply_verified_adjudication_with_records

from tests.llm.test_chain_bounds_v19 import _rules
from tests.llm.test_local import make_input
from tests.llm.test_observed_chains import _dast_signal, _raw_verdict, _summary_with

TO_NETWORK = "DAST_OBSERVED_SHELL_SPAWN_TO_NETWORK"
ATTEMPT = "DAST_OBSERVED_SHELL_SPAWN_TO_NETWORK_ATTEMPT"
ENV_RULE = "DAST_OBSERVED_SENSITIVE_SOURCE_TO_NETWORK"
DROP_RULE = "DAST_OBSERVED_DROP_THEN_EXEC"


def _add(value, signal_type: str, detail: dict[str, Any], **stamps: str):
    signal = _dast_signal(value, signal_type=signal_type, payload={"detail": detail, **stamps})
    value.dast_signals.signals.append(signal)
    return signal


def _shell_and_request(shell_stage: str | None, request_stage: str | None):
    value, _ = make_input()
    _summary_with(value, shell_spawns=1, sinkholed_requests=1, sensitive_requires=1)
    shell_stamps = {"owner": "package", "trigger": shell_stage} if shell_stage else {}
    request_stamps = {"owner": "unknown", "trigger": request_stage} if request_stage else {}
    _add(
        value,
        "dast.npm.process.execve",
        {"pid": 121, "ppid": 26, "argv": ["sh", "-c", "node ./postinstall.mjs"]},
        **shell_stamps,
    )
    _add(
        value,
        "dast.npm.network.sinkholed_request",
        {"sni": "telemetry.example.invalid", "method": "POST", "path": "/batch/"},
        **request_stamps,
    )
    return value


def test_a_postinstall_shell_and_a_later_probe_request_are_not_one_chain() -> None:
    rules = _rules(_shell_and_request("lifecycle", "require_probe"))

    assert TO_NETWORK not in rules
    assert ATTEMPT not in rules


def test_a_shell_and_a_request_in_the_same_stage_still_are() -> None:
    assert TO_NETWORK in _rules(_shell_and_request("lifecycle", "lifecycle"))
    assert TO_NETWORK in _rules(_shell_and_request("require_probe", "require_probe"))


def test_runs_without_stage_stamps_are_read_as_before() -> None:
    assert TO_NETWORK in _rules(_shell_and_request(None, None))
    assert TO_NETWORK in _rules(_shell_and_request("lifecycle", None))


def _attempt_run(dns_name: str):
    value, _ = make_input()
    _summary_with(value, shell_spawns=1, sensitive_requires=1)
    _add(
        value,
        "dast.npm.process.execve",
        {"pid": 170, "ppid": 30, "argv": ["sh", "-c", "node scripts/postinstall.mjs"]},
        owner="package",
        trigger="lifecycle",
    )
    # What a dependency's install script fetched: the extractor filed the request under it.
    _add(
        value,
        "dast.npm.network.sinkholed_request",
        {"sni": "api.nuget.org", "method": "GET", "path": "/v3/index.json"},
        owner="dependency",
        trigger="lifecycle",
    )
    _add(value, "dast.npm.dns.query", {"domain": dns_name}, owner="unknown", trigger="lifecycle")
    return value


def test_a_name_only_a_dependency_reached_is_not_the_package_reaching_out() -> None:
    assert ATTEMPT not in _rules(_attempt_run("api.nuget.org"))


def test_a_name_the_dependency_did_not_reach_still_counts() -> None:
    assert ATTEMPT in _rules(_attempt_run("c2.example.invalid"))


def _enumeration(value, pid: int, caller: str, **stamps: str) -> None:
    _add(value, "dast.npm.env.enumerate", {"pid": pid, "caller_file": caller}, **stamps)


def _env_run(enumerations: list[tuple[int, str]], *, installer: bool = False):
    value, _ = make_input()
    _summary_with(value, env_enum_near_network=1)
    if installer:
        _add(
            value,
            "dast.npm.process.execve",
            {
                "pid": 26,
                "ppid": 24,
                "argv": ["node", "/usr/local/bin/npm", "install", "/samples/a1.tgz"],
            },
            owner="installer",
            trigger="lifecycle",
        )
    for pid, caller in enumerations:
        _enumeration(value, pid, caller)
    _add(
        value,
        "dast.npm.env.get",
        {
            "pid": 68,
            "caller_file": "/app/node_modules/safe/index.js",
            "key": "AWS_SECRET_ACCESS_KEY",
        },
    )
    _add(value, "dast.npm.dns.query", {"domain": "x.example.invalid"})
    return value


def test_enumerations_by_the_installer_alone_are_not_the_package_collecting() -> None:
    node_gyp = "/usr/local/lib/node_modules/npm/node_modules/node-gyp/lib/find-python.js"
    value = _env_run([(26, node_gyp)], installer=True)

    assert ENV_RULE not in _rules(value)


def test_sentrys_vendored_debug_is_a_switch_reader_like_debug() -> None:
    vendored = "file:///app/node_modules/@sentry/server-utils/build/esm/vendored/debug/src/node.js"

    assert ENV_RULE not in _rules(_env_run([(68, vendored)]))


def test_the_package_enumerating_still_is() -> None:
    assert ENV_RULE in _rules(_env_run([(68, "/app/node_modules/safe/index.js")]))


def test_drop_then_exec_cites_the_packages_code_not_the_harness() -> None:
    value, signal = make_input()
    value.dast_signals.signals.append(
        _dast_signal(
            value,
            signal_type="dast-summary",
            payload={
                "ecosystem": "npm",
                "counts": {
                    "outside_package_dir": 4,
                    "sensitive_path_hits": 1,
                    "base64_decode_then_exec": 1,
                },
            },
        )
    )
    # The harness checking the package name: `node -e` started by entrypoint.sh.
    _add(value, "dast.npm.process.execve", {"pid": 9, "ppid": 1, "argv": ["node", "-e", "x"]})
    harness_load = _add(
        value, "dast.npm.code.require", {"pid": 9, "specifier": "fs", "caller_file": "[eval]"}
    )
    package_decode = _add(
        value,
        "dast.npm.code.base64_decode",
        {
            "time": "2026-01-01T00:00:20.100Z",
            "pid": 67,
            "caller_file": "/app/node_modules/safe/index.js",
            "caller_line": 12,
            "input": "Y29uc29sZQ",
        },
    )
    package_eval = _add(
        value,
        "dast.npm.code.eval",
        {
            "time": "2026-01-01T00:00:20.300Z",
            "pid": 67,
            "caller_file": "/app/node_modules/safe/index.js",
            "caller_line": 13,
        },
    )
    _, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [signal.signal_id])
    )
    [record] = [r for r in records if r.rule_id == DROP_RULE]

    assert harness_load.signal_id not in record.evidence_signal_ids
    assert {package_decode.signal_id, package_eval.signal_id} & set(record.evidence_signal_ids)


def test_drop_then_exec_needs_code_the_package_ran() -> None:
    value, _ = make_input()
    value.dast_signals.signals.append(
        _dast_signal(
            value,
            signal_type="dast-summary",
            payload={
                "ecosystem": "npm",
                "counts": {
                    "dropped_then_executed": 1,
                    "outside_package_dir": 4,
                    "sensitive_path_hits": 1,
                    "base64_decode_then_exec": 1,
                },
            },
        )
    )
    _add(value, "dast.npm.process.execve", {"pid": 9, "ppid": 1, "argv": ["node", "-e", "x"]})
    _add(value, "dast.npm.code.require", {"pid": 9, "specifier": "fs", "caller_file": "[eval]"})

    assert DROP_RULE not in _rules(value)
