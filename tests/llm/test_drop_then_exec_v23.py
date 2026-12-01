"""Policy v23: decode-then-execute and its corroboration count only the package's part.

Node's own fetch decodes its bundled WebAssembly and a bundle then evaluates `require`;
that pair, with the corroborators "wrote outside the package" and "touched a sensitive path"
(the sandbox's own canary credential, present on every npm run), is not the package's part.
"""

from __future__ import annotations

from typing import Any

from hyena_contracts import VerdictLabel
from hyena_llm import apply_verified_adjudication_with_records

from tests.llm.test_local import make_input
from tests.llm.test_observed_chains import _dast_signal, _raw_verdict

RULE = "DAST_OBSERVED_DROP_THEN_EXEC"
FLOOR = {"outside_package_dir": 2, "sensitive_path_hits": 1}


def _run(counts: dict[str, int], events: list[tuple[str, dict[str, Any]]]):
    value, signal = make_input()
    value.dast_signals.signals.append(
        _dast_signal(
            value, signal_type="dast-summary", payload={"ecosystem": "npm", "counts": counts}
        )
    )
    for signal_type, detail in events:
        value.dast_signals.signals.append(
            _dast_signal(
                value, signal_type=signal_type, payload={"ecosystem": "npm", "detail": detail}
            )
        )
    return value, signal


def _rules(value, signal) -> list[str]:
    _, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [signal.signal_id])
    )
    return [record.rule_id for record in records]


UNDICI = (
    "dast.npm.code.base64_decode",
    {
        "time": "2026-01-01T13:31:40.100Z",
        "pid": 67,
        "caller_file": "node:internal/deps/undici/undici",
        "input": "AGFzbQEAAAA",
    },
)
BUNDLE_EVAL = (
    "dast.npm.code.eval",
    {
        "time": "2026-01-01T13:31:40.900Z",
        "pid": 67,
        "caller_file": "file:///app/node_modules/safe/dist/esm.js",
    },
)


def test_node_decoding_its_own_wasm_then_a_bundle_eval_is_not_a_chain() -> None:
    value, signal = _run({**FLOOR, "base64_decode_then_exec": 4}, [UNDICI, BUNDLE_EVAL])

    assert RULE not in _rules(value, signal)


def test_a_package_decoding_and_evaluating_its_payload_still_is() -> None:
    decode = (
        "dast.npm.code.base64_decode",
        {
            "time": "2026-01-01T13:31:40.100Z",
            "pid": 67,
            "caller_file": "/app/node_modules/safe/index.js",
            "caller_line": 12,
            "input": "Y29uc29sZQ",
        },
    )
    execution = (
        "dast.npm.code.eval",
        {
            "time": "2026-01-01T13:31:40.300Z",
            "pid": 67,
            "caller_file": "/app/node_modules/safe/index.js",
            "caller_line": 13,
        },
    )
    value, signal = _run({**FLOOR, "base64_decode_then_exec": 1}, [decode, execution])

    assert RULE in _rules(value, signal)


def test_a_decode_and_an_eval_in_unrelated_parts_of_a_bundle_are_not_one_act() -> None:
    """An HTML-entity table and a hashing library's eval, tens of thousands of lines apart."""

    decode = (
        "dast.npm.code.base64_decode",
        {
            "time": "2026-01-01T13:31:40.100Z",
            "pid": 67,
            "caller_file": "/app/node_modules/safe/commands.js",
            "caller_line": 80028,
        },
    )
    execution = (
        "dast.npm.code.eval",
        {
            "time": "2026-01-01T13:31:40.300Z",
            "pid": 67,
            "caller_file": "/app/node_modules/safe/commands.js",
            "caller_line": 107552,
        },
    )
    value, signal = _run({**FLOOR, "base64_decode_then_exec": 1}, [decode, execution])

    assert RULE not in _rules(value, signal)


def test_the_sandbox_canary_alone_does_not_corroborate_a_dropped_binary() -> None:
    execve = ("dast.npm.process.execve", {"pid": 70, "ppid": 65, "argv": ["./bin/tool"]})
    value, signal = _run({**FLOOR, "dropped_then_executed": 1}, [execve, BUNDLE_EVAL])

    assert RULE not in _rules(value, signal)


def test_writes_beyond_the_canary_still_corroborate_it() -> None:
    execve = ("dast.npm.process.execve", {"pid": 70, "ppid": 65, "argv": ["./bin/tool"]})
    value, signal = _run(
        {"outside_package_dir": 3, "sensitive_path_hits": 1, "dropped_then_executed": 1},
        [execve, BUNDLE_EVAL],
    )

    assert RULE in _rules(value, signal)
