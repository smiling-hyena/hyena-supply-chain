"""Policy v55: a dependency's code and the sandbox's services are not the package.

Three readings were wrong:

* code another installed package ran -- a lexer evaluating string literals, a bundler's
  install scripts, a browser-automation library enumerating the environment;
* a connect to the sandbox's resolver (port 53) or registry relay (port 8443) read as the
  network;
* a DNS "name" that is no host -- `http` from a probe calling `fetch` with a bare word,
  `*.localhost`.
"""

from __future__ import annotations

from typing import Any

from hyena_contracts import VerdictLabel
from hyena_llm import apply_verified_adjudication_with_records
from hyena_llm.semantic import (
    _is_a_placeholder_name,
    _is_dependency_code,
    _is_sandbox_service,
)

from tests.llm.test_chain_bounds_v19 import _rules
from tests.llm.test_local import make_input
from tests.llm.test_observed_chains import _dast_signal, _raw_verdict, _summary_with

ATTEMPT = "DAST_OBSERVED_SHELL_SPAWN_TO_NETWORK_ATTEMPT"
ENV_RULE = "DAST_OBSERVED_SENSITIVE_SOURCE_TO_NETWORK"
DROP_RULE = "DAST_OBSERVED_DROP_THEN_EXEC"


def _add(value, signal_type: str, detail: dict[str, Any], **stamps: str):
    signal = _dast_signal(value, signal_type=signal_type, payload={"detail": detail, **stamps})
    value.dast_signals.signals.append(signal)
    return signal


# --- whose code -------------------------------------------------------------------


def _decode_and_eval(caller: str):
    value, signal = make_input()
    _summary_with(value, outside_package_dir=4, sensitive_path_hits=1, eval_calls=2)
    for kind, at, line in (("base64_decode", "100", 12), ("eval", "300", 13)):
        _add(
            value,
            f"dast.npm.code.{kind}",
            {
                "time": f"2026-01-01T09:56:24.{at}Z",
                "pid": 67,
                "caller_file": caller,
                "caller_line": line,
            },
        )
    return value, signal


def test_a_dependency_decoding_and_evaluating_is_not_the_package_dropping_code() -> None:
    value, _ = _decode_and_eval("/app/node_modules/tsx/dist/lexer.cjs")

    assert DROP_RULE not in _rules(value)


def test_the_package_decoding_and_evaluating_still_is() -> None:
    value, signal = _decode_and_eval("/app/node_modules/safe/index.js")
    _, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [signal.signal_id])
    )

    assert DROP_RULE in [record.rule_id for record in records]


def test_a_copy_the_package_bundled_is_still_the_package() -> None:
    value, _ = make_input()
    bundled = _add(
        value, "dast.npm.code.eval", {"caller_file": "/app/node_modules/safe/node_modules/x/a.js"}
    )

    assert not _is_dependency_code(bundled, value)


def test_a_scoped_package_stored_under_its_bare_name_is_matched() -> None:
    """A source may key `@scope-l/components` as `components`."""

    value, _ = make_input()
    value.artifact.package.name = "components"
    own = _add(
        value,
        "dast.npm.env.enumerate",
        {"caller_file": "/app/node_modules/@scope-l/components/index.js"},
    )
    other = _add(
        value, "dast.npm.env.enumerate", {"caller_file": "/app/node_modules/@scope-l/ui/index.js"}
    )

    assert not _is_dependency_code(own, value)
    assert _is_dependency_code(other, value)


def test_a_require_is_judged_by_the_file_it_loads() -> None:
    value, _ = make_input()
    load = _add(
        value,
        "dast.npm.code.require",
        {
            "caller_file": "node:internal/modules/esm/translators",
            "specifier": "/app/node_modules/esbuild/lib/main.js",
        },
    )

    assert _is_dependency_code(load, value)


def _env_run(caller: str):
    value, _ = make_input()
    _summary_with(value, env_enum_near_network=1)
    _add(value, "dast.npm.env.enumerate", {"pid": 76, "caller_file": caller})
    _add(
        value,
        "dast.npm.env.get",
        {"pid": 76, "caller_file": caller, "key": "AWS_SECRET_ACCESS_KEY"},
    )
    _add(value, "dast.npm.dns.query", {"domain": "x.example.invalid"})
    return value


def test_a_dependency_enumerating_the_environment_is_not_the_package_collecting() -> None:
    assert ENV_RULE not in _rules(_env_run("/app/node_modules/playwright-core/lib/bootstrap.js"))


def test_the_package_enumerating_the_environment_still_is() -> None:
    assert ENV_RULE in _rules(_env_run("/app/node_modules/safe/index.js"))


# --- the sandbox's services and names that are no host ----------------------------


def _attempt_run(ip: str, port: int, *dns: str):
    value, _ = make_input()
    _summary_with(value, shell_spawns=1, sensitive_requires=1)
    _add(
        value,
        "dast.npm.process.execve",
        {"pid": 39, "ppid": 25, "argv": ["sh", "-c", "node installArchSpecificPackage.js"]},
        owner="package",
        trigger="lifecycle",
    )
    _add(value, "dast.npm.network.connect_attempt", {"pid": 48, "ppid": 47, "ip": ip, "port": port})
    for name in dns:
        _add(value, "dast.npm.dns.query", {"domain": name})
    return value


def test_the_sandbox_resolver_and_relay_are_not_a_destination() -> None:
    assert ATTEMPT not in _rules(_attempt_run("10.86.15.1", 8443))
    assert ATTEMPT not in _rules(_attempt_run("10.86.16.1", 53))
    assert ATTEMPT not in _rules(_attempt_run("10.86.16.1", 53, "gateway.ebk.localhost"))


def test_a_real_destination_beside_them_still_is() -> None:
    assert ATTEMPT in _rules(_attempt_run("10.86.16.1", 53, "c2.example.invalid"))
    assert ATTEMPT in _rules(_attempt_run("45.33.2.1", 4444))


def test_what_counts_as_a_sandbox_service_or_a_placeholder_name() -> None:
    value, _ = make_input()
    resolver = _add(value, "dast.npm.network.connect_attempt", {"ip": "10.86.2.1", "port": 53})
    sinkhole = _add(value, "dast.npm.network.connect_attempt", {"ip": "10.86.2.4", "port": 443})
    bare = _add(value, "dast.npm.dns.query", {"domain": "http"})
    real = _add(value, "dast.npm.dns.query", {"domain": "docs.example-vendor.com"})

    assert _is_sandbox_service(resolver)
    assert not _is_sandbox_service(sinkhole)
    assert _is_a_placeholder_name(bare)
    assert not _is_a_placeholder_name(real)
