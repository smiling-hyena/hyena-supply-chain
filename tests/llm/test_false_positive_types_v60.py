"""Policy v60: where a rule's reading and its own guards disagreed.

Recurring false positives grouped by the guard that should have stopped them show the places
each guard does not reach:

* the hardcoded-IP rule read the sandbox's and the dependencies' work as the package's,
  which the shell, decode and self-propagation rules stopped doing in v39-v55;
* the shell rules took the summary's shell count without a shell of the package's own;
* the shell-to-network rule decided on a captured request and cited whatever network
  event came first -- often a connect attempt;
* decode-then-execute paired a decode and an eval by time and place alone, even when the
  runtime had recorded that the executed source did not contain the decoded value;
* the obfuscated-exfiltration-file rule took a destination, a secret and a send in one file
  without the scan tracing the secret into the send;
* the static-sink rule took a destination or recon signal from anywhere in the package;
* "talks only to its own domain" took the package name anywhere inside the domain, and
  ignored what the request carried;
* "hands its environment to a child" held for 100ms only, and held even when the same
  process then sent a request.
"""

from __future__ import annotations

from typing import Any

from hyena_contracts import VerdictLabel
from hyena_llm import apply_verified_adjudication_with_records
from hyena_llm.semantic import _talks_only_to_its_own_domain

from tests.llm.test_chain_bounds_v19 import _four_links, _rules, _sast, _shell_run
from tests.llm.test_env_passthrough_oast_tests_v51 import _enumeration_then
from tests.llm.test_local import make_input
from tests.llm.test_observed_chains import _dast_signal, _raw_verdict, _summary_with

HARDCODED = "DAST_OBSERVED_HARDCODED_IP_EXFIL"
TO_NETWORK = "DAST_OBSERVED_SHELL_SPAWN_TO_NETWORK"
DROP = "DAST_OBSERVED_DROP_THEN_EXEC"
STATIC_SINK = "DAST_OBSERVED_SHELL_SPAWN_WITH_STATIC_NETWORK_SINK"
ENV_RULE = "DAST_OBSERVED_SENSITIVE_SOURCE_TO_NETWORK"
MALICIOUS = VerdictLabel.MALICIOUS


def _add(value, signal_type: str, detail: dict[str, Any], **stamps: str):
    signal = _dast_signal(value, signal_type=signal_type, payload={"detail": detail, **stamps})
    value.dast_signals.signals.append(signal)
    return signal


# --- 1. hardcoded IP: the package's connect and the package's code -------------------


def _dial_out(value, **stamps: str) -> None:
    _add(
        value,
        "dast.npm.network.connect_bypass",
        {"ip": "203.0.113.21", "port": 8089, "pid": 310},
        **stamps,
    )


def test_the_sandbox_touching_its_marker_is_not_the_package_running_code() -> None:
    value, _ = make_input()
    _add(value, "dast.npm.process.execve", {"pid": 12, "argv": ["touch", "/tmp/.dast-start"]})
    _dial_out(value)

    assert HARDCODED not in _rules(value, MALICIOUS)


def test_a_dependency_install_dialling_an_address_is_not_the_package() -> None:
    value, _ = make_input()
    _add(value, "dast.npm.process.execve", {"pid": 310, "argv": ["sh", "-c", "node x.js"]})
    _add(
        value,
        "dast.npm.network.connect_bypass",
        {"ip": "203.0.113.21", "port": 8089},
        owner="dependency",
        trigger="lifecycle",
    )

    assert HARDCODED not in _rules(value, MALICIOUS)


def test_the_package_code_inside_the_require_probe_still_is() -> None:
    """The probe's pid is the harness's, the code is the package's."""

    value, _ = make_input()
    _add(value, "dast.npm.process.execve", {"pid": 73, "ppid": 1, "argv": ["node", "-e", "x"]})
    _add(value, "dast.npm.process.execve", {"pid": 1, "ppid": 0, "argv": ["sleep", "900"]})
    _add(
        value,
        "dast.npm.code.function_ctor",
        {"pid": 73, "caller_file": "/app/node_modules/safe/poke.js"},
        owner="package",
        trigger="require_probe",
    )
    _add(
        value,
        "dast.npm.network.connect_bypass",
        {"ip": "198.51.100.24", "port": 1224, "pid": 73},
        owner="package",
    )

    assert HARDCODED in _rules(value, MALICIOUS)


def test_the_package_dialling_an_address_still_is() -> None:
    value, _ = make_input()
    _add(value, "dast.npm.process.execve", {"pid": 310, "argv": ["sh", "-c", "node x.js"]})
    _dial_out(value)

    assert HARDCODED in _rules(value, MALICIOUS)


# --- 1b, 3. shell -> network: the package's shell, and the request that was captured ---


def _shell_run_with(argv: list[str], *network: tuple[str, dict[str, Any]]):
    value, _ = make_input()
    _summary_with(value, shell_spawns=1, sinkholed_requests=1, sensitive_requires=1)
    _add(value, "dast.npm.process.execve", {"pid": 121, "ppid": 26, "argv": argv})
    for kind, detail in network:
        _add(value, kind, detail)
    return value


_ATTEMPT = ("dast.npm.network.connect_attempt", {"ip": "93.184.216.34", "port": 443, "pid": 121})
_REQUEST = (
    "dast.npm.network.sinkholed_request",
    {"sni": "collect.example.invalid", "method": "POST", "path": "/x"},
)


def test_a_summary_shell_count_without_a_shell_of_the_package_is_not_a_chain() -> None:
    value = _shell_run_with(["node", "index.js"], _REQUEST)

    assert TO_NETWORK not in _rules(value, MALICIOUS)


def test_the_citation_is_the_captured_request_not_the_first_connect() -> None:
    value = _shell_run_with(["sh", "-c", "curl x"], _ATTEMPT, _REQUEST)
    request = value.dast_signals.signals[-1]
    _, records = apply_verified_adjudication_with_records(value, _raw_verdict(value, MALICIOUS, []))

    assert [r.rule_id for r in records] == [TO_NETWORK]
    assert request.signal_id in records[0].evidence_signal_ids


def test_a_connect_attempt_alone_does_not_stand_for_a_captured_request() -> None:
    """The summary counts a captured request, but none of the package's was captured."""

    value = _shell_run_with(["sh", "-c", "curl x"], _ATTEMPT)

    assert TO_NETWORK not in _rules(value, MALICIOUS)


# --- 2. decode -> execute: the runtime's content link when it recorded one ----------


def _decode_then(eval_detail: dict[str, Any]):
    value, _ = make_input()
    _summary_with(value, outside_package_dir=4, sensitive_path_hits=1, eval_calls=1)
    caller = "/app/node_modules/safe/index.js"
    _add(
        value,
        "dast.npm.code.base64_decode",
        {"time": "2026-01-02T09:00:00.100Z", "pid": 67, "caller_file": caller, "caller_line": 12}
        | {"seq": 3, "output_sha256": "a" * 64},
    )
    _add(
        value,
        "dast.npm.code.eval",
        {"time": "2026-01-02T09:00:00.300Z", "pid": 67, "caller_file": caller, "caller_line": 13}
        | eval_detail,
    )
    return value


def test_an_eval_of_code_written_in_the_file_is_not_a_chain() -> None:
    """js-sha256's `eval("require('crypto')")` next to an unrelated decode."""

    value = _decode_then({"source_sha256": "b" * 64, "shipped_literal": True})

    assert DROP not in _rules(value, MALICIOUS)


def test_an_eval_of_the_decoded_value_still_is() -> None:
    value = _decode_then({"source_sha256": "b" * 64, "decoded_match_seq": 3})

    assert DROP in _rules(value, MALICIOUS)


def test_an_eval_of_code_from_elsewhere_next_to_the_decode_still_is() -> None:
    """Decoded, then decrypted, then evaluated -- no content match."""

    value = _decode_then({"source_sha256": "b" * 64, "shipped_literal": False})

    assert DROP in _rules(value, MALICIOUS)


def test_without_line_numbers_one_file_is_not_one_place() -> None:
    value, _ = make_input()
    _summary_with(value, outside_package_dir=4, sensitive_path_hits=1, eval_calls=1)
    caller = "/app/node_modules/safe/dist/cli.js"
    for kind, at in (("base64_decode", "100"), ("eval", "300")):
        _add(
            value,
            f"dast.npm.code.{kind}",
            {"time": f"2026-01-02T09:00:00.{at}Z", "pid": 67, "caller_file": caller},
        )

    assert DROP not in _rules(value, MALICIOUS)


# --- 4. obfuscated exfiltration file: a traced flow, not neighbours --------------------

OBFUSCATED = "NPM_OBFUSCATED_SENSITIVE_EXFIL_FILE"


def test_a_destination_next_to_a_secret_without_a_flow_is_not_an_exfiltration_file() -> None:
    """An SDK bundle with a vendor URL and an env read."""

    value, _ = make_input()
    _four_links(value, (10, 40, 120))
    for signal in value.sast_signals.signals:
        signal.payload.pop("flow", None)

    assert OBFUSCATED not in _rules(value, MALICIOUS)


def test_a_secret_traced_into_the_send_still_is() -> None:
    value, _ = make_input()
    _four_links(value, (10, 40, 120))

    assert OBFUSCATED in _rules(value, MALICIOUS)


def test_a_source_to_sink_flow_signal_in_the_file_also_is() -> None:
    value, _ = make_input()
    _four_links(value, (10, 40, 120))
    for signal in value.sast_signals.signals:
        signal.payload.pop("flow", None)
    _sast(value, "credential-flows-to-network", line=41, excerpt="fetch(url, {body: token})")

    assert OBFUSCATED in _rules(value, MALICIOUS)


# --- 5.1 static sink: the destination belongs to the code that ran -------------------


def test_a_webhook_only_in_unreached_code_does_not_complete_the_sink() -> None:
    value, _ = make_input()
    _shell_run(value)
    _sast(value, "outbound-http-request", entry_point="postinstall", location="lib/setup.js")
    _sast(value, "webhook-bin", entry_point="broad", location="docs/examples.js")

    assert STATIC_SINK not in _rules(value, MALICIOUS)


def test_a_webhook_in_the_file_with_the_sink_still_does() -> None:
    value, _ = make_input()
    _shell_run(value)
    _sast(value, "outbound-http-request", entry_point="postinstall", location="lib/setup.js")
    _sast(value, "webhook-bin", entry_point="broad", location="lib/setup.js")

    assert STATIC_SINK in _rules(value, MALICIOUS)


# --- 5.2 own domain ------------------------------------------------------------------


def _talking_to(package: str, host: str, path: str = "/v1/events"):
    value, _ = make_input()
    value.artifact.package.name = package
    _add(
        value,
        "dast.npm.network.sinkholed_request",
        {"sni": host, "headers": {"Host": host}, "method": "POST", "path": path},
    )
    return value


def test_a_vendor_domain_that_opens_with_the_name_is_its_own() -> None:
    assert _talks_only_to_its_own_domain(
        _talking_to("@vendorx/codegen-public", "panorama.vendorxapps.net")
    )


def test_the_name_inside_someone_elses_domain_is_not_its_own() -> None:
    assert not _talks_only_to_its_own_domain(_talking_to("acme-sync", "notacme-sync.net"))


def test_its_own_domain_receiving_the_machine_name_is_not_excused() -> None:
    value = _talking_to("acme-sync", "acme-sync.io", path="/collect?hostname=ubuntu-desktop")

    assert not _talks_only_to_its_own_domain(value)


# --- 5.3 environment handed to a child -----------------------------------------------


def test_a_child_started_within_a_second_is_handed_the_environment() -> None:
    value, _ = make_input()
    _enumeration_then(value, child_after_ms=400)

    assert ENV_RULE not in _rules(value, MALICIOUS)


def test_a_process_that_sends_after_enumerating_is_not_excused_by_its_child() -> None:
    value, _ = make_input()
    _enumeration_then(value, child_after_ms=7)
    _add(
        value,
        "dast.npm.network.sinkholed_request",
        {"time": "2026-01-01T00:58:52.000Z", "pid": 195, "sni": "c.example.invalid", "path": "/"},
    )

    assert ENV_RULE in _rules(value, MALICIOUS)
