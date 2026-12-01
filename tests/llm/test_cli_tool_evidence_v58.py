"""Policy v58: on an npm command-line tool a malicious rule alone does not confirm.

Most malicious confirmations on command-line tools are ordinary work that the observed rules
look for. For a package with a `bin` entry, no install hook, a model label that is not
malicious and no exfiltration evidence, the rule is recorded but the model's label stands.
"""

from __future__ import annotations

from hyena_contracts import Ecosystem, VerdictLabel
from hyena_llm import apply_verified_adjudication_with_records

from tests.llm.test_chain_bounds_v19 import _sast
from tests.llm.test_local import make_input
from tests.llm.test_observed_chains import _dast_signal, _raw_verdict

RULE = "CLI_TOOL_RULE_NEEDS_EXFILTRATION"


def _tool(value, *, via: str = "bin → dist/cli.js", entry_point: str = "runtime"):
    signal = _sast(value, "reads-env-vars", entry_point=entry_point)
    signal.payload["via"] = via
    return signal


def _obfuscated_network_code(value) -> None:
    _sast(value, "obfuscated-identifiers", tier="evasion")
    _sast(value, "outbound-http-request")
    value.dast_signals.signals.append(
        _dast_signal(
            value, signal_type="dast.npm.code.exec", payload={"detail": {"kind": "require"}}
        )
    )


def _self_propagation(value) -> None:
    _sast(value, "install-path-npm-publish", excerpt="execSync('npm publish')")
    value.dast_signals.signals.append(
        _dast_signal(
            value,
            signal_type="dast.npm.process.execve",
            payload={"owner": "package", "detail": {"argv": ["npm", "publish"]}},
        )
    )


def _final(value, label=VerdictLabel.SUSPICIOUS):
    final, records = apply_verified_adjudication_with_records(value, _raw_verdict(value, label, []))
    return final.label, [r.rule_id for r in records]


def test_the_obfuscation_rule_still_confirms_a_cli_tool() -> None:
    value, _ = make_input()
    _tool(value)
    _obfuscated_network_code(value)

    label, rules = _final(value)

    assert label is VerdictLabel.MALICIOUS
    assert rules == ["DAST_OBSERVED_EXECUTION_OF_OBFUSCATED_NETWORK_CODE"]


def test_a_cli_tool_without_exfiltration_keeps_the_models_label() -> None:
    value, _ = make_input()
    _tool(value)
    _self_propagation(value)
    label, rules = _final(value)

    assert rules[0] == RULE
    assert label is not VerdictLabel.MALICIOUS


def test_without_a_bin_entry_the_rule_decides() -> None:
    value, _ = make_input()
    _tool(value, via="main → index.js")
    _self_propagation(value)

    label, rules = _final(value)
    assert label is VerdictLabel.MALICIOUS and RULE not in rules


def test_an_install_hook_keeps_the_rule() -> None:
    value, _ = make_input()
    _tool(value)
    _sast(value, "install-lifecycle-trigger", entry_point="postinstall")
    _self_propagation(value)

    label, rules = _final(value)
    assert label is VerdictLabel.MALICIOUS and RULE not in rules


def test_a_malicious_model_label_keeps_the_rule() -> None:
    value, _ = make_input()
    _tool(value)
    _self_propagation(value)

    label, rules = _final(value, VerdictLabel.MALICIOUS)
    assert label is VerdictLabel.MALICIOUS and RULE not in rules


def test_exfiltration_evidence_keeps_the_rule() -> None:
    value, _ = make_input()
    _tool(value)
    _self_propagation(value)
    value.dast_signals.signals.append(
        _dast_signal(
            value,
            signal_type="dast.npm.network.sinkholed_request",
            payload={
                "owner": "package",
                "detail": {"sni": "abc.oast.fun", "path": "/", "body": ""},
            },
        )
    )

    label, rules = _final(value)
    assert label is VerdictLabel.MALICIOUS and RULE not in rules


def test_pypi_is_untouched() -> None:
    value, _ = make_input()
    value.artifact.package.ecosystem = Ecosystem.PYPI
    _tool(value)
    _self_propagation(value)

    label, rules = _final(value)
    assert label is VerdictLabel.MALICIOUS and RULE not in rules
