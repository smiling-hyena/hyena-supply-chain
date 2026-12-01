"""Policy v57: a suspicious verdict whose every cited signal is explained clears.

The model cites capabilities -- reads the environment, calls the network, writes a file --
that ordinary tools have, and the policy had almost no way down. This path clears a suspicious
verdict when every cited signal is a low-risk capability outside install hooks, the harness's
own record, or a request to a registry, release host, model hub, the key's AI provider, an
HTTPDNS resolver or the package's own established domain, and nothing strong, collected or
planted shows anywhere in the report.
"""

from __future__ import annotations

from hyena_contracts import VerdictLabel
from hyena_llm import apply_verified_adjudication_with_records

from tests.llm.test_chain_bounds_v19 import _sast
from tests.llm.test_local import make_input
from tests.llm.test_observed_chains import _dast_signal, _raw_verdict

RULE = "EXPLAINED_CAPABILITIES_TO_BENIGN"


def _final(value, cited, label=VerdictLabel.SUSPICIOUS):
    final, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, label, [s.signal_id for s in cited])
    )
    return final.label, [r.rule_id for r in records]


def _request(value, host: str, *, owner: str = "package", body: str = ""):
    signal = _dast_signal(
        value,
        signal_type="dast.npm.network.sinkholed_request",
        payload={
            "owner": owner,
            "detail": {"method": "POST", "path": "/v1/messages", "sni": host, "body": body},
        },
    )
    value.dast_signals.signals.append(signal)
    return signal


def _history(value, *, established: bool) -> None:
    signal = _sast(value, "registry-history", tier="context", entry_point="runtime")
    signal.payload.update(
        established=established,
        prior_version_count=40 if established else 1,
        days_since_first_publish=400 if established else 3,
    )


def test_a_capability_and_a_call_to_the_keys_ai_provider_clear() -> None:
    value, _ = make_input()
    env = _sast(value, "reads-env-vars")
    call = _request(value, "api.anthropic.com")

    label, rules = _final(value, [env, call])

    assert label is VerdictLabel.BENIGN
    assert rules == [RULE]


def test_a_call_to_a_collector_keeps_it_suspicious() -> None:
    value, _ = make_input()
    env = _sast(value, "reads-env-vars")
    call = _request(value, "abc.oast.fun")

    assert _final(value, [env, call]) == (VerdictLabel.SUSPICIOUS, [])


def test_a_planted_value_leaving_keeps_it_suspicious() -> None:
    value, _ = make_input()
    env = _sast(value, "reads-env-vars")
    call = _request(value, "telemetry.example.dev", body="AKIADASTCANARY0000AB")

    assert _final(value, [env, call]) == (VerdictLabel.SUSPICIOUS, [])


def test_a_strong_static_finding_anywhere_keeps_it_suspicious() -> None:
    value, _ = make_input()
    env = _sast(value, "reads-env-vars")
    _sast(value, "webhook-bin", tier="exfil", entry_point="broad")

    assert _final(value, [env]) == (VerdictLabel.SUSPICIOUS, [])


def test_a_risky_capability_is_not_explained() -> None:
    value, _ = make_input()
    decode = _sast(value, "base64-decode")

    assert _final(value, [decode]) == (VerdictLabel.SUSPICIOUS, [])


def test_a_capability_in_an_install_hook_is_not_explained() -> None:
    value, _ = make_input()
    env = _sast(value, "reads-env-vars", entry_point="postinstall")

    assert _final(value, [env]) == (VerdictLabel.SUSPICIOUS, [])


def test_a_data_source_with_a_network_sink_is_not_explained() -> None:
    value, _ = make_input()
    env = _sast(value, "reads-env-vars")
    http = _sast(value, "outbound-http-request")

    assert _final(value, [env, http]) == (VerdictLabel.SUSPICIOUS, [])


def test_spawn_only_and_home_directory_plus_another_source_are_not_explained() -> None:
    value, _ = make_input()
    spawn = _sast(value, "child-process-spawn")
    assert _final(value, [spawn]) == (VerdictLabel.SUSPICIOUS, [])

    value, _ = make_input()
    home = _sast(value, "reads-homedir")
    env = _sast(value, "reads-env-vars")
    assert _final(value, [home, env]) == (VerdictLabel.SUSPICIOUS, [])


def test_the_packages_own_domain_clears_only_for_an_established_publisher() -> None:
    value, _ = make_input()  # the package is called "safe"
    env = _sast(value, "reads-env-vars")
    call = _request(value, "api.safehq.dev")
    _history(value, established=False)
    assert _final(value, [env, call]) == (VerdictLabel.SUSPICIOUS, [])

    value, _ = make_input()
    env = _sast(value, "reads-env-vars")
    call = _request(value, "api.safehq.dev")
    _history(value, established=True)
    assert _final(value, [env, call])[0] is VerdictLabel.BENIGN


def test_shared_hosting_is_never_the_packages_own_domain() -> None:
    value, _ = make_input()
    env = _sast(value, "reads-env-vars")
    call = _request(value, "safe.github.io")
    _history(value, established=True)

    assert _final(value, [env, call]) == (VerdictLabel.SUSPICIOUS, [])


def test_a_malicious_or_insufficient_raw_verdict_is_untouched() -> None:
    value, _ = make_input()
    env = _sast(value, "reads-env-vars")

    assert RULE not in _final(value, [env], VerdictLabel.MALICIOUS)[1]
    assert RULE not in _final(value, [env], VerdictLabel.INSUFFICIENT_EVIDENCE)[1]


def test_a_high_model_probability_clears_to_insufficient_evidence_not_benign() -> None:
    value, _ = make_input()
    env = _sast(value, "reads-env-vars")
    raw = _raw_verdict(value, VerdictLabel.SUSPICIOUS, [env.signal_id]).model_copy(
        update={"probability_score": 0.8}
    )

    final, records = apply_verified_adjudication_with_records(value, raw)

    assert final.label is VerdictLabel.INSUFFICIENT_EVIDENCE
    assert [r.rule_id for r in records] == ["EXPLAINED_CAPABILITIES_TO_INSUFFICIENT_EVIDENCE"]


def test_a_cited_suspicion_signal_is_never_explained() -> None:
    value, _ = make_input()
    env = _sast(value, "reads-env-vars")
    squat = _sast(value, "typosquat-name")

    assert _final(value, [env, squat]) == (VerdictLabel.SUSPICIOUS, [])
