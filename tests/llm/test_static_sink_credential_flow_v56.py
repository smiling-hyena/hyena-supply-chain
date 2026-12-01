"""Policy v56: a client sending its own credential is not the recon half.

`DAST_OBSERVED_SHELL_SPAWN_WITH_STATIC_NETWORK_SINK` needs a static sink and something in
the scan that says where it would go or that the machine is being measured first. One of
those signals was `credential-flows-to-network`, which is also exactly what an API client
looks like when it puts the user's key in the header of a call to that key's own service.
Without it the rule drops those false matches and keeps real confirmations.
"""

from __future__ import annotations

from tests.llm.test_chain_bounds_v19 import _rules, _sast, _shell_run
from tests.llm.test_local import make_input

RULE = "DAST_OBSERVED_SHELL_SPAWN_WITH_STATIC_NETWORK_SINK"


def test_a_credential_flow_alone_does_not_make_the_chain() -> None:
    value, _ = make_input()
    _shell_run(value)
    _sast(value, "outbound-http-request", entry_point="postinstall")
    _sast(value, "credential-flows-to-network", entry_point="postinstall")

    assert RULE not in _rules(value)


def test_a_destination_next_to_the_credential_flow_still_does() -> None:
    value, _ = make_input()
    _shell_run(value)
    _sast(value, "outbound-http-request", entry_point="postinstall")
    _sast(value, "credential-flows-to-network", entry_point="postinstall")
    _sast(value, "http-to-public-ip", entry_point="postinstall")

    assert RULE in _rules(value)


def test_an_address_lookup_still_does() -> None:
    value, _ = make_input()
    _shell_run(value)
    _sast(value, "outbound-http-request", entry_point="postinstall")
    _sast(value, "ip-discovery-service", entry_point="postinstall")

    assert RULE in _rules(value)
