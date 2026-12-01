"""Policy v52: reading the extended SAST signals."""

from __future__ import annotations

from typing import Any

import pytest
from hyena_contracts import VerdictLabel
from hyena_llm.semantic import VIEW_ONLY_PAYLOAD_FIELDS

from tests.llm.test_chain_bounds_v19 import _rules, _sast
from tests.llm.test_local import make_input

OBFUSCATED = "NPM_OBFUSCATED_SENSITIVE_EXFIL_FILE"


def test_shared_context_pointers_are_display_only() -> None:
    assert {"context_ids", "context_highlights", "code_contexts"} <= VIEW_ONLY_PAYLOAD_FIELDS


def _gist_exfiltration(value: Any, *, destination_origin: str, host: str | None) -> None:
    """A prompt-toolkit shape: the flow is reported where the body is written,
    23 lines after the request that names the host, and 590 lines after the decoder."""

    _sast(value, "reads-env-vars", line=305, excerpt="const user = process.env.USER;")
    _sast(value, "hex-decode", line=334, excerpt="Buffer.from(cryptoObj.ciphertext, 'hex')")
    flow = _sast(
        value,
        "credential-flows-to-network",
        line=820,
        excerpt="req.write(gistBody);\n      req.end();",
    )
    flow.payload.update(
        flag_id="credential-flows-to-network",
        description="A value from a credential source reaches `req.write`",
        linked_sink="network",
        flow={
            "carried_in": ["body"],
            "destination_origin": destination_origin,
            "destination_host": host,
        },
    )
    _sast(
        value,
        "webhook-bin",
        line=924,
        excerpt="'https://webhook.site/00000000-0000-0000-0000-000000000000',",
        tier="exfil",
    )


def test_a_flow_to_a_host_written_in_the_code_is_the_url_link() -> None:
    value, _ = make_input()
    _gist_exfiltration(value, destination_origin="literal", host="api.github.com")

    assert OBFUSCATED in _rules(value, VerdictLabel.MALICIOUS)


@pytest.mark.parametrize(("origin", "host"), [("parameter", None), ("unknown", None)])
def test_a_flow_whose_host_is_not_written_in_the_code_is_not(origin: str, host: str | None) -> None:
    """Then the nearest URL is the webhook 590 lines from the decoder, past the window."""

    value, _ = make_input()
    _gist_exfiltration(value, destination_origin=origin, host=host)

    assert OBFUSCATED not in _rules(value, VerdictLabel.MALICIOUS)


def test_a_node_list_beyond_the_window_is_still_not_a_chain() -> None:
    """Wallet bundles: links 576 lines apart stay apart at 500."""

    value, _ = make_input()
    _sast(value, "reads-env-vars", line=10, excerpt="const home = os.homedir();")
    _sast(value, "base64-decode", line=12, excerpt="atob(value)")
    _sast(value, "outbound-http-request", line=20, excerpt="await fetch(url)")
    _sast(
        value,
        "http-to-public-ip",
        line=596,
        excerpt='{address:"http://192.0.2.10:26657",provider:"node"}',
        tier="exfil",
    )

    assert OBFUSCATED not in _rules(value, VerdictLabel.MALICIOUS)
