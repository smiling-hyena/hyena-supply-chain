"""`flow_evaluated` and `destination_line` are dashboard pointers; model input is unchanged."""

from __future__ import annotations

from typing import Any

from hyena_llm.semantic import VIEW_ONLY_PAYLOAD_FIELDS, model_input

from tests.llm.test_chain_bounds_v19 import _sast
from tests.llm.test_local import make_input


def test_the_flow_view_fields_are_view_only() -> None:
    assert {"flow_evaluated", "destination_line"} <= VIEW_ONLY_PAYLOAD_FIELDS


def test_the_flow_view_fields_do_not_change_the_model_input() -> None:
    plain, _ = make_input()
    shown, _ = make_input()
    for value, extra in ((plain, {}), (shown, {"flow_evaluated": True, "destination_line": 12})):
        signal = _sast(value, "credential-flows-to-network", line=12, excerpt="fetch(url, body)")
        signal.payload.update(flow={"carried_in": ["body"]}, **extra)

    plain_input: Any = model_input(plain)
    shown_input: Any = model_input(shown)
    a = plain_input["sast_signals"]["signals"]
    b = shown_input["sast_signals"]["signals"]

    for signal in b:
        assert "flow_evaluated" not in signal["payload"]
        assert "destination_line" not in signal["payload"]
    assert [s["payload"] for s in a] == [s["payload"] for s in b]
