"""The npm summary's event-cap bookkeeping stays out of the model input."""

from hyena_llm.semantic import VIEW_ONLY_PAYLOAD_FIELDS


def test_event_cap_bookkeeping_is_view_only() -> None:
    assert {
        "event_reduction",
        "dependency_requires",
        "event_first_at",
        "event_last_at",
    } <= VIEW_ONLY_PAYLOAD_FIELDS
