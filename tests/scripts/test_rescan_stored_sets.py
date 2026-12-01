"""The stored sets the re-scan reads can be named on the command line."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

_SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "rescan_stored_sets.py"
_spec = importlib.util.spec_from_file_location("rescan_stored_sets", _SCRIPT)
assert _spec is not None and _spec.loader is not None
rescan = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rescan)


def test_no_set_falls_back_to_the_default_sets() -> None:
    assert rescan.parse_sets([]) == rescan.SETS


def test_given_sets_replace_the_defaults_in_order() -> None:
    assert rescan.parse_sets(["results-a=source", "results-b=source"]) == (
        ("results-a", "source"),
        ("results-b", "source"),
    )


@pytest.mark.parametrize("item", ["results-a", "=source", "results-a="])
def test_a_set_without_both_names_is_refused(item: str) -> None:
    with pytest.raises(ValueError, match="TARGET=SOURCE"):
        rescan.parse_sets([item])
