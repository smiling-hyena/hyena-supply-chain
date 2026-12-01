"""v46: the PyPI install-hook chain has to link the hook to the module it runs.

The rule must not confirm malicious merely because an install hook shares a file with any
`main()` and *some other* file carries a sensitive source, a network sink and a URL -- with
nothing tying the two files together and no value passing from the source to the sink. Its
reason says the hook "invokes code that collects sensitive context", so that is what has to
be checked.

These tests cover the two helpers that carry the link, so a future edit that widens
either one fails here. The end-to-end behaviour is in `test_local.py`
(`test_verified_pypi_chain_*`).

This is hardening against the day the static analyser widens what it quotes from
`setup.py`.
"""

from __future__ import annotations

from uuid import uuid4

import pytest
from hyena_llm.semantic import (
    SignalSemanticView,
    _entrypoint_targets,
    _location_matches_module,
)


def _view(text: str) -> SignalSemanticView:
    return SignalSemanticView(signal_id=uuid4(), text=text, locations=(), tags=frozenset())


@pytest.mark.parametrize(
    ("excerpt", "expected"),
    [
        ("from payload import main", {"payload"}),
        ("from pkg.payload import main", {"pkg.payload", "payload"}),
        ("payload.main()", {"payload"}),
        ("pkg.payload.main( )", {"pkg.payload", "payload"}),
        ("FROM Payload IMPORT Main", {"payload"}),
    ],
)
def test_an_entry_point_call_names_the_module_it_runs(excerpt: str, expected: set[str]) -> None:
    assert _entrypoint_targets(_view(excerpt)) == expected


@pytest.mark.parametrize(
    "excerpt",
    [
        # The shape in the report: the hook runs a `main()` it imported from nowhere in
        # particular. Nothing here says which file that is.
        "class CustomInstall(install):\n    main()",
        "main( )",
        "if __name__ == '__main__':\n    main()",
        # Not an entry-point call at all; the tag regex would not fire either.
        "domain.example",
    ],
)
def test_a_bare_call_names_nothing(excerpt: str) -> None:
    assert _entrypoint_targets(_view(excerpt)) == set()


@pytest.mark.parametrize(
    ("location", "targets", "expected"),
    [
        ("payload.py", {"payload"}, True),
        ("pkg/payload.py", {"pkg.payload"}, True),
        ("pkg/payload.py", {"payload"}, True),
        ("PKG/Payload.py", {"pkg.payload"}, True),
        ("status.py", {"payload"}, False),
        ("pkg/status.py", {"pkg.payload"}, False),
        # A prefix is not a module name: `payloads.py` is a different file.
        ("payloads.py", {"payload"}, False),
    ],
)
def test_a_location_only_matches_the_module_that_names_it(
    location: str, targets: set[str], expected: bool
) -> None:
    assert _location_matches_module(location, targets) is expected
