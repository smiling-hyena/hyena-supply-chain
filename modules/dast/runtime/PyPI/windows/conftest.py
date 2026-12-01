"""Keeps the Windows word lists from leaking into the Linux tests.

`analyze.windows_rules` rebinds globals in the shared `signals` module and restores them
on exit, but a test that swaps them directly could still leak -- and a leak here would
change how the Linux suite grades with nothing pointing at the cause. Running the whole
repo's suite, this package is collected alongside `PyPI/backend/app`, so the blast radius
is real. Undone after every test regardless.
"""

import pytest

# Every global the Windows profile is allowed to rebind. A literal list, not read from
# analyze._SWAPS, so adding a swap there without thinking about isolation shows up here
# as a failure rather than as a silent new leak.
_SHARED_GLOBALS = ("_SHELLS", "_DOWNLOADERS", "_AUTORUN_PATTERNS")


@pytest.fixture(autouse=True)
def _restore_shared_signal_constants():
    from PyPI.backend.app import signals

    saved = {name: getattr(signals, name) for name in _SHARED_GLOBALS}
    yield
    for name, value in saved.items():
        setattr(signals, name, value)
