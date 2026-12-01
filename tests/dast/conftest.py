"""Fixtures shared by the DAST adapter tests.

The upstream DAST package carries a larger conftest of its own, but most of it
builds manifests against the pre-migration ``storage_uri`` contract that this
repository replaced with ``artifact_reference``. Only the one fixture its tests
actually need is defined here, so the imported tests run without dragging an
outdated shape of the contract back in with them.
"""

from __future__ import annotations

import sys
from pathlib import Path
from uuid import UUID, uuid4

import pytest

# The runtime imports ``dast_common`` as a top-level package, because on the VM its
# entry point (``PyPI/scripts/run_offline_analysis.py``) puts the deployment root --
# the directory holding ``PyPI/`` and ``dast_common/`` -- on ``sys.path``. The tests
# import the runtime from the repository instead, so they put the same directory there.
_RUNTIME_ROOT = Path(__file__).resolve().parents[2] / "modules" / "dast" / "runtime"
if str(_RUNTIME_ROOT) not in sys.path:
    sys.path.insert(0, str(_RUNTIME_ROOT))


@pytest.fixture
def artifact_id() -> UUID:
    return uuid4()
