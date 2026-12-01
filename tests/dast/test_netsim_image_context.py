"""The npm netsim image carries every dast_common module netsim.py imports.

Its build context is assembled by build-base.sh from a whitelist (and filtered again by
Dockerfile.dockerignore). A module imported by netsim.py but missing from either makes
the sidecar exit at start, which stops every npm analysis on the machine.
"""

import re
from pathlib import Path

NPM = Path(__file__).resolve().parents[2] / "modules/dast/runtime/npm"


def _imported_common_modules() -> set[str]:
    source = (NPM / "sandbox/netsim/netsim.py").read_text(encoding="utf-8")
    return set(re.findall(r"^from dast_common\.(\w+) import", source, re.MULTILINE))


def test_netsim_context_copies_every_common_module_it_imports() -> None:
    build = (NPM / "sandbox/build-base.sh").read_text(encoding="utf-8")
    copied = re.search(r'cp "\$COMMON_DIR/__init__.py"(.*?) "\$NETSIM_CONTEXT/dast_common/"', build)
    assert copied is not None
    ignore = (NPM / "sandbox/netsim/Dockerfile.dockerignore").read_text(encoding="utf-8")
    modules = _imported_common_modules()
    assert {"certificates", "request_evidence"} <= modules
    for module in modules:
        assert f"{module}.py" in copied.group(1), module
        assert f"!dast_common/{module}.py" in ignore, module
