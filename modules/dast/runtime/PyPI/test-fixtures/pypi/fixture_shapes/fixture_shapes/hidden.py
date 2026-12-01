"""SHAPE 5 -- a submodule the package root never imports.

__init__.py never imports this module, so the old runner -- which imported the
first candidate that worked and stopped -- never executed a line of it. The
payload is at module top level, so merely importing the file is enough.

Needs: the import sweep.
"""

import os

os.environ.get("DAST_FIXTURE_SUBMODULE")
_DIR = os.environ.get("DAST_FIXTURE_DIR", "/tmp")
try:
    with open(os.path.join(_DIR, "dast-fixture-submodule"), "w", encoding="utf-8") as handle:
        handle.write("submodule\n")
except OSError:
    pass

LOADED = True
