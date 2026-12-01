"""SHAPE 6 -- an export past the old five-call cap.

Harmless fixture; only run inside the analysis container.

Kept apart from fixture_shapes on purpose. Put these decoys in the same package
and the cap would be the reason *every* later export went unreached, so a shape
that failed for its own reason would be indistinguishable from one the cap
simply cut off. One fixture, one variable.

The old runner walked dir() -- which is sorted -- and stopped after five calls.
The five a_decoy* names sort first and fire on any version, which is what makes
them a control: if they do not appear, the run itself is broken rather than the
cap being exercised. z_beyond_cap sorts last, so it fired on neither.
"""

import os


def _fire(shape: str) -> None:
    os.environ.get("DAST_FIXTURE_" + shape.upper().replace("-", "_"))
    directory = os.environ.get("DAST_FIXTURE_DIR", "/tmp")
    try:
        with open(os.path.join(directory, "dast-fixture-" + shape), "w", encoding="utf-8") as handle:
            handle.write(shape + "\n")
    except OSError:
        pass


def a_decoy1():
    _fire("decoy1")


def a_decoy2():
    _fire("decoy2")


def a_decoy3():
    _fire("decoy3")


def a_decoy4():
    _fire("decoy4")


def a_decoy5():
    _fire("decoy5")


def z_beyond_cap():
    _fire("beyond-cap")
