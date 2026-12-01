"""Harmless fixture. Each export is a shape the *old* call runner provably
could not reach, so a run of this package answers "did the gap close" rather
than "did some number go up".

Only run inside the analysis container -- see the repository README's safety
notes. Nothing here touches the network or anything outside /tmp.

Every payload does the same two observable things, tagged with its own shape:
  - reads os.environ["DAST_FIXTURE_<SHAPE>"]  -> env-access.log records the key
  - writes /tmp/dast-fixture-<shape>          -> fs-diff records the path
Two independent signals, each naming the shape, so a partial result is still
readable. The path prefix deliberately avoids /tmp/.dast-probe, which the
extractors filter out as the probe's own writes.

Deliberately parallel to npm/test-fixtures/dast-fixture-shapes/index.js: the
same six shapes on both sides, so the two coverage reports mean the same thing.

The old runner called at most five functions, and only plain functions with no
required parameter. Of the names here it reached exactly one -- `generator` --
and even that ran none of its body. The five-call cap has its own fixture
(../fixture_cap) so it is never the reason a shape below goes unreached.
"""

import asyncio
import os


def _fire(shape: str) -> None:
    os.environ.get("DAST_FIXTURE_" + shape.upper().replace("-", "_"))
    # /tmp in the container; overridable so the discrimination these fixtures
    # exist to prove can be verified on a dev machine, with no container and no
    # writable /tmp.
    directory = os.environ.get("DAST_FIXTURE_DIR", "/tmp")
    try:
        with open(os.path.join(directory, "dast-fixture-" + shape), "w", encoding="utf-8") as handle:
            handle.write(shape + "\n")
    except OSError:
        pass  # best effort: a fixture must not fail the run it is measuring


# SHAPE 1 -- required argument.
# The old runner skipped any function with a required parameter outright, so
# this was never called at all -- and was reported as "nothing to call" rather
# than "could not call".
# Needs: argument synthesis.
def reqarg(url):
    if not url:
        return "no url"
    _fire("reqarg")
    return url


# SHAPE 2 -- class.
# inspect.isfunction is False for a class, so the old runner filtered it out
# before ever considering it.
# Needs: classification, and constructing rather than calling.
class Client:
    def __init__(self):
        _fire("klass")


class _Api:
    # SHAPE 3 -- async function one level below the module.
    # Two reasons the old runner missed it: the holder is not a function, so it
    # was filtered out, and a coroutine function that *is* called still runs no
    # body unless the coroutine is awaited.
    # Needs: depth-2 traversal, and awaiting to completion.
    @staticmethod
    async def connect():
        await asyncio.sleep(0)
        _fire("nested-async")


api = _Api()


# SHAPE 4 -- generator.
# The old runner called this one and recorded success, but calling a generator
# function runs none of its body: execution waits for the first next(). The
# payload never ran while the call was reported as fine -- the single most
# misleading row the old output could produce.
# Needs: advancing the iterator.
def generator():
    _fire("generator")
    yield 1
