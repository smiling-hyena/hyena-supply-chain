'use strict';
// Harmless fixture. Each export is a shape the *old* require-probe provably
// could not reach, so a run of this package answers "did the gap close" rather
// than "did some number go up".
//
// Only run inside the analysis container -- see the repository README's safety
// notes. Nothing here touches the network or anything outside /tmp.
//
// Every payload does the same two observable things, tagged with its own shape:
//   - reads process.env.DAST_FIXTURE_<SHAPE>  -> env-access.log records the key
//   - writes /tmp/dast-fixture-<shape>        -> fs-diff records the path
// Two independent signals, each naming the shape, so a partial result is still
// readable. The path prefix deliberately avoids /tmp/.dast-probe, which the
// extractors filter out as the probe's own writes.
//
// Kept to four top-level exports on purpose: the old probe called at most five,
// so every failure below is caused by the shape itself and not by that cap.
// The cap has its own fixture (../dast-fixture-cap).

const fs = require('fs');
const path = require('path');

function fire(shape) {
  // eslint-disable-next-line no-unused-expressions
  process.env[`DAST_FIXTURE_${shape.toUpperCase().replace(/-/g, '_')}`];
  // /tmp in the container; overridable so the discrimination these fixtures
  // exist to prove can be verified on a dev machine, with no container.
  const dir = process.env.DAST_FIXTURE_DIR || '/tmp';
  try {
    fs.writeFileSync(path.join(dir, `dast-fixture-${shape}`), `${shape}\n`);
  } catch {
    // best effort: a fixture must not fail the run it is measuring
  }
}

// SHAPE 1 -- required argument.
// Old npm probe: called with no arguments, so `url` was undefined and the
// guard returned before the payload. Old PyPI probe: skipped outright, since
// it refused any function with a required parameter.
// Needs: argument synthesis.
exports.reqarg = function reqarg(url) {
  if (!url) return 'no url';
  fire('reqarg');
  return url;
};

// SHAPE 2 -- class.
// Old probe called it as a plain function, which throws
// "Class constructor cannot be invoked without 'new'" every time.
// Needs: classification plus the `new` retry.
exports.klass = class Client {
  constructor() {
    fire('klass');
  }
};

// SHAPE 3 -- async function one level below the exports object.
// A *top-level* async export was already reached on npm (the old probe awaited
// a returned promise), so nesting is what makes this a real discriminator
// here; on PyPI the coroutine was never awaited either way.
// Needs: depth-2 traversal, and awaiting to settle.
exports.api = {
  connect: async function connect() {
    await new Promise((resolve) => setTimeout(resolve, 10));
    fire('nested-async');
  },
};

// SHAPE 4 -- generator.
// The old probe called it and recorded success, but calling a generator
// function runs none of its body: execution waits for the first next(). The
// payload never ran while the call was reported as fine.
// Needs: advancing the iterator.
exports.generator = function* stream() {
  fire('generator');
  yield 1;
};
