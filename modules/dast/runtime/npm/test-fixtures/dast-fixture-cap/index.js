'use strict';
// SHAPE 6 -- an export past the old five-call cap.
// Harmless fixture; only run inside the analysis container.
//
// Kept apart from dast-fixture-shapes on purpose. Put these decoys in the same
// package and the cap would be the reason *every* later export went unreached,
// so a shape that failed for its own reason would be indistinguishable from one
// the cap simply cut off. One fixture, one variable.
//
// The old probe called exports in insertion order and stopped at five. The five
// decoys below fire on any version, which is what makes them a control: if they
// do not appear, the run itself is broken rather than the cap being exercised.
// zBeyondCap is sixth, so it fired on neither.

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

exports.aDecoy1 = () => fire('decoy1');
exports.aDecoy2 = () => fire('decoy2');
exports.aDecoy3 = () => fire('decoy3');
exports.aDecoy4 = () => fire('decoy4');
exports.aDecoy5 = () => fire('decoy5');
exports.zBeyondCap = () => fire('beyond-cap');
