'use strict';
// SHAPE 5 -- a module no entry point reaches.
// index.js never require()s this file, so the old probe -- which loaded the
// single resolved entry point and stopped -- never executed a line of it. The
// payload is at module top level, so merely loading the file is enough.
// Needs: the module sweep.

const fs = require('fs');
const path = require('path');

process.env.DAST_FIXTURE_SUBMODULE;
const dir = process.env.DAST_FIXTURE_DIR || '/tmp';
try {
  fs.writeFileSync(path.join(dir, 'dast-fixture-submodule'), 'submodule\n');
} catch {
  // best effort
}

module.exports = { loaded: true };
