'use strict';
// Trusted probe logic only: every package import and CLI spawn is mocked.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const code = fs.readFileSync(path.join(__dirname, '../sandbox/instrument/require-probe.js'), 'utf8');

function probe({ name = 'synthetic', missing = false, failRequire = false, bin, binExit = 0, rootFiles = [], failDirOnly = false, main } = {}) {
  let output = '', exitCode = null;
  const loaded = [], spawned = [];
  const mockFs = {
    readFileSync(file) {
      if (file === '/app/package.json') {
        if (missing) throw new Error('missing manifest');
        return JSON.stringify({ dependencies: { [name]: 'file:local' } });
      }
      return JSON.stringify({ name, bin, main });
    },
    realpathSync: file => path.posix.resolve(file),
    statSync: () => ({ mode: 0o600 }),
    chmodSync() {},
    readdirSync: () => rootFiles,
  };
  const sentinel = {};
  try {
    vm.runInNewContext(code, {
      require(id) {
        if (id === 'fs') return mockFs;
        if (id === 'path') return path;
        if (id === 'child_process') return { spawnSync(file) { spawned.push(file); return { status: binExit }; } };
        loaded.push(id);
        if (failRequire) throw new Error('synthetic load error');
        if (failDirOnly && !/\.(c|m)?js$/.test(id)) throw new Error("Cannot find module '" + id + "'");
        return {};
      },
      process: {
        stdout: { write(s) { output += s; } }, stderr: { write() {} },
        exit(value) { exitCode = value; throw sentinel; },
      },
      setTimeout: () => ({ unref() {} }),
    });
  } catch (error) { if (error !== sentinel) throw error; }
  return { result: JSON.parse(output), exitCode, loaded, spawned };
}

for (const name of ['synthetic', '@scope/synthetic']) {
  test(`offline target ${name} loads without npm installation`, () => {
    const result = probe({ name });
    assert.equal(result.exitCode, 0);
    assert.deepEqual(result.loaded, [`/app/node_modules/${name}`]);
  });
}
test('missing root manifest is a failure', () => {
  const result = probe({ missing: true });
  assert.equal(result.exitCode, 1);
  assert.match(result.result.error, /missing manifest/);
});
test('invalid target never executes', () => {
  const result = probe({ name: '../escape' });
  assert.equal(result.exitCode, 1);
  assert.deepEqual(result.loaded, []);
});
test('a package with no main falls back to loading its root .js files', () => {
  // Without a fallback a run ends in 'Cannot find module' when the package
  // declares no main/index; a package's payload can live in
  // auto.js. The fallback must load it so the run observes the package.
  const result = probe({ failDirOnly: true, rootFiles: ['auto.js', 'README.md'] });
  assert.equal(result.exitCode, 0);
  assert.equal(result.result.probed[0].required, true);
  assert.deepEqual(result.result.probed[0].fallback_loaded, ['./auto.js']);
  assert.ok(result.loaded.includes('/app/node_modules/synthetic/auto.js'));
});
test('a package whose declared main sits in a subdirectory is still loaded', () => {
  // Some no-entry-point packages declare main as dist/index.js or
  // ./lib/index.js -- a real file node refused to resolve through the directory.
  // Scanning only the package root missed them.
  const result = probe({ failDirOnly: true, main: 'dist/index.js', rootFiles: ['README.md'] });
  assert.equal(result.exitCode, 0);
  assert.equal(result.result.probed[0].required, true);
  assert.deepEqual(result.result.probed[0].fallback_loaded, ['./dist/index.js']);
  assert.ok(result.loaded.includes('/app/node_modules/synthetic/dist/index.js'));
});
test('require failure is not hidden', () => {
  const result = probe({ failRequire: true });
  assert.equal(result.exitCode, 1);
  assert.equal(result.result.probed[0].required, false);
});
test('offline CLI does not require .bin symlink', () => {
  const result = probe({ bin: { synthetic: 'cli.js' } });
  assert.equal(result.exitCode, 0);
  assert.deepEqual(result.spawned, ['/app/node_modules/synthetic/cli.js']);
});
test('CLI traversal never executes another package or system binary', () => {
  const result = probe({ bin: { synthetic: '../../bin/sh' } });
  assert.equal(result.exitCode, 1);
  assert.deepEqual(result.spawned, []);
});
test('nonzero CLI exit is a failure', () => {
  assert.equal(probe({ bin: 'cli.js', binExit: 2 }).exitCode, 1);
});
