'use strict';
// Run with: node --test npm/sandbox/instrument/entry-resolve.test.cjs
// Pure unit tests -- no docker/gVisor/sandbox involved, matches the module's
// own "no side effects" design (see entry-resolve.cjs's header comment).

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const {
  resolveMainExport,
  resolveWithinPackage,
  listFallbackCandidates,
  entryPointCandidates,
} = require('./entry-resolve.cjs');

function makePkg(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'entry-resolve-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  return dir;
}

test('resolveMainExport: plain string', () => {
  assert.equal(resolveMainExport('./lib/index.js'), './lib/index.js');
});

test('resolveMainExport: "." subpath with require/import conditions prefers require', () => {
  const exp = { '.': { import: './esm.js', require: './cjs.js', default: './default.js' } };
  assert.equal(resolveMainExport(exp), './cjs.js');
});

test('resolveMainExport: only an import condition still resolves (caller decides require vs import)', () => {
  const exp = { '.': { import: './esm.mjs' } };
  assert.equal(resolveMainExport(exp), './esm.mjs');
});

test('resolveMainExport: subpath-only map (no ".") has no root entry point', () => {
  const exp = { './feature': './feature.js' };
  assert.equal(resolveMainExport(exp), null);
});

test('resolveMainExport: array picks first that resolves to a string', () => {
  assert.equal(resolveMainExport([{ node: './node.js' }, './fallback.js']), './node.js');
});

test('resolveMainExport: conditions at the top level (no "." key) resolve directly', () => {
  const exp = { node: './node-entry.js', default: './default-entry.js' };
  assert.equal(resolveMainExport(exp), './node-entry.js');
});

test('resolveWithinPackage: resolves an existing declared file', () => {
  const dir = makePkg({ 'lib/main.js': 'module.exports = 1;\n' });
  const result = resolveWithinPackage(dir, './lib/main.js');
  assert.equal(result.path, fs.realpathSync.native(path.join(dir, 'lib/main.js')));
});

test('resolveWithinPackage: extension-less candidate tries .js/.cjs/.mjs/index.js', () => {
  const dir = makePkg({ 'lib/main.cjs': 'module.exports = 1;\n' });
  const result = resolveWithinPackage(dir, './lib/main');
  assert.equal(result.path, fs.realpathSync.native(path.join(dir, 'lib/main.cjs')));
});

test('resolveWithinPackage: missing declared file reports missing, not a crash', () => {
  const dir = makePkg({});
  const result = resolveWithinPackage(dir, './does/not/exist.js');
  assert.equal(result.missing, true);
});

test('resolveWithinPackage: rejects a manifest that escapes the package root', () => {
  const dir = makePkg({ 'inside.js': '1' });
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'outside-'));
  fs.writeFileSync(path.join(outside, 'secret.js'), '1');
  const rel = path.relative(dir, path.join(outside, 'secret.js'));
  const result = resolveWithinPackage(dir, rel);
  assert.equal(result.outsidePackage, true);
  assert.equal(result.path, undefined);
});

test('listFallbackCandidates: excludes node_modules/test/example/docs/benchmark', () => {
  const dir = makePkg({
    'index.js': '1',
    'node_modules/dep/index.js': '1',
    'test/spec.js': '1',
    'examples/demo.js': '1',
    'docs/guide.js': '1',
    'benchmark/bench.js': '1',
    'lib/real.js': '1',
  });
  const found = listFallbackCandidates(dir, []).map((p) => path.relative(dir, p).replace(/\\/g, '/'));
  assert.ok(found.includes('index.js'));
  assert.ok(found.includes('lib/real.js'));
  for (const bad of ['node_modules/dep/index.js', 'test/spec.js', 'examples/demo.js', 'docs/guide.js', 'benchmark/bench.js']) {
    assert.ok(!found.includes(bad), `expected ${bad} to be excluded`);
  }
});

test('listFallbackCandidates: excludes already-tried files and caps the candidate count', () => {
  const files = { 'a.js': '1' };
  for (let i = 0; i < 10; i++) files[`root${i}.js`] = '1';
  const dir = makePkg(files);
  const found = listFallbackCandidates(dir, [path.join(dir, 'a.js')]);
  assert.ok(!found.includes(path.resolve(dir, 'a.js')));
  assert.ok(found.length <= 5, `expected at most 5 candidates, got ${found.length}`);
});

test('listFallbackCandidates: prefers shallower files and a filename matching the package dir', () => {
  const dir = makePkg({
    'nested/deep/other.js': '1',
    'unrelated.js': '1',
  });
  const pkgName = path.basename(dir);
  fs.writeFileSync(path.join(dir, `${pkgName}.js`), '1');
  const found = listFallbackCandidates(dir, []).map((p) => path.relative(dir, p).replace(/\\/g, '/'));
  assert.equal(found[0], `${pkgName}.js`);
});

test('entryPointCandidates: priority order is exports > main > module > browser > index_file', () => {
  const manifest = {
    exports: './exports-entry.js',
    main: './main-entry.js',
    module: './module-entry.js',
    browser: './browser-entry.js',
  };
  const kinds = entryPointCandidates(manifest).map((c) => c.kind);
  assert.deepEqual(kinds, ['exports', 'main', 'module', 'browser', 'index_file']);
});

test('entryPointCandidates: falls through to index_file when nothing is declared', () => {
  const kinds = entryPointCandidates({}).map((c) => c.kind);
  assert.deepEqual(kinds, ['index_file']);
});
