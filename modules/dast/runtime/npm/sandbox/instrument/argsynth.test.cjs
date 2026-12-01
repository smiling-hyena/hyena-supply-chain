'use strict';
// Pure unit tests for argsynth.cjs -- no docker, no sandbox, no package.
// Run with: node --test npm/sandbox/instrument/argsynth.test.cjs

const test = require('node:test');
const assert = require('node:assert/strict');

const { synthesize, materialize, hintFor, PROBE_PATH_PREFIX } = require('./argsynth.cjs');
const { extractSignature } = require('./walk.cjs');

const forFn = (fn) => synthesize(extractSignature(fn));
const valuesFor = (fn) => materialize(forFn(fn).args, 4242);

test('a function needing nothing is called with nothing', () => {
  const result = forFn(function noArgs() {});
  assert.deepEqual(result.args, []);
  assert.equal(result.strategy, 'defaults');
});

test('parameters that all have defaults are left off entirely', () => {
  // Passing undefined in place of a default does not "use the default" by
  // accident -- it does, but only because JS defaults apply to absent
  // arguments. Omitting them is the same result with no chance of being wrong.
  const result = forFn(function allDefault(a = 1, b = 'x') {});
  assert.deepEqual(result.args, []);
  assert.equal(result.strategy, 'defaults');
});

test('a rest parameter is left empty rather than invented', () => {
  // Inventing entries changes the shape the function expects, which turns a
  // working call into a failing one.
  const result = forFn(function rest(...args) {});
  assert.deepEqual(result.args, []);
  assert.equal(result.strategy, 'defaults');
});

test('a url-named parameter gets a url', () => {
  assert.deepEqual(valuesFor(function get(url) {}), ['http://127.0.0.1:8080/']);
  assert.equal(forFn(function get(url) {}).strategy, 'name_hint');
});

test('a callback-named parameter gets an actual function', () => {
  // The most important hint for Node specifically. A callback-style API handed
  // undefined calls it and throws immediately, producing a TypeError that says
  // nothing at all about the package.
  const values = valuesFor(function read(cb) {});
  assert.equal(typeof values[0], 'function');
  assert.doesNotThrow(() => values[0]());
});

test('a path-named parameter gets a marked probe path, not a real one', () => {
  // /tmp is mounted exec in both sandboxes so that a payload writing a file and
  // running it shows up as dropped_then_executed. A file this probe creates
  // would be indistinguishable without the marker prefix.
  const values = valuesFor(function write(filepath) {});
  assert.ok(values[0].startsWith(PROBE_PATH_PREFIX), `got ${values[0]}`);
  assert.ok(values[0].includes('4242'), 'the pid keeps concurrent probes from colliding');
});

test('an unrecognised parameter name falls back to an empty object', () => {
  const result = forFn(function odd(zzz) {});
  assert.equal(result.strategy, 'empty');
  assert.deepEqual(materialize(result.args), [{}]);
});

test('the reported strategy is the weakest one any argument needed', () => {
  // A call is only as trustworthy as its least-informed argument. Labelling it
  // with the strongest strategy used would flatter the coverage numbers that
  // the whole measurement depends on.
  const result = forFn(function mixed(url, zzz) {});
  assert.equal(result.strategy, 'empty');
});

test('a defaulted parameter before a required one is filled with undefined', () => {
  // It cannot be skipped positionally, and undefined is the one value that
  // still lets its default apply.
  const result = forFn(function awkward(a = 1, url) {});
  const values = materialize(result.args);
  assert.equal(values.length, 2);
  assert.equal(values[0], undefined);
  assert.equal(values[1], 'http://127.0.0.1:8080/');
});

test('an unparseable signature still fills fn.length arguments', () => {
  // fn.length survives minification even when the parameter names do not, and
  // it is a lower bound on how many arguments are required. Assuming zero
  // guarantees a TypeError.
  const result = synthesize({ arity: 2, params: [], source: 'none' });
  assert.equal(result.args.length, 2);
  assert.equal(result.strategy, 'empty');
});

test('a native signature is not treated as taking no arguments', () => {
  const result = synthesize({ arity: 1, params: [], source: 'native' });
  assert.equal(result.args.length, 1);
});

test('hintFor matches embedded names, not only exact ones', () => {
  assert.ok(hintFor('baseUrl'));
  assert.ok(hintFor('outputPath'));
  assert.ok(hintFor('accessToken'));
  assert.equal(hintFor('somethingElse'), null);
});

test('arguments are plain JSON, so they survive the trip to the worker', () => {
  // A callback cannot be serialized. Specs can, and materialize turns them
  // back into values on the other side.
  const result = forFn(function api(url, cb, opts) {});
  assert.doesNotThrow(() => JSON.parse(JSON.stringify(result.args)));
  const rebuilt = materialize(JSON.parse(JSON.stringify(result.args)));
  assert.equal(rebuilt[0], 'http://127.0.0.1:8080/');
  assert.equal(typeof rebuilt[1], 'function');
});
