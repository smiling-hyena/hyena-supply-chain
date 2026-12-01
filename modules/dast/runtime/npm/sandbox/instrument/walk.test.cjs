'use strict';
// Pure unit tests for walk.cjs -- no docker, no gVisor, no sandbox.
// Run with: node --test npm/sandbox/instrument/walk.test.cjs

const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('vm');

const { classify, extractSignature, parseParams, walk } = require('./walk.cjs');

// ------------------------------------------------------------------- classify

test('classify: distinguishes a class from a function', () => {
  // Not cosmetic: calling a class without `new` throws every time, so a class
  // misread as a function loses all coverage for that export.
  assert.equal(classify(class Foo {}), 'class');
  assert.equal(classify(function foo() {}), 'function');
});

test('classify: arrow functions and shorthand methods are functions', () => {
  assert.equal(classify(() => {}), 'function');
  assert.equal(classify({ m() {} }.m), 'function');
});

test('classify: async functions are not confused with plain ones', () => {
  assert.equal(classify(async function f() {}), 'async_function');
});

test('classify: an async arrow is async, despite having no prototype', () => {
  // The regression this ordering exists for: `async () => {}` has no
  // .prototype, exactly like a plain arrow, so a prototype check placed first
  // classifies it as an ordinary function. Ordinary functions are not awaited,
  // so the body never runs and the call is scored as behavior-free.
  assert.equal(classify(async () => {}), 'async_function');
});

test('classify: generator and async generator functions', () => {
  assert.equal(classify(function* g() {}), 'generator');
  assert.equal(classify(async function* g() {}), 'async_generator');
});

test('classify: a transpiled class is indistinguishable from a function', () => {
  // Babel output is literally `function Foo() { _classCallCheck(...) }`. No
  // signal in the source text says "class", so "function" is the honest
  // answer and no heuristic can do better. This is exactly why the call
  // executor retries with `new` on the class-constructor TypeError for
  // ordinary functions too, not only for the ambiguous kind.
  const transpiled = vm.runInNewContext(
    '(function Foo() { if (!(this instanceof Foo)) { throw new TypeError("no"); } })',
  );
  assert.equal(classify(transpiled), 'function');
});

test('classify: a value that throws on every property read is ambiguous, not fatal', () => {
  // A revoked Proxy is still `typeof "function"` but raises on every trap,
  // including the .prototype read. Unguarded, that exception escapes classify
  // and kills the traversal -- the exact failure this module exists to prevent,
  // since the candidate list dies before a single entry has been recorded.
  const { proxy, revoke } = Proxy.revocable(function hidden() {}, {});
  revoke();
  assert.equal(classify(proxy), 'ambiguous');
});

test('walk: a hostile export does not abort the traversal around it', () => {
  const { proxy, revoke } = Proxy.revocable(function hidden() {}, {});
  revoke();
  const out = walk({ bad: proxy, good() {} }, ['m'], []);
  assert.deepEqual(out.map((c) => c.path.join('.')), ['m.bad', 'm.good']);
});

test('classify: a comment mentioning class does not make a function a class', () => {
  const fn = vm.runInNewContext('(/* class */ function really() {})');
  assert.equal(classify(fn), 'function');
});

test('classify: non-callables', () => {
  assert.equal(classify({ a: 1 }), 'object');
  assert.equal(classify([]), 'object');
  assert.equal(classify('str'), 'other');
  assert.equal(classify(null), 'other');
  assert.equal(classify(undefined), 'other');
});

test('classify: a hostile .constructor cannot crash the walk', () => {
  const fn = function evil() {};
  Object.defineProperty(fn, 'constructor', {
    get() {
      throw new Error('boom');
    },
  });
  assert.equal(classify(fn), 'function');
});

// -------------------------------------------------------------- extractSignature

test('extractSignature: names, defaults and rest are all recovered', () => {
  const sig = extractSignature(function f(url, opts = {}, ...rest) {});
  assert.equal(sig.source, 'source');
  assert.equal(sig.arity, 1); // fn.length stops at the first defaulted param
  assert.deepEqual(sig.params.map((p) => p.name), ['url', 'opts', 'rest']);
  assert.deepEqual(sig.params.map((p) => p.hasDefault), [false, true, false]);
  assert.deepEqual(sig.params.map((p) => p.rest), [false, false, true]);
});

test('extractSignature: an unparenthesized arrow parameter is found', () => {
  assert.deepEqual(extractSignature((x) => x).params.map((p) => p.name), ['x']);
  // eslint-disable-next-line arrow-parens
  assert.deepEqual(extractSignature(eval('x => x')).params.map((p) => p.name), ['x']);
});

test('extractSignature: zero-parameter function', () => {
  const sig = extractSignature(function f() {});
  assert.equal(sig.arity, 0);
  assert.deepEqual(sig.params, []);
});

test('extractSignature: a native function is reported as native, not misparsed', () => {
  assert.equal(extractSignature(Math.max).source, 'native');
});

test('parseParams: commas inside destructuring and defaults do not split params', () => {
  // A regex split on "," gets every one of these wrong.
  const params = parseParams('function f({ a, b }, c = [1, 2], d) {}');
  assert.equal(params.length, 3);
  assert.equal(params[0].name, ''); // a destructuring pattern has no single name
  assert.equal(params[1].name, 'c');
  assert.equal(params[1].hasDefault, true);
  assert.equal(params[2].name, 'd');
});

test('parseParams: an arrow default is not mistaken for a parameter default', () => {
  const params = parseParams('function f(cb = () => {}, x) {}');
  assert.equal(params.length, 2);
  assert.equal(params[0].name, 'cb');
  assert.equal(params[0].hasDefault, true);
  assert.equal(params[1].name, 'x');
});

// ----------------------------------------------------------------------- walk

test('walk: terminates on a re-export cycle', () => {
  // a.exports.b = b; b.exports.a = a -- the shape this WeakSet exists for.
  // Without it this recurses until the stack blows, taking the candidate list
  // with it before a single entry has been recorded.
  const a = {};
  const b = {};
  a.b = b;
  b.a = a;
  a.fn = function target() {};
  const out = walk(a, ['m'], [], { maxDepth: 10 });
  assert.deepEqual(out.map((c) => c.path.join('.')), ['m.fn']);
});

test('walk: terminates on a directly self-referential object', () => {
  const selfRef = {};
  selfRef.self = selfRef;
  selfRef.go = function go() {};
  const out = walk(selfRef, ['m'], [], { maxDepth: 10 });
  assert.deepEqual(out.map((c) => c.path.join('.')), ['m.go']);
});

test('walk: finds nested functions down to the depth limit and no further', () => {
  const mod = { a: { b: { c: function deep() {} } }, top: function top() {} };
  const shallow = walk(mod, ['m'], [], { maxDepth: 2 });
  assert.deepEqual(shallow.map((c) => c.path.join('.')).sort(), ['m.top']);
  const deeper = walk(mod, ['m'], [], { maxDepth: 3 });
  assert.deepEqual(deeper.map((c) => c.path.join('.')).sort(), ['m.a.b.c', 'm.top']);
});

test('walk: a module that is itself a function is the only candidate', () => {
  const mod = function main() {};
  mod.helper = function helper() {};
  const out = walk(mod, ['m'], []);
  assert.deepEqual(out.map((c) => c.path.join('.')), ['m']);
});

test('walk: a getter is recorded as a candidate without being invoked', () => {
  // The traversal must not run package code. A getter that throws, hangs, or
  // spawns a process would otherwise take the whole candidate list down before
  // anything had been written.
  let invoked = 0;
  const mod = {};
  Object.defineProperty(mod, 'danger', {
    enumerable: true,
    get() {
      invoked += 1;
      throw new Error('a getter must never run during traversal');
    },
  });
  const out = walk(mod, ['m'], []);
  assert.equal(invoked, 0);
  assert.deepEqual(out.map((c) => [c.path.join('.'), c.kind]), [['m.danger', 'getter']]);
});

test('walk: respects the candidate cap', () => {
  const mod = {};
  for (let i = 0; i < 50; i += 1) mod[`fn${i}`] = function f() {};
  assert.equal(walk(mod, ['m'], [], { maxCandidates: 10 }).length, 10);
});

test('walk: classifies each kind it finds', () => {
  const mod = {
    plain: function plain() {},
    klass: class K {},
    gen: function* gen() {},
    aio: async function aio() {},
  };
  const kinds = Object.fromEntries(walk(mod, ['m'], []).map((c) => [c.path.at(-1), c.kind]));
  assert.deepEqual(kinds, {
    plain: 'function',
    klass: 'class',
    gen: 'generator',
    aio: 'async_function',
  });
});
