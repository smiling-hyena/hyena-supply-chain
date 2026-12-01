'use strict';
// Pure unit tests for call-exec.cjs -- no docker, no gVisor, no sandbox.
// Run with: node --test npm/sandbox/instrument/call-exec.test.cjs

const test = require('node:test');
const assert = require('node:assert/strict');

const { invokeCandidate, isClassConstructorError } = require('./call-exec.cjs');

function collect() {
  const events = [];
  return { events, emit: (e) => events.push(e) };
}

const call = (fn, kind = 'function', options = {}) =>
  invokeCandidate({ id: 1, path: ['m', 'target'], kind, fn }, options);

// ------------------------------------------------------------ synchronous

test('a plain function that returns is recorded as returned', async () => {
  let ran = 0;
  const record = await call(() => {
    ran += 1;
  });
  assert.equal(ran, 1);
  assert.equal(record.outcome, 'returned');
});

test('a function that throws is an exception, with its error type kept', async () => {
  const record = await call(() => {
    throw new TypeError('wrong shape');
  });
  assert.equal(record.outcome, 'exception');
  // The TypeError share of failures is what says "the arguments were wrong"
  // rather than "the payload was gated", so the type has to survive.
  assert.equal(record.error_type, 'TypeError');
});

test('progress events are start, returned, settled in that order', async () => {
  const { events, emit } = collect();
  await call(() => 1, 'function', { emit });
  assert.deepEqual(events.map((e) => e.ev), ['call_start', 'call_returned', 'call_settled']);
  assert.equal(events[0].pid, process.pid);
});

// ------------------------------------------------------------------ classes

test('a class is constructed, not called', async () => {
  let constructed = 0;
  const record = await call(
    class K {
      constructor() {
        constructed += 1;
      }
    },
    'class',
  );
  assert.equal(constructed, 1);
  assert.equal(record.outcome, 'returned');
});

test('a class misdetected as a function is retried with new', async () => {
  // Transpiled classes are indistinguishable from functions in source (see
  // walk.cjs), so this retry -- not classification -- is what actually gets
  // them called. Without it every such export fails with the same TypeError.
  let constructed = 0;
  const record = await call(
    class K {
      constructor() {
        constructed += 1;
      }
    },
    'function',
  );
  assert.equal(constructed, 1, 'the class body must actually run');
  assert.equal(record.outcome, 'returned');
  assert.equal(record.used_new, true);
});

test('isClassConstructorError only matches the class-constructor TypeError', () => {
  assert.equal(isClassConstructorError(new TypeError("Class constructor K cannot be invoked without 'new'")), true);
  assert.equal(isClassConstructorError(new TypeError('x is not a function')), false);
  assert.equal(isClassConstructorError(new Error('anything')), false);
});

// -------------------------------------------------------------------- async

test('an async function is awaited, so its body counts inside the call window', async () => {
  // The regression the two-phase call_returned/call_settled split exists for:
  // an async function returns its promise immediately and does the work later.
  // Closing the window at the synchronous return puts every effect outside it.
  let sideEffect = 0;
  const { events, emit } = collect();
  const record = await call(
    async () => {
      await new Promise((r) => setTimeout(r, 25));
      sideEffect += 1;
    },
    'async_function',
    { emit },
  );
  assert.equal(sideEffect, 1, 'the body must have finished before the call is settled');
  assert.equal(record.outcome, 'returned');
  const returned = events.find((e) => e.ev === 'call_returned');
  const settled = events.find((e) => e.ev === 'call_settled');
  assert.equal(returned.returns, 'promise');
  assert.ok(settled.ts >= returned.ts + 20, 'settled must come after the body ran, not at return');
});

test('a rejected promise is "rejected", distinct from a synchronous throw', async () => {
  const record = await call(async () => {
    throw new RangeError('async boom');
  }, 'async_function');
  assert.equal(record.outcome, 'rejected');
  assert.equal(record.error_type, 'RangeError');
});

test('a promise that never settles times out instead of holding the batch', async () => {
  const record = await call(() => new Promise(() => {}), 'async_function', { settleTimeoutMs: 40 });
  assert.equal(record.outcome, 'timeout');
  assert.ok(record.settle_ms >= 40);
});

test('an unhandled rejection after a timeout does not escape', async () => {
  // Node's default is --unhandled-rejections=throw: a promise that rejects
  // after losing the race would kill the process, taking every candidate that
  // had not run yet with it.
  let escaped = null;
  const onUnhandled = (err) => {
    escaped = err;
  };
  process.on('unhandledRejection', onUnhandled);
  try {
    const slowReject = new Promise((_, reject) => setTimeout(() => reject(new Error('late')), 30));
    const record = await call(() => slowReject, 'async_function', { settleTimeoutMs: 5 });
    assert.equal(record.outcome, 'timeout');
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(escaped, null, 'the losing rejection must have been absorbed');
  } finally {
    process.off('unhandledRejection', onUnhandled);
  }
});

// --------------------------------------------------------------- generators

test('a generator body actually runs, because it is advanced', async () => {
  // Calling a generator function runs none of its body. Left unadvanced it
  // looks like a function that was called and did nothing -- indistinguishable
  // from a payload gated behind a condition, which is the exact distinction
  // this whole measurement rests on.
  let sideEffect = 0;
  const record = await call(function* () {
    sideEffect += 1;
    yield 1;
  }, 'generator');
  assert.equal(sideEffect, 1, 'the generator body must have executed');
  assert.equal(record.outcome, 'returned');
  assert.ok(record.advanced >= 1);
});

test('an infinite generator stops at the step cap instead of hanging', async () => {
  const record = await call(function* () {
    while (true) yield 1;
  }, 'generator', { maxGeneratorSteps: 3 });
  assert.equal(record.outcome, 'returned');
  assert.equal(record.advanced, 3);
});

test('a generator that throws mid-body is recorded as an exception', async () => {
  const record = await call(function* () {
    yield 1;
    throw new Error('mid-yield');
  }, 'generator', { maxGeneratorSteps: 3 });
  assert.equal(record.outcome, 'exception');
  assert.equal(record.advanced, 1);
});

test('an async generator is both advanced and awaited', async () => {
  let sideEffect = 0;
  const record = await call(async function* () {
    await new Promise((r) => setTimeout(r, 10));
    sideEffect += 1;
    yield 1;
  }, 'async_generator');
  assert.equal(sideEffect, 1);
  assert.equal(record.outcome, 'returned');
  assert.ok(record.advanced >= 1);
});
