'use strict';
// Invokes one traversal candidate and reports what happened. Separate from
// walk.cjs (which decides *what* to call) and from require-probe.js (which
// decides *when*), so the calling rules can be unit-tested against ordinary
// JS values without a package, a container, or a probe run.
//
// The outcome vocabulary is the point of this module. "The function returned
// but nothing was observed" and "the function could not be called at all" have
// different causes and different fixes: the first means the payload is gated
// behind a condition the arguments did not satisfy, the second means the
// arguments were the wrong shape. Collapsing them into "did not fire" loses
// the only signal that says which problem to work on.

// A returned promise that never settles must not be able to spend the whole
// batch budget on its own. Separate from the per-function timeout, which lives
// outside the process and covers a synchronous hang this can never see.
const SETTLE_TIMEOUT_MS = Number(process.env.DAST_SETTLE_TIMEOUT_MS || 5000);
// Generators are advanced a few steps, not drained: `while (true) yield` is a
// perfectly ordinary generator and draining it never returns.
const MAX_GENERATOR_STEPS = Number(process.env.DAST_MAX_GENERATOR_STEPS || 3);

function isThenable(value) {
  if (value === null || (typeof value !== 'object' && typeof value !== 'function')) return false;
  try {
    return typeof value.then === 'function';
  } catch {
    return false;
  }
}

function isIterator(value) {
  if (value === null || (typeof value !== 'object' && typeof value !== 'function')) return false;
  try {
    return typeof value.next === 'function';
  } catch {
    return false;
  }
}

// "TypeError: Class constructor Foo cannot be invoked without 'new'". Matched
// by shape rather than by string equality because the name is interpolated,
// and matched at all because a transpiled class is indistinguishable from a
// function in source (see walk.cjs's classify) -- so this retry, not
// classification, is what actually gets classes called.
function isClassConstructorError(err) {
  return Boolean(
    err && err instanceof TypeError && /cannot be invoked without ['"]new['"]/i.test(err.message || ''),
  );
}

function errorType(err) {
  if (!err) return undefined;
  try {
    return (err.constructor && err.constructor.name) || typeof err;
  } catch {
    return 'unknown';
  }
}

// Races a promise against a timer so a never-settling promise cannot hold the
// batch.
//
// The timer is deliberately *not* unref'd. Unref'ing looks right -- the
// instrumentation should not keep the process alive on its own -- but a
// promise that never settles leaves nothing else pending, so the event loop
// empties and Node exits before the timer fires. The call then produces no
// call_settled and no record at all, which is the opposite of what a timeout
// is for. Holding the process for the remaining few seconds is the price of
// recording the outcome, and the timer is cleared the moment the promise wins.
//
// Both race outcomes are handled here rather than left to the caller: a
// promise that rejects *after* the race was already lost would otherwise
// surface as an unhandled rejection and, under Node's default
// --unhandled-rejections=throw, kill the process along with every candidate
// that had not run yet.
function settleWithin(promise, timeoutMs) {
  return new Promise((resolve) => {
    let done = false;
    const timer = setTimeout(() => {
      if (done) return;
      done = true;
      resolve({ state: 'timeout' });
    }, timeoutMs);
    Promise.resolve(promise).then(
      (value) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        resolve({ state: 'resolved', value });
      },
      (err) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        resolve({ state: 'rejected', err });
      },
    );
  });
}

// Calling a generator function runs none of its body -- execution is deferred
// to the first .next(). Without this, a generator appears in the candidate
// list, is "called successfully", produces no behavior, and is counted as a
// function whose payload was gated behind a condition. It is nothing of the
// sort: not one line of it ran. That miscount corrupts the very measurement
// this work exists to produce, so generators are advanced explicitly.
async function advanceIterator(iterator, maxSteps, settleTimeoutMs) {
  let advanced = 0;
  for (let step = 0; step < maxSteps; step += 1) {
    let stepResult;
    try {
      stepResult = iterator.next();
    } catch (err) {
      return { advanced, error: err };
    }
    // An async generator's .next() hands back a promise, so the two rules
    // compose rather than being alternatives.
    if (isThenable(stepResult)) {
      const settled = await settleWithin(stepResult, settleTimeoutMs);
      if (settled.state === 'rejected') return { advanced, error: settled.err };
      if (settled.state === 'timeout') return { advanced, timedOut: true };
      stepResult = settled.value;
    }
    advanced += 1;
    if (stepResult && stepResult.done) break;
  }
  return { advanced };
}

/**
 * Calls one candidate and returns its result record.
 *
 * `emit` receives progress events as they happen. They are written, not
 * returned, because this call may be the one that kills the process: a record
 * that only exists in memory when that happens is a record that never existed.
 * A call_start with no matching call_settled identifies the culprit.
 */
async function invokeCandidate(candidate, options = {}) {
  const { fn, kind, args = [], id, path } = candidate;
  const emit = options.emit || (() => {});
  const settleTimeoutMs = options.settleTimeoutMs ?? SETTLE_TIMEOUT_MS;
  const maxSteps = options.maxGeneratorSteps ?? MAX_GENERATOR_STEPS;
  const now = options.now || (() => Date.now());

  const startedAt = now();
  emit({ ev: 'call_start', id, path, kind, pid: process.pid, ts: startedAt });

  // ISO, not the epoch ms the progress stream uses: this one goes into the
  // merged event timeline alongside the hook logs, which are ISO throughout.
  const record = {
    id,
    path,
    kind,
    time: new Date(startedAt).toISOString(),
    outcome: null,
    advanced: 0,
    used_new: false,
  };
  let returned;
  let thrown = null;

  try {
    returned = kind === 'class' ? new fn(...args) : fn(...args);
  } catch (err) {
    if (kind !== 'class' && isClassConstructorError(err)) {
      // Worth exactly one retry: a transpiled or mis-detected class costs two
      // attempts instead of zero coverage.
      try {
        returned = new fn(...args);
        record.used_new = true;
      } catch (retryErr) {
        thrown = retryErr;
      }
    } else {
      thrown = err;
    }
  }

  const returnedAt = now();
  record.duration_ms = returnedAt - startedAt;

  if (thrown) {
    record.outcome = 'exception';
    record.error_type = errorType(thrown);
    record.error = String((thrown && thrown.message) || thrown).slice(0, 300);
    emit({ ev: 'call_returned', id, returns: 'throw', ts: returnedAt });
    record.settle_ms = record.duration_ms;
    emit({ ev: 'call_settled', id, outcome: record.outcome, ts: returnedAt });
    return record;
  }

  const returns = isThenable(returned) ? 'promise' : isIterator(returned) ? 'iterator' : 'value';
  emit({ ev: 'call_returned', id, returns, ts: returnedAt });

  if (returns === 'promise') {
    // The whole reason call_returned and call_settled are separate events. An
    // async function returns its promise immediately and runs its body later;
    // closing the attribution window at the synchronous return puts everything
    // the body does outside it.
    const settled = await settleWithin(returned, settleTimeoutMs);
    if (settled.state === 'rejected') {
      record.outcome = 'rejected';
      record.error_type = errorType(settled.err);
      record.error = String((settled.err && settled.err.message) || settled.err).slice(0, 300);
    } else if (settled.state === 'timeout') {
      record.outcome = 'timeout';
    } else {
      record.outcome = 'returned';
    }
  } else if (returns === 'iterator') {
    const stepped = await advanceIterator(returned, maxSteps, settleTimeoutMs);
    record.advanced = stepped.advanced;
    if (stepped.error) {
      record.outcome = 'exception';
      record.error_type = errorType(stepped.error);
      record.error = String((stepped.error && stepped.error.message) || stepped.error).slice(0, 300);
    } else if (stepped.timedOut) {
      record.outcome = 'timeout';
    } else {
      record.outcome = 'returned';
    }
  } else {
    record.outcome = 'returned';
  }

  const settledAt = now();
  record.settle_ms = settledAt - startedAt;
  emit({ ev: 'call_settled', id, outcome: record.outcome, ts: settledAt });
  return record;
}

// A called function's own console output is evidence -- a payload that prints
// what it found is saying so out loud. It is buffered per call rather than left
// on the real stream for two reasons: it must be attributable to one specific
// call, and in the parent process it would otherwise land on the same stdout
// that carries the probe's result JSON and make it unparseable.
async function withCapturedOutput(fn) {
  const origStdoutWrite = process.stdout.write.bind(process.stdout);
  const origStderrWrite = process.stderr.write.bind(process.stderr);
  let buf = '';
  const capture = (chunk) => {
    buf += typeof chunk === 'string' ? chunk : String(chunk);
    return true;
  };
  process.stdout.write = capture;
  process.stderr.write = capture;
  try {
    await fn();
  } finally {
    process.stdout.write = origStdoutWrite;
    process.stderr.write = origStderrWrite;
  }
  return buf;
}

module.exports = {
  SETTLE_TIMEOUT_MS,
  withCapturedOutput,
  MAX_GENERATOR_STEPS,
  isThenable,
  isIterator,
  isClassConstructorError,
  settleWithin,
  invokeCandidate,
};
