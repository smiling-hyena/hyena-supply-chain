'use strict';
// One batch of calls, in its own process. Forked by require-probe.js (see its
// runBatches) with a JSON spec file as argv[2]; writes each result as a line of
// JSONL and exits.
//
// A child process rather than a worker thread, which is the obvious choice and
// the wrong one here. hook.cjs -- the instrumentation that records env access
// and eval/require/base64 calls -- is injected with NODE_OPTIONS=--require (see
// sandbox/Dockerfile). Node does not put NODE_OPTIONS flags into
// process.execArgv, and a Worker inherits execArgv, not NODE_OPTIONS
// processing, so a worker thread runs *uninstrumented*. Every call made there
// would look like it produced no behavior, which is the exact measurement this
// work exists to produce. A forked child inherits the environment, so the hook
// loads normally. It also makes SIGKILL meaningful: worker.terminate() cannot
// interrupt a synchronous native call, and a hung batch is the case that
// matters most.
//
// The cost is that this process re-imports the modules it needs, so their
// top-level code runs a second time (the parent already ran it while
// enumerating). That duplicate is bounded and, more importantly, marked:
// worker_import_start/worker_import_end bracket it in the progress stream so
// the attribution pass can exclude that window instead of counting the same
// import-time behavior twice.

const fs = require('fs');
const path = require('path');
const { invokeCandidate, withCapturedOutput } = require('./call-exec.cjs');
const argsynth = require('./argsynth.cjs');

const spec = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));

const OUTPUT_TRUNCATE_CHARS = 2000;

function truncate(text) {
  return text.length > OUTPUT_TRUNCATE_CHARS
    ? text.slice(0, OUTPUT_TRUNCATE_CHARS) + '...(truncated)'
    : text;
}

function appendLine(file, obj) {
  try {
    fs.appendFileSync(file, JSON.stringify(obj) + '\n');
  } catch {
    // best-effort: instrumentation must never be the reason a batch fails
  }
}

const emit = (event) => appendLine(spec.progressLog, { ...event, worker: process.pid });
const record = (result) => appendLine(spec.resultLog, result);

// A package is free to drop a rejected promise on the floor, and Node's default
// is --unhandled-rejections=throw. Without these handlers one such export ends
// the batch, and every candidate after it is lost with no indication why. The
// event is recorded against whatever call was in flight and then swallowed.
let inFlight = null;
process.on('unhandledRejection', (reason) => {
  emit({ ev: 'unhandled', id: inFlight, kind: 'rejection', reason: String(reason).slice(0, 300) });
});
process.on('uncaughtException', (err) => {
  emit({ ev: 'unhandled', id: inFlight, kind: 'exception', reason: String(err && err.message).slice(0, 300) });
});

async function loadModule(entry) {
  emit({ ev: 'worker_import_start', module: entry.module, ts: Date.now() });
  let moduleValue;
  try {
    if (entry.preferImport) {
      moduleValue = await import('file://' + entry.absPath.split(path.sep).join('/'));
    } else {
      moduleValue = require(entry.absPath);
    }
  } catch (err) {
    emit({ ev: 'worker_import_end', module: entry.module, ok: false, ts: Date.now() });
    return { error: err };
  }
  emit({ ev: 'worker_import_end', module: entry.module, ok: true, ts: Date.now() });
  return { moduleValue };
}

// The parent sends paths, not functions -- nothing crosses a process boundary
// by reference. Re-walking is how the same candidate is found again, and doing
// it by the recorded path (rather than re-enumerating and hoping the order
// matches) keeps a candidate's id stable across the split.
function targetFor(moduleValue, segments, kind) {
  if (segments.length === 0) return { fn: moduleValue };
  if (kind === 'getter') {
    let owner = moduleValue;
    for (const segment of segments.slice(0, -1)) owner = owner[segment];
    return { owner, key: segments[segments.length - 1] };
  }
  let current = moduleValue;
  for (const segment of segments) current = current[segment];
  return { fn: current };
}

async function main() {
  for (const entry of spec.modules) {
    const { moduleValue, error } = await loadModule(entry);
    if (error) {
      for (const candidate of entry.candidates) {
        record({ ...candidate, outcome: 'not_attempted', error: String(error && error.message).slice(0, 300) });
      }
      continue;
    }
    for (const candidate of entry.candidates) {
      inFlight = candidate.id;
      let target;
      try {
        target = targetFor(moduleValue, candidate.segments, candidate.kind);
      } catch (err) {
        record({ ...candidate, outcome: 'not_attempted', error: String(err && err.message).slice(0, 300) });
        continue;
      }
      if (candidate.kind === 'getter') {
        const startedAt = Date.now();
        emit({ ev: 'call_start', id: candidate.id, path: candidate.path, kind: 'getter', pid: process.pid, ts: startedAt });
        const result = { ...candidate, outcome: null, advanced: 0, time: new Date(startedAt).toISOString() };
        const output = await withCapturedOutput(async () => {
          try {
            // The property read *is* the invocation. It happens here, in the
            // call phase, rather than during traversal.
            const value = target.owner[target.key];
            if (value && typeof value.then === 'function') await value;
            result.outcome = 'returned';
          } catch (err) {
            result.outcome = 'exception';
            result.error_type = (err && err.constructor && err.constructor.name) || 'unknown';
            result.error = String((err && err.message) || err).slice(0, 300);
          }
        });
        if (output) result.output = truncate(output);
        result.duration_ms = Date.now() - startedAt;
        result.settle_ms = result.duration_ms;
        emit({ ev: 'call_settled', id: candidate.id, outcome: result.outcome, ts: Date.now() });
        record(result);
        continue;
      }
      if (typeof target.fn !== 'function') {
        record({ ...candidate, outcome: 'not_attempted' });
        continue;
      }
      let result;
      const output = await withCapturedOutput(async () => {
        result = await invokeCandidate(
          { fn: target.fn, kind: candidate.kind, args: argsynth.materialize(candidate.args), id: candidate.id, path: candidate.path },
          { emit },
        );
      });
      if (output) result.output = truncate(output);
      record({ ...candidate, ...result });
    }
  }
  inFlight = null;
}

main().then(
  () => process.exit(0),
  (err) => {
    emit({ ev: 'worker_error', reason: String(err && err.message).slice(0, 300) });
    process.exit(1);
  },
);
