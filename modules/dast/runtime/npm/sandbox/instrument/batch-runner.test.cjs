'use strict';
// Tests for batch-runner.cjs -- forks real worker processes against real
// module files in a temp dir, but needs no docker, gVisor or package install.
// Run with: node --test npm/sandbox/instrument/batch-runner.test.cjs

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { planBatches, batchCandidates, runAll } = require('./batch-runner.cjs');

function makeModule(source) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'batch-runner-'));
  const absPath = path.join(dir, 'mod.js');
  fs.writeFileSync(absPath, source);
  return { dir, absPath };
}

function candidate(id, name, absPath, kind = 'function') {
  return {
    id,
    module: 'mod.js',
    absPath,
    preferImport: false,
    segments: name === null ? [] : [name],
    path: name === null ? 'mod.js' : `mod.js.${name}`,
    kind,
    arg_strategy: 'none',
  };
}

const run = (dir, candidates, options = {}) =>
  runAll(candidates, {
    tmpDir: dir,
    progressLog: path.join(dir, 'progress.jsonl'),
    batchTimeoutMs: 4000,
    perCallTimeoutMs: 2000,
    ...options,
  });

function readProgress(dir) {
  const file = path.join(dir, 'progress.jsonl');
  if (!fs.existsSync(file)) return [];
  return fs
    .readFileSync(file, 'utf8')
    .split('\n')
    .filter((line) => line.trim())
    .map((line) => JSON.parse(line));
}

test('calls run in a separate process from the one planning them', async () => {
  const { dir, absPath } = makeModule('exports.a = () => {};\n');
  const results = await run(dir, [candidate(0, 'a', absPath)]);
  assert.equal(results[0].outcome, 'returned');
  const start = readProgress(dir).find((e) => e.ev === 'call_start');
  assert.ok(start.worker && start.worker !== process.pid, 'the call must not run in this process');
});

test('a synchronous infinite loop is killed and named', async () => {
  // The case an in-process timer cannot handle at all: a blocked event loop
  // never runs the timer that was supposed to save it. Only a kill from
  // outside ends this.
  const { dir, absPath } = makeModule(
    'exports.aFine = () => {};\nexports.bHangs = () => { while (true) {} };\nexports.cFine = () => {};\n',
  );
  const results = await run(
    dir,
    [candidate(0, 'aFine', absPath), candidate(1, 'bHangs', absPath), candidate(2, 'cFine', absPath)],
    { batchTimeoutMs: 1500, perCallTimeoutMs: 1500 },
  );
  const byId = Object.fromEntries(results.map((r) => [r.id, r]));
  assert.equal(byId[1].outcome, 'timeout', 'the hanging call must be identified, not just the batch');
  assert.equal(byId[1].killed, true);
});

test('a batch killed by one hang still yields results for the others', async () => {
  // The bisection exists for this: the kill takes down every candidate in the
  // batch, so without a re-run the innocent ones would have no result at all.
  const { dir, absPath } = makeModule(
    'exports.aHangs = () => { while (true) {} };\nexports.bFine = () => {};\nexports.cFine = () => {};\n',
  );
  const results = await run(
    dir,
    [candidate(0, 'aHangs', absPath), candidate(1, 'bFine', absPath), candidate(2, 'cFine', absPath)],
    { batchTimeoutMs: 1500, perCallTimeoutMs: 1500 },
  );
  const byId = Object.fromEntries(results.map((r) => [r.id, r]));
  assert.equal(byId[0].outcome, 'timeout');
  assert.equal(byId[1].outcome, 'returned');
  assert.equal(byId[2].outcome, 'returned');
});

test('a call that kills the process outright does not lose the rest', async () => {
  const { dir, absPath } = makeModule(
    'exports.aExits = () => { process.exit(1); };\nexports.bFine = () => {};\n',
  );
  const results = await run(dir, [candidate(0, 'aExits', absPath), candidate(1, 'bFine', absPath)]);
  const byId = Object.fromEntries(results.map((r) => [r.id, r]));
  assert.equal(byId[1].outcome, 'returned', 'a later candidate must still be attempted');
});

test('results survive the kill for everything that completed before it', async () => {
  const { dir, absPath } = makeModule(
    'exports.aFine = () => {};\nexports.bFine = () => {};\nexports.cHangs = () => { while (true) {} };\n',
  );
  const results = await run(
    dir,
    [candidate(0, 'aFine', absPath), candidate(1, 'bFine', absPath), candidate(2, 'cHangs', absPath)],
    { batchTimeoutMs: 1500, perCallTimeoutMs: 1500 },
  );
  const completed = results.filter((r) => r.outcome === 'returned').map((r) => r.id);
  assert.deepEqual(completed.sort(), [0, 1], 'lines written before the kill must survive it');
  // And the progress stream names the culprit the same way: a call_start with
  // no matching call_settled.
  const events = readProgress(dir);
  const started = new Set(events.filter((e) => e.ev === 'call_start').map((e) => e.id));
  const settled = new Set(events.filter((e) => e.ev === 'call_settled').map((e) => e.id));
  assert.ok(started.has(2) && !settled.has(2));
});

test('an exhausted budget marks the rest skipped rather than silently dropping them', async () => {
  const { dir, absPath } = makeModule(
    'exports.aSlow = () => { const end = Date.now() + 900; while (Date.now() < end) {} };\n' +
      'exports.bNever = () => {};\n',
  );
  const results = await run(
    dir,
    [candidate(0, 'aSlow', absPath), candidate(1, 'bNever', absPath)],
    { batchSize: 1, budgetMs: 1 },
  );
  const byId = Object.fromEntries(results.map((r) => [r.id, r]));
  // The budget is checked before each batch, so the first one always runs --
  // a zero budget means "stop after this", not "do nothing".
  assert.equal(byId[0].outcome, 'returned');
  // What matters is that the rest are reported, not omitted. "We ran out of
  // time before this candidate" and "this candidate failed" are different
  // facts, and only the first one argues for a bigger budget.
  assert.equal(byId[1].outcome, 'skipped_budget');
});

test('the worker re-import window is marked so it is not counted twice', async () => {
  // The worker loads the module again, so its top-level code runs a second
  // time. The bracketing events are how the attribution pass excludes that
  // window instead of double-counting the same import-time behavior.
  const { dir, absPath } = makeModule('console.log("TOP LEVEL");\nexports.a = () => {};\n');
  await run(dir, [candidate(0, 'a', absPath)]);
  const events = readProgress(dir);
  const start = events.find((e) => e.ev === 'worker_import_start');
  const end = events.find((e) => e.ev === 'worker_import_end');
  const firstCall = events.find((e) => e.ev === 'call_start');
  assert.ok(start && end && end.ok === true);
  assert.ok(end.ts <= firstCall.ts, 'the import window must close before any call opens');
});

test('planBatches packs candidates across modules into one worker', () => {
  // The regression this exists for: grouping by module alone produced one batch
  // per module, and real packages spread exports thinly -- hundreds of
  // candidates across hundreds of modules, so a batch size of 10 would still mean one fork per module.
  // Under load that turned a short analysis into a timeout
  // and lost runs.
  const candidates = [];
  for (let i = 0; i < 30; i += 1) {
    candidates.push({ id: i, module: `m${i}.js`, absPath: `/m${i}.js` });
  }
  const batches = planBatches(candidates, 10);
  assert.equal(batches.length, 3, `30 single-candidate modules should pack into 3 batches, got ${batches.length}`);
  assert.equal(batches[0].modules.length, 10, 'a worker must carry several modules');
});

test('planBatches keeps one module together and caps by candidate count', () => {
  const candidates = [
    { id: 0, module: 'a.js', absPath: '/a.js' },
    { id: 1, module: 'b.js', absPath: '/b.js' },
    { id: 2, module: 'a.js', absPath: '/a.js' },
    { id: 3, module: 'a.js', absPath: '/a.js' },
  ];
  const batches = planBatches(candidates, 2);
  // a.js's three candidates chunk at the cap; nothing exceeds it.
  for (const batch of batches) {
    assert.ok(batchCandidates(batch).length <= 2, 'a batch must not exceed the candidate cap');
  }
  assert.deepEqual(
    batches.flatMap((b) => batchCandidates(b).map((c) => c.id)).sort((x, y) => x - y),
    [0, 1, 2, 3],
  );
});

test('every candidate gets exactly one result, in the order it was listed', async () => {
  const { dir, absPath } = makeModule('exports.a = () => {};\nexports.b = () => {};\n');
  const candidates = [candidate(0, 'a', absPath), candidate(1, 'b', absPath)];
  const results = await run(dir, candidates);
  assert.deepEqual(results.map((r) => r.id), [0, 1]);
});

test('a module that fails to load in the worker marks its candidates, not the run', async () => {
  const { dir } = makeModule('exports.a = () => {};\n');
  const missing = path.join(dir, 'does-not-exist.js');
  const results = await run(dir, [candidate(0, 'a', missing)]);
  assert.equal(results[0].outcome, 'not_attempted');
});
