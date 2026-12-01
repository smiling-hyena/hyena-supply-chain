'use strict';
// Runs call candidates in forked worker processes, a batch at a time, and
// identifies the culprit when a batch does not come back.
//
// The timeout has to be enforced from outside the process doing the work.
// JavaScript is single-threaded: a `while (true) {}` in a called function
// blocks the event loop, so a setTimeout in the same process never fires --
// the one guard that looks sufficient is the one that cannot work. SIGKILL
// from the parent is the only thing that reliably ends it.
//
// One worker at a time, deliberately. Parallel workers would multiply
// throughput, and would also multiply pressure on the container's pid and
// memory limits (see run.sh's --pids-limit/--memory) while interleaving their
// appends into the shared hook logs, which is what makes behavior attributable
// to a specific call in the first place. Sequential is the property that keeps
// the measurement meaningful.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { fork } = require('child_process');

const WORKER = path.join(__dirname, 'call-worker.cjs');

// Per function, when a batch has been bisected down to a single candidate.
const PER_CALL_TIMEOUT_MS = Number(process.env.DAST_PER_CALL_TIMEOUT_MS || 5000);
// A whole batch. Generous relative to PER_CALL_TIMEOUT_MS because a batch that
// is merely slow should finish rather than be re-run one call at a time.
const BATCH_TIMEOUT_MS = Number(process.env.DAST_BATCH_TIMEOUT_MS || 60000);
const BATCH_SIZE = Number(process.env.DAST_BATCH_SIZE || 10);

// Candidates are packed into as few worker processes as possible, grouped by
// module so each module is imported once per worker rather than once per call.
//
// Packing *across* modules is what makes the grouping worth anything. Grouping
// alone produced one batch per module, and a real package spreads its exports
// thinly: a large package can offer hundreds of candidates across hundreds of
// modules, roughly one each, so a batch size of 10 would still mean one fork
// and import per module. Under load that turns a short analysis into a
// timeout.
//
// A batch is capped by candidate count, not module count, so one enormous
// module cannot make a batch unbounded while many small ones still travel
// together.
function planBatches(candidates, batchSize = BATCH_SIZE) {
  const byModule = new Map();
  for (const candidate of candidates) {
    if (!byModule.has(candidate.module)) byModule.set(candidate.module, []);
    byModule.get(candidate.module).push(candidate);
  }

  const batches = [];
  let current = null;
  const flush = () => {
    if (current && current.modules.length) batches.push(current);
    current = null;
  };

  for (const [moduleName, group] of byModule) {
    for (let i = 0; i < group.length; i += batchSize) {
      const slice = group.slice(i, i + batchSize);
      if (current && current.size + slice.length > batchSize) flush();
      if (!current) current = { modules: [], size: 0 };
      current.modules.push({
        module: moduleName,
        absPath: slice[0].absPath,
        preferImport: !!slice[0].preferImport,
        candidates: slice,
      });
      current.size += slice.length;
      if (current.size >= batchSize) flush();
    }
  }
  flush();
  return batches;
}

// Every candidate a batch covers, across all the modules packed into it.
function batchCandidates(batch) {
  return batch.modules.flatMap((entry) => entry.candidates);
}

function readResults(file) {
  let text = '';
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch {
    return [];
  }
  const rows = [];
  for (const line of text.split('\n')) {
    if (!line.trim()) continue;
    try {
      rows.push(JSON.parse(line));
    } catch {
      // A kill mid-write truncates exactly one line. Dropping it is the point
      // of JSONL; the lines before it are still evidence.
    }
  }
  return rows;
}

// Resolves when the worker exits, or kills it and resolves when the timeout
// wins. SIGKILL rather than SIGTERM: a handler-free kill is the only signal a
// blocked event loop cannot ignore.
function runWorker(specPath, timeoutMs) {
  return new Promise((resolve) => {
    const child = fork(WORKER, [specPath], { stdio: ['ignore', 'ignore', 'ignore', 'ipc'] });
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try {
        child.kill('SIGKILL');
      } catch {
        // already gone
      }
      resolve({ timedOut: true });
    }, timeoutMs);
    child.on('exit', (code, signal) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ timedOut: false, code, signal });
    });
    child.on('error', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ timedOut: false, error: true });
    });
  });
}

// Returns null rather than throwing: a spec that cannot be written is a reason
// to record those candidates as not attempted, not a reason to abandon every
// remaining batch.
function writeSpec(dir, batch, progressLog, resultLog, tag) {
  const specPath = path.join(dir, `dast-batch-${tag}.json`);
  try {
    fs.mkdirSync(dir, { recursive: true });
  } catch {
    // already there, or unusable -- the write below is the real test
  }
  fs.writeFileSync(
    specPath,
    JSON.stringify({ progressLog, resultLog, modules: batch.modules }),
  );
  return specPath;
}

function trySpec(dir, batch, progressLog, resultLog, tag) {
  try {
    return writeSpec(dir, batch, progressLog, resultLog, tag);
  } catch {
    return null;
  }
}

/**
 * Runs every candidate, batched, and returns one result per candidate.
 *
 * A batch that times out is re-run one candidate at a time. That costs an
 * extra pass over the batch, but "some call in this group of ten hung" is not
 * a finding -- naming the function is. The re-run is also how the other nine
 * get their results at all, since the kill took them down with the culprit.
 */
async function runAll(candidates, options = {}) {
  const dir = options.tmpDir || os.tmpdir();
  const progressLog = options.progressLog;
  const batchTimeoutMs = options.batchTimeoutMs ?? BATCH_TIMEOUT_MS;
  const perCallTimeoutMs = options.perCallTimeoutMs ?? PER_CALL_TIMEOUT_MS;
  const batchSize = options.batchSize ?? BATCH_SIZE;
  const budgetMs = options.budgetMs ?? Infinity;
  const startedAt = Date.now();

  const results = new Map();
  const batches = planBatches(candidates, batchSize);

  for (let index = 0; index < batches.length; index += 1) {
    const batch = batches[index];
    if (Date.now() - startedAt > budgetMs) {
      for (const candidate of batchCandidates(batch)) {
        if (!results.has(candidate.id)) results.set(candidate.id, { ...candidate, outcome: 'skipped_budget' });
      }
      continue;
    }
    const resultLog = path.join(dir, `dast-batch-${index}.jsonl`);
    try {
      fs.rmSync(resultLog, { force: true });
    } catch {
      // nothing to remove
    }
    const specPath = trySpec(dir, batch, progressLog, resultLog, String(index));
    if (specPath === null) {
      for (const candidate of batchCandidates(batch)) {
        results.set(candidate.id, { ...candidate, outcome: 'not_attempted', error: 'could not write batch spec' });
      }
      continue;
    }
    const outcome = await runWorker(specPath, batchTimeoutMs);
    for (const row of readResults(resultLog)) results.set(row.id, row);

    const missing = batchCandidates(batch).filter((candidate) => !results.has(candidate.id));
    if (!outcome.timedOut && missing.length === 0) continue;

    // Either the batch was killed or the worker died partway. Re-run what is
    // left individually so the one that did it is named and the rest still
    // get their results.
    for (const candidate of missing) {
      if (Date.now() - startedAt > budgetMs) {
        results.set(candidate.id, { ...candidate, outcome: 'skipped_budget' });
        continue;
      }
      const soloLog = path.join(dir, `dast-solo-${candidate.id}.jsonl`);
      try {
        fs.rmSync(soloLog, { force: true });
      } catch {
        // nothing to remove
      }
      const soloSpec = trySpec(
        dir,
        { modules: [{ module: candidate.module, absPath: candidate.absPath, preferImport: !!candidate.preferImport, candidates: [candidate] }] },
        progressLog,
        soloLog,
        `solo-${candidate.id}`,
      );
      if (soloSpec === null) {
        results.set(candidate.id, { ...candidate, outcome: 'not_attempted', error: 'could not write batch spec' });
        continue;
      }
      const soloOutcome = await runWorker(soloSpec, perCallTimeoutMs);
      const rows = readResults(soloLog);
      if (rows.length > 0) {
        results.set(rows[0].id, rows[0]);
      } else {
        // Isolated, given its own budget, and it still did not come back.
        results.set(candidate.id, {
          ...candidate,
          outcome: soloOutcome.timedOut ? 'timeout' : 'not_attempted',
          killed: soloOutcome.timedOut || undefined,
        });
      }
    }
  }

  // Ordered by id so the output matches the candidate list even though the
  // batches ran grouped by module.
  return candidates.map(
    (candidate) => results.get(candidate.id) || { ...candidate, outcome: 'not_attempted' },
  );
}

module.exports = {
  BATCH_SIZE,
  BATCH_TIMEOUT_MS,
  PER_CALL_TIMEOUT_MS,
  planBatches,
  batchCandidates,
  readResults,
  runAll,
};
