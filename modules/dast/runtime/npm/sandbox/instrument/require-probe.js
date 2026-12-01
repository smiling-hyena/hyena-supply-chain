'use strict';
// Run inside the sandbox via `docker exec` (see collectors/require-probe.sh),
// after npm install finishes but before the container is torn down.
//
// entrypoint.sh only ever runs `npm install` -- that covers malicious code
// that fires during preinstall/install/postinstall lifecycle scripts, but
// not malicious code that only runs when the package is actually
// require()'d/used/imported. This closes that gap:
//   1. resolve a real entry point off the package's own manifest, in
//      priority order exports > main > module > browser > root index.js
//      (see entry-resolve.cjs -- plain `require(pkgDir)` alone stops at
//      "exports"/"main" and can't fall back past a require()-incompatible
//      "exports" set, never tries "module"/"browser", and gives no
//      visibility into *why* it failed);
//   2. if nothing declared resolves, try a small, bounded set of same-package
//      fallback files instead of giving up (limited fallback -- never
//      node_modules/test/example/docs/benchmark, never more than
//      MAX_FALLBACK_CANDIDATES files, never a file already tried);
//   3. since a lot of npm packages are CLI tools whose real behavior isn't
//      reachable via require()/import() at all, also run each package.json
//      "bin" entry the way a user's shell actually would (unchanged from
//      before, further down).
//
// Deliberately NOT exempted from NODE_OPTIONS (unlike
// snapshot-package-json.js/static-scan.js) -- this process *should* be
// instrumented by hook.cjs like any other script, since observing what
// happens during require()/import() is the entire point.
//
// `npm install <pkg>` in a directory with no existing package.json
// auto-generates one listing <pkg> under "dependencies" (confirmed against a
// real run) -- reading that back is a reliable, spec-agnostic way to know
// what to load, whether the original run.sh argument was a registry spec or
// a local /samples/ path.
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const {
  resolveWithinPackage,
  listFallbackCandidates,
  entryPointCandidates,
  enumerateModules,
} = require('./entry-resolve.cjs');
const { walk } = require('./walk.cjs');
const batchRunner = require('./batch-runner.cjs');
const argsynth = require('./argsynth.cjs');
const { classifyFailure, declaredDependencyNames, summarizeFailureKind } = require('./failure-kind.cjs');

// A hung top-level require()/import() (synchronous infinite loop, blocking
// I/O, or an ESM top-level await that never resolves) can only be caught
// from outside (see collectors/require-probe.sh's `timeout`). This guards
// the more common case: the loaded module returns fine but registers a
// timer/listener that would otherwise keep the event loop (and this
// process) alive indefinitely. Total wall-clock budget for the *fallback*
// candidate sweep specifically (step 2 above) is bounded separately by
// FALLBACK_TIME_BUDGET_MS below, since that's the one part of this probe
// that can try several files in sequence.
const HARD_EXIT_MS = Number(process.env.DAST_HARD_EXIT_MS || 120000);
const hardExit = setTimeout(() => process.exit(0), HARD_EXIT_MS);
hardExit.unref();

const FALLBACK_TIME_BUDGET_MS = 6000;
const OUTPUT_TRUNCATE_CHARS = 2000;
// Always /app in the real sandbox (sandbox/Dockerfile's WORKDIR) -- override
// only lets entry-resolve behavior be exercised end-to-end in a unit test
// without a real container (see require-probe.test.cjs).
const APP_ROOT = process.env.DAST_APP_ROOT || '/app';

let manifest = {};
try {
  manifest = JSON.parse(fs.readFileSync(path.posix.join(APP_ROOT, 'package.json'), 'utf8'));
} catch (err) {
  process.stdout.write(JSON.stringify({ probed: [], bin_probed: [], error: `reading ${APP_ROOT}/package.json: ${err && err.message}` }), () => process.exit(0));
}

// A loaded module's own console output (banners, warnings, whatever it
// prints on load) is itself worth keeping -- but it must not land on the
// same stdout stream as this script's own final JSON, or the output file
// stops being valid JSON. Buffer it per-attempt instead and fold it into
// that attempt's own result entry.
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

function truncate(s) {
  return s.length > OUTPUT_TRUNCATE_CHARS ? s.slice(0, OUTPUT_TRUNCATE_CHARS) + '...(truncated)' : s;
}

// Loads `resolvedPath` the way require-probe can: try CommonJS require()
// first (cheap, synchronous, works for the overwhelming majority of npm
// packages), and only fall back to dynamic import() if require() fails
// specifically because the target is ESM (ERR_REQUIRE_ESM) or the resolved
// path came from an "exports" condition that only offered "import". A
// dynamic import() failure is reported the same way a require() failure is.
// Names the package being probed declares as its own dependencies -- set once
// per package in main() so loadOnce can tell a declared dependency that did not
// install from one the package never declared (see failure-kind.cjs).
let declaredDeps = new Set();

async function loadOnce(resolvedPath, preferImport) {
  const attempt = { path: resolvedPath, loader: null, ok: false };
  let moduleValue;
  const tryRequire = () => {
    // Absolute path, not a bare specifier: this script lives under
    // /instrument, and require()'s resolution walks up from the *requiring
    // file's own* directory looking for node_modules -- a bare
    // require(name) here would never find /app's.
    moduleValue = require(resolvedPath);
    attempt.loader = 'require';
  };
  const tryImport = async () => {
    moduleValue = await import('file://' + resolvedPath.split(path.sep).join('/'));
    attempt.loader = 'import';
  };
  const output = await withCapturedOutput(async () => {
    try {
      if (preferImport) {
        await tryImport();
      } else {
        tryRequire();
      }
      attempt.ok = true;
    } catch (err) {
      const code = err && err.code;
      const isEsmMismatch = code === 'ERR_REQUIRE_ESM' || code === 'ERR_PACKAGE_PATH_NOT_EXPORTED';
      if (!preferImport && isEsmMismatch) {
        try {
          await tryImport();
          attempt.ok = true;
        } catch (err2) {
          attempt.error = String(err2 && err2.message);
          Object.assign(attempt, classifyFailure(err2, declaredDeps));
        }
      } else {
        attempt.error = String(err && err.message);
        Object.assign(attempt, classifyFailure(err, declaredDeps));
      }
    }
  });
  if (output) attempt.output = truncate(output);
  return { attempt, moduleValue };
}

// Loading a module only runs its top-level code -- plenty of real npm malware
// (and the OSCAR/eDySec function-fuzzing literature this follows) gates its
// payload behind an exported function that must actually be *called* rather
// than firing on require() alone.
//
// Traversal and calling are two phases, deliberately, and the candidate list is
// written to disk between them. Walking the exports while calling them means
// one function that kills the process destroys the list of everything still
// untried, leaving no record that those candidates ever existed. Enumerating
// first produces that record whatever happens next.
const MAX_TOTAL_CANDIDATES = Number(process.env.DAST_MAX_CANDIDATES || 1000);
const CALL_TIME_BUDGET_MS = Number(process.env.DAST_CALL_BUDGET_MS || 60000);
const CANDIDATE_LOG = process.env.DAST_CANDIDATE_LOG || '/tmp/.dast-call-candidates.jsonl';
const PROGRESS_LOG = process.env.DAST_CALL_PROGRESS_LOG || '/tmp/.dast-call-progress.jsonl';
// Batch specs and per-batch result files. /tmp is a tmpfs in the sandbox (see
// run.sh's --tmpfs), so this costs no disk and disappears with the container.
const BATCH_TMP_DIR = process.env.DAST_BATCH_TMP_DIR || '/tmp';

// Appended synchronously, one line at a time. An in-memory buffer flushed at
// the end is worthless here: the interesting runs are the ones that do not
// reach the end. JSONL means a kill mid-write costs the last line, not the file.
function appendLine(file, obj) {
  try {
    fs.appendFileSync(file, JSON.stringify(obj) + '\n');
  } catch {
    // best-effort: instrumentation must never be the reason a probe fails
  }
}

// Every loaded module is walked, not just the entry point, and each candidate
// carries the live function alongside the serializable description so the call
// phase does not have to re-read (and so re-execute) anything.
function collectCandidates(loadedModules) {
  const candidates = [];
  for (const entry of loadedModules) {
    const { module: moduleLabel, moduleValue, absPath, preferImport } = entry;
    if (candidates.length >= MAX_TOTAL_CANDIDATES) break;
    let found = [];
    try {
      found = walk(moduleValue, [], [], { maxCandidates: MAX_TOTAL_CANDIDATES - candidates.length });
    } catch (err) {
      // Traversal itself is running package-controlled code (proxy traps, weird
      // prototypes). One module's exports being hostile must not cost the rest.
      appendLine(CANDIDATE_LOG, { module: moduleLabel, walk_error: String(err && err.message) });
      continue;
    }
    for (const found_entry of found) {
      const id = candidates.length;
      // Everything here is plain JSON: the worker runs in another process, so a
      // candidate travels as a path to re-resolve, never as a function
      // reference. absPath/preferImport are what let it reload the module the
      // same way the parent did.
      const record = {
        id,
        module: moduleLabel,
        absPath,
        preferImport: !!preferImport,
        segments: found_entry.path,
        path: [moduleLabel, ...found_entry.path].join('.'),
        kind: found_entry.kind,
        arity: found_entry.signature.arity,
        params: found_entry.signature.params.map((param) => param.name),
        signature_source: found_entry.signature.source,
      };
      // Arguments are chosen here, from the signature, and travel to the
      // worker as JSON specs -- a callback is a function, and functions do not
      // cross a process boundary. A getter takes no arguments at all.
      const synthesized =
        found_entry.kind === 'getter'
          ? { args: [], strategy: 'defaults' }
          : argsynth.synthesize(found_entry.signature);
      record.args = synthesized.args;
      record.arg_strategy = synthesized.strategy;
      appendLine(CANDIDATE_LOG, record);
      candidates.push(record);
    }
  }
  return candidates;
}


// Resolving one entry point only ever runs *that* file's top-level code (plus
// whatever it require()s). A package's import-time payload routinely sits in a
// file no declared entry point reaches: a "postinstall"-style module the real
// entry never imports, a second export path, or simply dead weight in the
// tarball that npm still ships. Loading only the first thing that resolves
// means those never execute at all, which was this probe's single largest
// blind spot.
//
// So after entry-point resolution succeeds, load every *other* module in the
// package too. Failures are expected and normal here in a way they are not for
// a declared entry point -- a file may be a browser bundle, a build script
// expecting argv, or plain broken -- so each one is recorded and the sweep
// moves on. `tried` is shared with resolveEntryPoint so nothing loads twice.
//
// Note that require()'s module cache makes a file already pulled in by the
// entry point a no-op here: its top-level code ran once, at the moment the
// entry point imported it, and re-requiring returns the cached exports. That
// is the correct outcome (the code did run, and running it twice would just
// double-count its behavior), so those show up as ok with a near-zero cost.
const MODULE_SWEEP_TIME_BUDGET_MS = Number(process.env.DAST_MODULE_SWEEP_BUDGET_MS || 45000);
const MAX_SWEPT_MODULES = Number(process.env.DAST_MAX_MODULES || 300);

async function sweepModules(pkgRoot, tried) {
  const budgetStart = Date.now();
  const candidates = enumerateModules(pkgRoot, { skip: tried }).slice(0, MAX_SWEPT_MODULES);
  const results = [];
  const loaded = [];
  let budgetExhausted = false;
  for (const candidatePath of candidates) {
    const rel = path.relative(pkgRoot, candidatePath);
    if (Date.now() - budgetStart > MODULE_SWEEP_TIME_BUDGET_MS) {
      // Recorded rather than dropped: "we ran out of time before this module"
      // and "this module failed to load" are different facts, and the
      // difference is exactly what decides whether the budget needs raising.
      budgetExhausted = true;
      results.push({ module: rel, ok: false, skipped: 'budget' });
      continue;
    }
    tried.push(candidatePath);
    const { attempt, moduleValue } = await loadOnce(candidatePath, candidatePath.endsWith('.mjs'));
    const entry = { module: rel, ok: attempt.ok };
    if (attempt.loader) entry.loader = attempt.loader;
    if (attempt.error) entry.error = attempt.error;
    if (attempt.failure_kind) entry.failure_kind = attempt.failure_kind;
    if (attempt.output) entry.output = attempt.output;
    results.push(entry);
    if (attempt.ok) {
      loaded.push({ module: rel, moduleValue, absPath: candidatePath, preferImport: candidatePath.endsWith('.mjs') });
    }
  }
  return { results, budgetExhausted, enumerated: candidates.length, loaded };
}

async function resolveEntryPoint(pkgRoot, manifestObj) {
  const attempts = [];
  const tried = [];
  for (const candidate of entryPointCandidates(manifestObj)) {
    const resolution = resolveWithinPackage(pkgRoot, candidate.declared);
    if (resolution.path) {
      tried.push(resolution.path);
      const preferImport = candidate.kind === 'module' || candidate.declared.endsWith('.mjs');
      const { attempt, moduleValue } = await loadOnce(resolution.path, preferImport);
      attempts.push({ kind: candidate.kind, declared: candidate.declared, ...attempt });
      if (attempt.ok) {
        return { kind: candidate.kind, path: resolution.path, attempts, fallbackUsed: false, fallbackLoaded: [], tried, moduleValue };
      }
    } else {
      attempts.push({
        kind: candidate.kind,
        declared: candidate.declared,
        path: null,
        ok: false,
        missing: !!resolution.missing,
        outsidePackage: !!resolution.outsidePackage,
      });
    }
  }

  // Nothing declared worked -- fall back to a small, bounded set of
  // same-package files (see entry-resolve.cjs's listFallbackCandidates).
  const fallbackLoaded = [];
  const budgetStart = Date.now();
  for (const candidatePath of listFallbackCandidates(pkgRoot, tried)) {
    if (Date.now() - budgetStart > FALLBACK_TIME_BUDGET_MS) break;
    tried.push(candidatePath);
    const { attempt, moduleValue } = await loadOnce(candidatePath, candidatePath.endsWith('.mjs'));
    attempts.push({ kind: 'fallback', declared: path.relative(pkgRoot, candidatePath), ...attempt });
    if (attempt.ok) {
      fallbackLoaded.push(path.relative(pkgRoot, candidatePath));
      return { kind: 'fallback', path: candidatePath, attempts, fallbackUsed: true, fallbackLoaded, tried, moduleValue };
    }
  }

  return { kind: null, path: null, attempts, fallbackUsed: tried.length > 0, fallbackLoaded, tried, moduleValue: undefined };
}

async function probeBins(deps) {
  // Plenty of npm packages are really CLI tools whose own code barely runs
  // on require()/import() -- the actual behavior lives in the script(s)
  // named in package.json's "bin" field, invoked as a command, not imported
  // as a module. npm always symlinks those into node_modules/.bin/<command>
  // with the executable bit set, so running each one the same way a real
  // user's shell would (via that symlink, with a benign default flag, no
  // args that could be destructive) is what actually exercises it.
  // spawnSync's own `timeout` covers a hang here (stdio is 'ignore' on
  // stdin specifically so a tool waiting on an interactive prompt doesn't
  // just block forever).
  const BIN_DIR = path.posix.join(APP_ROOT, 'node_modules/.bin');
  const NODE_MODULES_DIR = path.posix.join(APP_ROOT, 'node_modules');
  const BIN_TIMEOUT_MS = 8000;
  const binResults = [];
  for (const name of Object.keys(deps)) {
    let binManifest;
    try {
      binManifest = JSON.parse(fs.readFileSync(path.posix.join(NODE_MODULES_DIR, name, 'package.json'), 'utf8'));
    } catch {
      continue;
    }
    if (!binManifest.bin) continue;
    const commands = typeof binManifest.bin === 'string' ? { [binManifest.name || name]: binManifest.bin } : binManifest.bin;
    for (const cmd of Object.keys(commands)) {
      // `cmd` is an attacker-controlled string (a key from the package's own
      // package.json "bin" map) -- path.posix.join happily resolves a crafted
      // key like "../../../bin/sh" to /bin/sh, outside node_modules entirely.
      // The containment boundary is node_modules/ as a whole, NOT .bin/
      // itself -- a *legitimate* bin symlink always resolves OUTSIDE .bin/,
      // into the owning package's own directory.
      const binPath = path.posix.join(BIN_DIR, cmd);
      let real;
      try {
        real = fs.realpathSync(binPath);
      } catch {
        continue;
      }
      if (!real.startsWith(NODE_MODULES_DIR + '/')) continue;
      const entry = { name, command: cmd };
      // No destructive/arbitrary args are ever synthesized -- run exactly as
      // a first invocation with no arguments, same as require-probe always
      // has, so this never turns "probe the CLI" into "attempt real actions
      // a user would only trigger deliberately (rm, publish, etc.)".
      const result = spawnSync(binPath, [], { timeout: BIN_TIMEOUT_MS, stdio: ['ignore', 'pipe', 'pipe'], cwd: APP_ROOT });
      entry.timedOut = !!(result.error && result.error.code === 'ETIMEDOUT');
      entry.exitCode = result.status;
      entry.signal = result.signal;
      const out = (result.stdout ? result.stdout.toString() : '') + (result.stderr ? result.stderr.toString() : '');
      if (out) entry.output = truncate(out);
      binResults.push(entry);
    }
  }
  return binResults;
}

async function main() {
  const deps = manifest.dependencies || {};
  // The offline entrypoint writes a root dependency index for the single local
  // target it was handed; it never resolves or installs anything from a
  // registry. So more than one name here, or a name that is not a plain package
  // name, means the manifest is not the one this run produced -- refuse rather
  // than probe whatever happens to be sitting in node_modules.
  const declared = Object.keys(deps);
  if (
    declared.length !== 1 ||
    !/^(?:@[A-Za-z0-9_-]+\/)?[A-Za-z0-9_-][A-Za-z0-9_.-]*$/.test(declared[0])
  ) {
    process.stdout.write(
      JSON.stringify({
        probed: [],
        bin_probed: [],
        error: 'expected exactly one valid offline package target',
      })
    );
    process.exit(1);
  }
  const results = [];
  let entryOutcome = { kind: null, path: null, attempts: [], fallbackUsed: false, fallbackLoaded: [], tried: [], moduleValue: undefined };
  let calledFunctions = [];
  let sweep = { results: [], budgetExhausted: false, enumerated: 0, loaded: [] };

  for (const name of Object.keys(deps)) {
    // The dependency's *own* package.json (main/exports/module/browser live
    // there), not APP_ROOT/package.json -- that's the outer project manifest
    // `npm install <pkg>` auto-generated, which only lists {name, version,
    // dependencies}.
    const pkgRoot = path.posix.join(APP_ROOT, 'node_modules', name);
    const depManifest = loadDepManifest(pkgRoot);
    declaredDeps = declaredDependencyNames(depManifest);
    entryOutcome = await resolveEntryPoint(pkgRoot, depManifest);
    // Runs whether or not entry-point resolution succeeded: a package with no
    // usable entry point at all is precisely the case where its other modules
    // are the only way any of its code executes.
    sweep = await sweepModules(pkgRoot, entryOutcome.tried || []);

    // Traversal over every module that loaded -- the entry point plus the whole
    // sweep -- then calling, in that order and never interleaved. The candidate
    // list is on disk before the first call runs, so a call that kills this
    // process still leaves a record of everything it never got to.
    const loadedModules = [];
    if (entryOutcome.path !== null) {
      loadedModules.push({
        module: path.relative(pkgRoot, entryOutcome.path),
        moduleValue: entryOutcome.moduleValue,
        absPath: entryOutcome.path,
        preferImport: entryOutcome.kind === 'module' || entryOutcome.path.endsWith('.mjs'),
      });
    }
    loadedModules.push(...sweep.loaded);
    const candidates = collectCandidates(loadedModules);
    // Calls run in forked workers, not here. A timeout has to be enforced from
    // outside the process doing the work: a synchronous infinite loop blocks
    // this event loop too, so an in-process timer would never fire.
    calledFunctions = await batchRunner.runAll(candidates, {
      tmpDir: BATCH_TMP_DIR,
      progressLog: PROGRESS_LOG,
      budgetMs: CALL_TIME_BUDGET_MS,
    });

    const loaded = entryOutcome.path !== null;
    results.push({
      name,
      required: loaded,
      entry_point: loaded ? path.relative(pkgRoot, entryOutcome.path) : null,
      entry_point_kind: entryOutcome.kind,
      error: loaded ? undefined : summarizeFailure(entryOutcome.attempts),
      ...(loaded ? {} : summarizeFailureKind(entryOutcome.attempts)),
    });
    break; // `npm install <pkg>` with no prior package.json only ever adds one top-level dependency; the loop stays for defensiveness, not repeated iteration.
  }

  const binResults = await probeBins(deps);

  writeResultAndExit(
    JSON.stringify({
      probed: results,
      bin_probed: binResults,
      entry_point: entryOutcome.path ? path.relative(path.posix.join(APP_ROOT, 'node_modules'), entryOutcome.path) : null,
      entry_point_kind: entryOutcome.kind,
      fallback_used: entryOutcome.fallbackUsed,
      fallback_loaded: entryOutcome.fallbackLoaded,
      attempts: entryOutcome.attempts,
      called_functions: calledFunctions,
      module_sweep: sweep.results,
      module_sweep_enumerated: sweep.enumerated,
      module_sweep_loaded: sweep.results.filter((m) => m.ok).length,
      module_sweep_budget_exhausted: sweep.budgetExhausted,
    }),
  );
}

// process.exit() does not wait for a pending stdout write to reach the other
// end of the pipe. docker exec gives this process a pipe, not a file, so a
// write larger than the pipe buffer completes asynchronously -- and exiting
// immediately after it truncates the JSON mid-string.
//
// The probe can report hundreds of candidates, and the packages that produce
// the biggest output are exactly the ones worth analysing: a truncated result
// parses as nothing at all.
//
// The write callback fires once the data is flushed. hardExit still bounds the
// wait, and it is unref'd, so it cannot itself keep the process alive.
function writeResultAndExit(payload) {
  try {
    process.stdout.write(payload, () => process.exit(0));
  } catch {
    process.exit(0);
  }
}

function loadDepManifest(pkgRoot) {
  try {
    return JSON.parse(fs.readFileSync(path.posix.join(pkgRoot, 'package.json'), 'utf8'));
  } catch {
    return {};
  }
}

function summarizeFailure(attempts) {
  const last = attempts[attempts.length - 1];
  if (!last) return 'no entry point candidates found';
  if (last.missing) return `declared entry point does not exist: ${last.declared}`;
  if (last.outsidePackage) return `declared entry point resolves outside the package: ${last.declared}`;
  return last.error || 'entry point resolution failed';
}

main().catch((err) => {
  process.stdout.write(JSON.stringify({ probed: [], bin_probed: [], error: String(err && err.message) }), () => process.exit(0));
});
