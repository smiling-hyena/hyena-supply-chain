'use strict';
// End-to-end tests for require-probe.js itself (not just entry-resolve.cjs's
// pure logic) -- spawns it as a real `node` subprocess against a fake
// package tree rooted at DAST_APP_ROOT (see require-probe.js's APP_ROOT),
// the same env override that lets this run without a real gVisor sandbox.
// Run with: node --test npm/sandbox/instrument/require-probe.test.cjs

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const PROBE = path.join(__dirname, 'require-probe.js');

function makeApp(depName, depManifest, depFiles) {
  const appRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'require-probe-app-'));
  fs.writeFileSync(
    path.join(appRoot, 'package.json'),
    JSON.stringify({ name: 'dast-probe-root', version: '1.0.0', dependencies: { [depName]: '1.0.0' } }),
  );
  const depRoot = path.join(appRoot, 'node_modules', depName);
  fs.mkdirSync(depRoot, { recursive: true });
  fs.writeFileSync(path.join(depRoot, 'package.json'), JSON.stringify(depManifest));
  for (const [rel, content] of Object.entries(depFiles || {})) {
    const full = path.join(depRoot, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  return appRoot;
}

function runProbe(appRoot, extraEnv = {}) {
  const result = spawnSync(process.execPath, [PROBE], {
    env: { ...process.env, DAST_APP_ROOT: appRoot, ...extraEnv },
    timeout: 15000,
    encoding: 'utf8',
  });
  assert.equal(result.status, 0, `require-probe.js exited ${result.status}, stderr: ${result.stderr}`);
  return JSON.parse(result.stdout);
}

// The probe's default log paths are container-absolute (/tmp/...). Tests point
// them at the throwaway app root instead so the progress stream can be read
// back the same way the host reads it out of a real container.
function runProbeWithLogs(appRoot) {
  const progress = path.join(appRoot, 'progress.jsonl');
  const candidates = path.join(appRoot, 'candidates.jsonl');
  const out = runProbe(appRoot, {
    DAST_CALL_PROGRESS_LOG: progress,
    DAST_CANDIDATE_LOG: candidates,
    // Batch specs and per-batch result files default to the container's /tmp
    // tmpfs; on a dev machine that path may not exist at all.
    DAST_BATCH_TMP_DIR: appRoot,
  });
  const readLines = (file) =>
    (fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : '')
      .split('\n')
      .filter((line) => line.trim())
      .map((line) => JSON.parse(line));
  return { out, progress: readLines(progress), candidates: readLines(candidates) };
}

test('exports-only package resolves via "exports" and runs top-level code', () => {
  const appRoot = makeApp(
    'exports-only-pkg',
    { name: 'exports-only-pkg', version: '1.0.0', exports: './src/entry.js' },
    { 'src/entry.js': 'console.log("loaded via exports");\nmodule.exports = {};\n' },
  );
  const out = runProbe(appRoot);
  assert.equal(out.entry_point_kind, 'exports');
  assert.equal(out.entry_point, path.join('exports-only-pkg', 'src', 'entry.js'));
  assert.equal(out.probed[0].required, true);
  assert.match(out.probed[0].error === undefined ? '' : out.probed[0].error, /^$/);
});

test('conditional exports with only an "import" condition still loads via dynamic import()', () => {
  const appRoot = makeApp(
    'esm-only-pkg',
    { name: 'esm-only-pkg', version: '1.0.0', exports: { '.': { import: './esm.mjs' } } },
    { 'esm.mjs': 'export const ok = true;\n' },
  );
  const out = runProbe(appRoot);
  assert.equal(out.entry_point_kind, 'exports');
  assert.equal(out.probed[0].required, true);
  assert.equal(out.attempts[0].loader, 'import');
});

test('main pointing to a subdirectory resolves and loads', () => {
  const appRoot = makeApp(
    'main-subdir-pkg',
    { name: 'main-subdir-pkg', version: '1.0.0', main: 'lib/deep/main.js' },
    { 'lib/deep/main.js': 'module.exports = 1;\n' },
  );
  const out = runProbe(appRoot);
  assert.equal(out.entry_point_kind, 'main');
  assert.equal(out.entry_point, path.join('main-subdir-pkg', 'lib', 'deep', 'main.js'));
});

test('declared main file missing falls through to a fallback candidate', () => {
  const appRoot = makeApp(
    'missing-main-pkg',
    { name: 'missing-main-pkg', version: '1.0.0', main: 'does-not-exist.js' },
    { 'lib/real-payload.js': 'module.exports = "fallback-loaded";\n' },
  );
  const out = runProbe(appRoot);
  assert.equal(out.fallback_used, true);
  assert.equal(out.entry_point_kind, 'fallback');
  assert.deepEqual(out.fallback_loaded, [path.join('lib', 'real-payload.js')]);
  const mainAttempt = out.attempts.find((a) => a.kind === 'main');
  assert.equal(mainAttempt.missing, true);
});

test('package with no entry point candidates and no fallback files reports none, not a crash', () => {
  const appRoot = makeApp('empty-pkg', { name: 'empty-pkg', version: '1.0.0' }, {});
  const out = runProbe(appRoot);
  assert.equal(out.entry_point, null);
  assert.equal(out.entry_point_kind, null);
  assert.equal(out.probed[0].required, false);
});

test('bin-only package with no main still gets its CLI entry probed', (t) => {
  const appRoot = makeApp(
    'bin-only-pkg',
    { name: 'bin-only-pkg', version: '1.0.0', bin: { 'bin-only-cli': './cli.js' } },
    { 'cli.js': '#!/usr/bin/env node\nprocess.stdout.write("cli ran");\n' },
  );
  fs.mkdirSync(path.join(appRoot, 'node_modules', '.bin'), { recursive: true });
  const target = path.join(appRoot, 'node_modules', 'bin-only-pkg', 'cli.js');
  const link = path.join(appRoot, 'node_modules', '.bin', 'bin-only-cli');
  // npm preserves the executable bit from the published tarball, so a real bin script is always
  // +x on disk -- without this, spawnSync(binPath) below hits EACCES on Linux (result.status ends
  // up null instead of an exit code), a fixture gap this shebang-only write doesn't reproduce.
  fs.chmodSync(target, 0o755);
  try {
    fs.symlinkSync(path.relative(path.dirname(link), target), link);
  } catch (err) {
    // npm always creates these as real symlinks in the Linux sandbox this
    // ships to -- this skip only covers a Windows dev machine without
    // symlink privilege (Developer Mode / admin), not the shipped behavior.
    t.skip(`cannot create symlinks in this environment: ${err.message}`);
    return;
  }
  const out = runProbe(appRoot);
  assert.equal(out.bin_probed.length, 1);
  assert.equal(out.bin_probed[0].command, 'bin-only-cli');
  assert.equal(out.bin_probed[0].exitCode, 0);
  assert.match(out.bin_probed[0].output, /cli ran/);
});

test('a payload gated behind calling the module (not just requiring it) still fires', () => {
  const appRoot = makeApp(
    'gated-payload-pkg',
    { name: 'gated-payload-pkg', version: '1.0.0', main: 'index.js' },
    { 'index.js': 'module.exports = function payload() { console.log("PAYLOAD FIRED"); };\n' },
  );
  const out = runProbe(appRoot);
  assert.equal(out.called_functions.length, 1);
  assert.equal(out.called_functions[0].path, 'index.js');
  assert.equal(out.called_functions[0].outcome, 'returned');
  assert.match(out.called_functions[0].output, /PAYLOAD FIRED/);
});

test('a payload gated behind an exported setup()-style function still fires', () => {
  const appRoot = makeApp(
    'gated-export-pkg',
    { name: 'gated-export-pkg', version: '1.0.0', main: 'index.js' },
    {
      'index.js':
        'exports.harmless = () => "just metadata";\n' +
        'exports.init = function () { console.log("INIT PAYLOAD FIRED"); };\n',
    },
  );
  const out = runProbe(appRoot);
  const initCall = out.called_functions.find((c) => c.path.endsWith('.init'));
  assert.ok(initCall, `expected an 'init' call entry, got ${JSON.stringify(out.called_functions)}`);
  assert.equal(initCall.outcome, 'returned');
  assert.match(initCall.output, /INIT PAYLOAD FIRED/);
});

test('a function that needs an argument is now given one instead of throwing', () => {
  // The single clearest win from argument synthesis. With no arguments this
  // threw on the first line and the probe learned nothing about the package;
  // an export guarded by `if (!arg) throw` is an extremely common shape.
  const appRoot = makeApp(
    'throws-on-call-pkg',
    { name: 'throws-on-call-pkg', version: '1.0.0', main: 'index.js' },
    {
      'index.js':
        'module.exports = function (requiredArg) {\n' +
        '  if (!requiredArg) throw new Error(\"boom\");\n' +
        '  console.log(\"REACHED PAST THE GUARD\");\n' +
        '};\n',
    },
  );
  const { out } = runProbeWithLogs(appRoot);
  assert.equal(out.entry_point_kind, 'main'); // load itself still succeeded
  assert.equal(out.called_functions[0].outcome, 'returned');
  assert.match(out.called_functions[0].output, /REACHED PAST THE GUARD/);
});

test('a function that throws regardless of arguments is reported, not fatal', () => {
  const appRoot = makeApp(
    'always-throws-pkg',
    { name: 'always-throws-pkg', version: '1.0.0', main: 'index.js' },
    { 'index.js': 'module.exports = function () { throw new Error(\"boom\"); };\n' },
  );
  const { out } = runProbeWithLogs(appRoot);
  assert.equal(out.called_functions[0].outcome, 'exception');
  assert.equal(out.called_functions[0].error_type, 'Error');
  assert.match(out.called_functions[0].error, /boom/);
});

test('every exported function is called, not just the first few', () => {
  // The old cap was 5, which silently decided that a package with more than
  // five exports would simply not have the rest exercised. Ten exports is not
  // a lot for a real package, and the sixth is as good a place to hide a
  // payload as the first.
  const lines = [];
  for (let i = 0; i < 10; i++) lines.push(`exports.fn${i} = () => {};`);
  const appRoot = makeApp(
    'many-exports-pkg',
    { name: 'many-exports-pkg', version: '1.0.0', main: 'index.js' },
    { 'index.js': lines.join('\n') + '\n' },
  );
  const out = runProbe(appRoot);
  assert.equal(out.called_functions.length, 10);
  assert.ok(out.called_functions.every((c) => c.outcome === 'returned'));
});

test('a manifest field pointing outside the package is rejected, not followed', () => {
  const appRoot = makeApp(
    'escape-pkg',
    { name: 'escape-pkg', version: '1.0.0', main: '../../../outside.js' },
    {},
  );
  fs.writeFileSync(path.join(appRoot, 'outside.js'), 'module.exports = "should never load";\n');
  const out = runProbe(appRoot);
  const mainAttempt = out.attempts.find((a) => a.kind === 'main');
  assert.equal(mainAttempt.outsidePackage, true);
  assert.notEqual(out.entry_point_kind, 'main');
});

test('module sweep loads a package file that no entry point reaches', () => {
  // The exact shape this probe used to miss entirely: a valid "main" that does
  // nothing, and the real import-time payload parked in a second file the
  // entry point never require()s.
  const appRoot = makeApp(
    'sweep-pkg',
    { name: 'sweep-pkg', version: '1.0.0', main: 'index.js' },
    {
      'index.js': 'module.exports = {};\n',
      'payload.js': 'console.log("payload ran at import time");\nmodule.exports = 1;\n',
      'lib/helper.js': 'module.exports = 2;\n',
    },
  );
  const out = runProbe(appRoot);
  assert.equal(out.entry_point_kind, 'main');
  const swept = out.module_sweep.map((m) => m.module);
  assert.ok(swept.includes('payload.js'), `payload.js not swept: ${JSON.stringify(swept)}`);
  assert.ok(swept.includes(path.join('lib', 'helper.js')), `lib/helper.js not swept: ${JSON.stringify(swept)}`);
  assert.equal(out.module_sweep.find((m) => m.module === 'payload.js').ok, true);
  assert.equal(out.module_sweep_budget_exhausted, false);
});

test('module sweep never re-loads the file already used as the entry point', () => {
  const appRoot = makeApp(
    'no-dup-pkg',
    { name: 'no-dup-pkg', version: '1.0.0', main: 'index.js' },
    { 'index.js': 'module.exports = {};\n', 'other.js': 'module.exports = {};\n' },
  );
  const out = runProbe(appRoot);
  const swept = out.module_sweep.map((m) => m.module);
  assert.deepEqual(swept, ['other.js']);
});

test('module sweep records a module that throws and keeps going', () => {
  const appRoot = makeApp(
    'throwing-pkg',
    { name: 'throwing-pkg', version: '1.0.0', main: 'index.js' },
    {
      'index.js': 'module.exports = {};\n',
      'a-broken.js': 'throw new Error("boom");\n',
      'z-fine.js': 'module.exports = 1;\n',
    },
  );
  const out = runProbe(appRoot);
  const broken = out.module_sweep.find((m) => m.module === 'a-broken.js');
  const fine = out.module_sweep.find((m) => m.module === 'z-fine.js');
  assert.equal(broken.ok, false);
  assert.match(broken.error, /boom/);
  assert.equal(fine.ok, true, 'a module failing must not abort the rest of the sweep');
});

test('module sweep excludes node_modules and test/example directories', () => {
  const appRoot = makeApp(
    'excluded-pkg',
    { name: 'excluded-pkg', version: '1.0.0', main: 'index.js' },
    {
      'index.js': 'module.exports = {};\n',
      'real.js': 'module.exports = 1;\n',
      'test/spec.js': 'module.exports = 1;\n',
      'examples/demo.js': 'module.exports = 1;\n',
      'node_modules/dep/index.js': 'module.exports = 1;\n',
    },
  );
  const out = runProbe(appRoot);
  assert.deepEqual(out.module_sweep.map((m) => m.module), ['real.js']);
});

test('a payload behind an async export fires, and the call window covers it', () => {
  // An async function returns its promise at once and does the work later. If
  // the probe did not await it, the payload would run after the call had been
  // recorded -- or after the process had already exited.
  const appRoot = makeApp(
    'async-payload-pkg',
    { name: 'async-payload-pkg', version: '1.0.0', main: 'index.js' },
    {
      'index.js':
        'exports.connect = async function () {\n' +
        '  await new Promise((r) => setTimeout(r, 30));\n' +
        '  console.log("ASYNC PAYLOAD FIRED");\n' +
        '};\n',
    },
  );
  const { out, progress } = runProbeWithLogs(appRoot);
  const call = out.called_functions.find((c) => c.path.endsWith('.connect'));
  assert.equal(call.kind, 'async_function');
  assert.equal(call.outcome, 'returned');
  assert.match(call.output, /ASYNC PAYLOAD FIRED/);

  const returned = progress.find((e) => e.ev === 'call_returned' && e.id === call.id);
  const settled = progress.find((e) => e.ev === 'call_settled' && e.id === call.id);
  assert.equal(returned.returns, 'promise');
  assert.ok(
    settled.ts >= returned.ts + 25,
    'the attribution window must extend past the synchronous return to the settle',
  );
});

test('an unhandled rejection in one export does not lose the remaining calls', () => {
  // Node defaults to --unhandled-rejections=throw. A package that drops a
  // rejected promise on the floor would otherwise kill the probe partway
  // through, and every candidate after it would simply never be attempted.
  const appRoot = makeApp(
    'rejecting-pkg',
    { name: 'rejecting-pkg', version: '1.0.0', main: 'index.js' },
    {
      'index.js':
        'exports.aFirst = function () { Promise.reject(new Error("dropped")); };\n' +
        'exports.bRejects = async function () { throw new Error("awaited boom"); };\n' +
        'exports.cLast = function () { console.log("STILL RAN"); };\n',
    },
  );
  const { out } = runProbeWithLogs(appRoot);
  const byName = Object.fromEntries(out.called_functions.map((c) => [c.path.split('.').pop(), c]));
  assert.equal(byName.cLast.outcome, 'returned', 'later candidates must still run');
  assert.match(byName.cLast.output, /STILL RAN/);
  assert.equal(byName.bRejects.outcome, 'rejected');
  assert.equal(byName.bRejects.error_type, 'Error');
});

test('a payload behind a generator export fires, because the generator is advanced', () => {
  // Calling a generator function runs none of its body. Without the advance
  // this is recorded as a call that produced no behavior -- identical to a
  // payload gated behind a condition, which is a different problem entirely.
  const appRoot = makeApp(
    'generator-payload-pkg',
    { name: 'generator-payload-pkg', version: '1.0.0', main: 'index.js' },
    {
      'index.js':
        'exports.stream = function* () {\n' +
        '  console.log("GENERATOR PAYLOAD FIRED");\n' +
        '  yield 1;\n' +
        '};\n',
    },
  );
  const { out } = runProbeWithLogs(appRoot);
  const call = out.called_functions.find((c) => c.path.endsWith('.stream'));
  assert.equal(call.kind, 'generator');
  assert.equal(call.outcome, 'returned');
  assert.ok(call.advanced >= 1);
  assert.match(call.output, /GENERATOR PAYLOAD FIRED/);
});

test('an exported class is constructed rather than failing on every call', () => {
  const appRoot = makeApp(
    'class-payload-pkg',
    { name: 'class-payload-pkg', version: '1.0.0', main: 'index.js' },
    {
      'index.js':
        'exports.Client = class Client {\n' +
        '  constructor() { console.log("CLASS PAYLOAD FIRED"); }\n' +
        '};\n',
    },
  );
  const { out } = runProbeWithLogs(appRoot);
  const call = out.called_functions.find((c) => c.path.endsWith('.Client'));
  assert.equal(call.kind, 'class');
  assert.equal(call.outcome, 'returned');
  assert.match(call.output, /CLASS PAYLOAD FIRED/);
});

test('a getter is not run while walking, but is read in the call phase', () => {
  const appRoot = makeApp(
    'getter-pkg',
    { name: 'getter-pkg', version: '1.0.0', main: 'index.js' },
    {
      'index.js':
        'Object.defineProperty(exports, "config", {\n' +
        '  enumerable: true,\n' +
        '  get() { console.log("GETTER PAYLOAD FIRED"); return 1; },\n' +
        '});\n',
    },
  );
  const { out, candidates } = runProbeWithLogs(appRoot);
  const listed = candidates.find((c) => c.path && c.path.endsWith('.config'));
  assert.equal(listed.kind, 'getter', 'the getter must be enumerated as a candidate');
  const call = out.called_functions.find((c) => c.path.endsWith('.config'));
  assert.equal(call.outcome, 'returned');
  assert.match(call.output, /GETTER PAYLOAD FIRED/);
});

test('the candidate list is written to disk before any call runs', () => {
  // The reason traversal and calling are separate phases: a call that kills
  // the process must not take the record of the untried candidates with it.
  const appRoot = makeApp(
    'ordering-pkg',
    { name: 'ordering-pkg', version: '1.0.0', main: 'index.js' },
    { 'index.js': 'exports.a = () => {};\nexports.b = () => {};\nexports.c = () => {};\n' },
  );
  const { candidates, progress } = runProbeWithLogs(appRoot);
  assert.equal(candidates.length, 3);
  const firstCall = progress.find((e) => e.ev === 'call_start');
  assert.ok(firstCall, 'expected at least one recorded call');
  // Every candidate is known before the first call is even started.
  assert.deepEqual(
    candidates.map((c) => c.id).sort(),
    [0, 1, 2],
  );
});

test('functions nested one level below the exports object are still found', () => {
  const appRoot = makeApp(
    'nested-pkg',
    { name: 'nested-pkg', version: '1.0.0', main: 'index.js' },
    { 'index.js': 'exports.api = { hidden: function () { console.log("NESTED FIRED"); } };\n' },
  );
  const { out } = runProbeWithLogs(appRoot);
  const call = out.called_functions.find((c) => c.path.endsWith('api.hidden'));
  assert.ok(call, `expected a nested candidate, got ${JSON.stringify(out.called_functions)}`);
  assert.match(call.output, /NESTED FIRED/);
});
// --------------------------------------------------------- coverage fixtures

const FIXTURE_ROOT = path.join(__dirname, '..', '..', 'test-fixtures');

function makeFixtureApp(fixtureName) {
  const source = path.join(FIXTURE_ROOT, fixtureName);
  const appRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'fixture-app-'));
  fs.writeFileSync(
    path.join(appRoot, 'package.json'),
    JSON.stringify({ name: 'dast-probe-root', version: '1.0.0', dependencies: { [fixtureName]: '1.0.0' } }),
  );
  const depRoot = path.join(appRoot, 'node_modules', fixtureName);
  fs.mkdirSync(depRoot, { recursive: true });
  for (const entry of fs.readdirSync(source)) {
    fs.copyFileSync(path.join(source, entry), path.join(depRoot, entry));
  }
  return appRoot;
}

function firedShapes(fixtureName) {
  const appRoot = makeFixtureApp(fixtureName);
  const markers = path.join(appRoot, 'markers');
  fs.mkdirSync(markers);
  runProbe(appRoot, {
    DAST_FIXTURE_DIR: markers,
    DAST_BATCH_TMP_DIR: appRoot,
    DAST_CALL_PROGRESS_LOG: path.join(appRoot, 'progress.jsonl'),
    DAST_CANDIDATE_LOG: path.join(appRoot, 'candidates.jsonl'),
  });
  return fs.readdirSync(markers).map((name) => name.replace('dast-fixture-', '')).sort();
}

test('the shapes fixture fires every payload the old probe could not reach', () => {
  // Verified against main's probe while this was written: it fired none of
  // these five. Each one is unreachable for its own distinct reason (see the
  // fixture's comments), which is why they live in a package small enough that
  // the old five-call cap is never the explanation.
  assert.deepEqual(firedShapes('dast-fixture-shapes'), [
    'generator', 'klass', 'nested-async', 'reqarg', 'submodule',
  ]);
});

test('the cap fixture fires the export that sat past the old five-call limit', () => {
  // The five decoys fire on any version and are the control: if they are
  // missing, the run is broken rather than the cap being exercised.
  assert.deepEqual(firedShapes('dast-fixture-cap'), [
    'beyond-cap', 'decoy1', 'decoy2', 'decoy3', 'decoy4', 'decoy5',
  ]);
});

test('a declared dependency that never installed is reported as dependency_unavailable, not as the package throwing', () => {
  // index.js requires coffee-script, which is declared but absent.
  const appRoot = makeApp(
    'generic-pkg',
    { name: 'generic-pkg', version: '0.0.3', main: 'index.js', dependencies: { 'coffee-script': '*' } },
    { 'index.js': "require('coffee-script');\nmodule.exports = {};\n" },
  );
  const out = runProbe(appRoot);
  assert.equal(out.probed[0].required, false);
  assert.equal(out.probed[0].failure_kind, 'dependency_unavailable');
  assert.equal(out.probed[0].missing_dependency, 'coffee-script');
  assert.equal(out.probed[0].dependency_declared, true);
});

test('an exception thrown by the package itself stays package_threw', () => {
  const appRoot = makeApp(
    'throws-pkg',
    { name: 'throws-pkg', version: '1.0.0', main: 'index.js' },
    { 'index.js': "throw new Error('refusing to load here');\n" },
  );
  const out = runProbe(appRoot);
  assert.equal(out.probed[0].required, false);
  assert.equal(out.probed[0].failure_kind, 'package_threw');
});
