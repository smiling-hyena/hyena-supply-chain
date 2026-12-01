'use strict';
// Pure package.json entry-point resolution, used by require-probe.js.
//
// npm's own require() already respects "main"/"exports" when given a bare
// package directory -- but it never tries "module"/"browser" (bundler-only
// fields Node itself ignores), never falls back past a CJS-only "exports"
// condition set (a pure-ESM "exports": {".": {"import": ...}} package makes
// plain require() throw ERR_PACKAGE_PATH_NOT_EXPORTED with nothing further
// tried), and gives no visibility into *why* resolution failed. This module
// is deliberately side-effect-free (no require()/import() calls, no process
// exit) so it can be unit-tested with `node --test` without a real sandbox.

const fs = require('fs');
const path = require('path');

const EXCLUDED_PATH_RE =
  /(^|[\\/])(node_modules|\.git|test|tests|__tests__|__mocks__|example|examples|docs|doc|benchmark|benchmarks|bench|coverage)([\\/]|$)/i;
const JS_FILE_RE = /\.(js|cjs|mjs)$/i;
const MAX_FALLBACK_CANDIDATES = 5;

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

// Preference order for conditional exports/imports when probing via
// require(): try CJS-flavored conditions first, but still fall through to
// "import" as a last resort -- require-probe.js itself decides whether a
// resolved path actually needs `import()` instead of `require()` once it has
// the path, based on what loading it throws.
const CONDITION_PREFERENCE = ['node', 'require', 'default', 'import', 'browser'];

function resolveExportsValue(value, conditions = CONDITION_PREFERENCE) {
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) {
    for (const item of value) {
      const resolved = resolveExportsValue(item, conditions);
      if (resolved) return resolved;
    }
    return null;
  }
  if (isPlainObject(value)) {
    for (const cond of conditions) {
      if (Object.prototype.hasOwnProperty.call(value, cond)) {
        const resolved = resolveExportsValue(value[cond], conditions);
        if (resolved) return resolved;
      }
    }
  }
  return null;
}

// package.json "exports" can be a single string/array/condition-object (the
// "." subpath implicitly) OR a map keyed by subpath ("." / "./feature"). Only
// "." is a usable *entry point* here -- require-probe.js only ever probes
// `require('pkg')` / `import('pkg')`, never a subpath specifier.
function resolveMainExport(exportsField) {
  if (exportsField == null) return null;
  if (typeof exportsField === 'string') return exportsField;
  if (Array.isArray(exportsField)) return resolveExportsValue(exportsField);
  if (isPlainObject(exportsField)) {
    if (Object.prototype.hasOwnProperty.call(exportsField, '.')) {
      return resolveExportsValue(exportsField['.']);
    }
    // No "." subpath -- if every key starts with ".", this is a subpath-only
    // map with no root entry point at all (correctly returns null). If some
    // key doesn't start with ".", those are condition keys at the top level
    // (equivalent to `{".": {...same object...}}`).
    const hasConditionKeys = Object.keys(exportsField).some((k) => !k.startsWith('.'));
    return hasConditionKeys ? resolveExportsValue(exportsField) : null;
  }
  return null;
}

// Resolves `candidate` (a manifest-declared path, relative to pkgRoot) to an
// absolute, existing, real file path that provably stays inside pkgRoot.
// Returns { path } on success, or { missing:true } / { outsidePackage:true }
// describing exactly why not -- a crafted "main": "../../../etc/passwd" (or
// a symlink planted during install pointing outside the package) must fail
// closed here, not just happen to error later inside require().
function withinRoot(root, candidatePath) {
  return candidatePath === root || candidatePath.startsWith(root + path.sep);
}

function resolveWithinPackage(pkgRoot, candidate) {
  if (!candidate || typeof candidate !== 'string') return { missing: true };
  const root = path.resolve(pkgRoot);
  const joined = path.resolve(pkgRoot, candidate);
  // Pure path-math containment check first, before touching the
  // filesystem: a manifest field like "main": "../../../etc/passwd" is an
  // attack whether or not that file happens to exist on this run, so
  // "does it exist" must never be checked before "does it even stay inside
  // the package" -- checking existence first would let a nonexistent
  // out-of-tree target report as "missing" instead of "outsidePackage".
  if (!withinRoot(root, joined)) return { outsidePackage: true };

  let realRoot;
  try {
    realRoot = fs.realpathSync.native(root);
  } catch {
    return { missing: true };
  }
  const attempts = JS_FILE_RE.test(joined)
    ? [joined]
    : [joined, `${joined}.js`, `${joined}.cjs`, `${joined}.mjs`, path.join(joined, 'index.js')];
  let sawOutside = false;
  for (const attempt of attempts) {
    let real;
    try {
      real = fs.realpathSync.native(attempt);
    } catch {
      continue;
    }
    // Re-checked against the *real* (symlink-resolved) root: a path that's
    // textually inside pkgRoot can still be a symlink planted during
    // install that points somewhere else entirely.
    if (!withinRoot(realRoot, real)) {
      sawOutside = true;
      continue;
    }
    let stat;
    try {
      stat = fs.statSync(real);
    } catch {
      continue;
    }
    if (stat.isFile()) return { path: real };
  }
  return sawOutside ? { outsidePackage: true } : { missing: true };
}

// Ordered set of the package's own .js/.cjs/.mjs files, shallowest first.
// Deliberately restricted the same way it always was: node_modules/
// (dependencies, not this package), test/example/docs/benchmark dirs (noise,
// not the package's own runtime code), files the caller already tried (no
// duplicate execution), and symlinks (never follow one out of the package
// tree).
//
// Two callers with different needs share this walk. listFallbackCandidates
// wants a handful of best guesses for "nothing declared resolved"; the
// require-probe module sweep wants every module in the package, because an
// import-time payload commonly sits in a file that no entry point ever
// reaches. `limit` is what separates them.
//
// HARD_CAP bounds memory for a pathological tarball -- an uncapped walk of a
// package shipping its own build output can find tens of thousands of files.
// The caller's own time budget is the real bound on how many get loaded.
const HARD_CAP = 2000;

function enumerateModules(pkgRoot, options = {}) {
  const { limit = Infinity, maxDepth = 4, skip = [] } = options;
  const tried = new Set(skip.filter(Boolean).map((p) => path.resolve(p)));
  // Collecting exactly as many as the old code did before sorting keeps
  // listFallbackCandidates' answer byte-identical; an unlimited sweep needs
  // the whole set, since sorting a truncated sample would drop shallow files
  // that simply happened to be read late.
  const collectCap = Number.isFinite(limit) ? limit * 6 : HARD_CAP;
  const found = [];
  const walk = (dir, depth) => {
    if (depth > maxDepth || found.length >= collectCap) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      // Tested against the path *relative to pkgRoot*, not the absolute
      // path -- pkgRoot itself always lives under a real "node_modules"
      // ancestor in production (/app/node_modules/<pkg>/...), so matching
      // against the absolute path would exclude every file in every
      // package, always.
      const rel = path.relative(pkgRoot, full);
      if (EXCLUDED_PATH_RE.test(rel)) continue;
      if (entry.isSymbolicLink()) continue; // never follow a symlink out of the package tree
      if (entry.isDirectory()) {
        walk(full, depth + 1);
      } else if (entry.isFile() && JS_FILE_RE.test(entry.name) && !tried.has(path.resolve(full))) {
        found.push({ path: full, rel, depth });
      }
    }
  };
  walk(pkgRoot, 0);
  // Shallower files first (root-level code is far likelier to be the real
  // entry point than something buried in a nested helper tree); a filename
  // that echoes the package's own basename floats to the front of its depth
  // tier, since that's the single strongest static signal available here
  // without re-running static-scan.js's own entropy/suspicious-API pass.
  const base = path.basename(pkgRoot).toLowerCase();
  found.sort((a, b) => {
    if (a.depth !== b.depth) return a.depth - b.depth;
    const aMatch = path.basename(a.rel, path.extname(a.rel)).toLowerCase() === base ? 0 : 1;
    const bMatch = path.basename(b.rel, path.extname(b.rel)).toLowerCase() === base ? 0 : 1;
    if (aMatch !== bMatch) return aMatch - bMatch;
    return a.rel.localeCompare(b.rel);
  });
  return (Number.isFinite(limit) ? found.slice(0, limit) : found).map((f) => f.path);
}

// Ordered, capped set of same-package files to try when every declared entry
// point (exports/main/browser/module/index.js) failed or doesn't exist -- npm
// malware sometimes ships with no valid "main" at all, relying on install-time
// payloads alone, but still bundles the real payload as some other file in the
// package. The hard count cap is what keeps "fallback" from becoming "run every
// file in the tarball"; the uncapped sweep is a separate, budgeted caller.
function listFallbackCandidates(pkgRoot, alreadyTried) {
  return enumerateModules(pkgRoot, { limit: MAX_FALLBACK_CANDIDATES, skip: alreadyTried });
}

// Ordered, most-authoritative-first list of declared entry-point candidates.
// `declared` is exactly what the manifest said (not yet resolved/verified).
function entryPointCandidates(manifest) {
  const candidates = [];
  const mainExport = resolveMainExport(manifest.exports);
  if (mainExport) candidates.push({ kind: 'exports', declared: mainExport });
  if (manifest.main) candidates.push({ kind: 'main', declared: manifest.main });
  if (manifest.module) candidates.push({ kind: 'module', declared: manifest.module });
  if (typeof manifest.browser === 'string') candidates.push({ kind: 'browser', declared: manifest.browser });
  candidates.push({ kind: 'index_file', declared: 'index.js' });
  return candidates;
}

module.exports = {
  MAX_FALLBACK_CANDIDATES,
  resolveExportsValue,
  resolveMainExport,
  resolveWithinPackage,
  listFallbackCandidates,
  enumerateModules,
  entryPointCandidates,
};
