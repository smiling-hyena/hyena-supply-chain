'use strict';
// Why a module failed to load under require-probe, as one of four kinds.
//
// Before this, a failed load was one free-text `error` string, and three very
// different facts looked the same downstream:
//
//   - dependency_unavailable: the package require()s a bare specifier that is
//     not in node_modules -- usually a declared dependency that did not install
//     (offline registry, native build failure, unpublished version). The
//     sandbox did not get to see the code; the package did nothing.
//   - entry_unresolved: a relative file or declared entry point that does not
//     exist. The package's own shape, not its behavior.
//   - environment_mismatch: browser-only code touching `window`/`document`, or
//     a Node builtin this runtime does not have. Wrong environment, not behavior.
//   - package_threw: anything else -- the package's own code ran and threw.
//     This one IS an observation, and is kept as such.
//
// summary.go used to count every one of them as "the package threw on
// require()", and that line went into the model's behavior highlights: a
// benign package whose dependency never installed was judged
// suspicious for "attempting to load a harmful module". Only package_threw
// belongs there; the other three are observation gaps.

const BROWSER_GLOBALS = new Set([
  'window', 'document', 'navigator', 'self', 'location', 'localStorage',
  'sessionStorage', 'HTMLElement', 'Element', 'jQuery', '$', 'angular',
]);

// The package name a bare specifier resolves under: "lodash/fp" -> "lodash",
// "@scope/pkg/sub" -> "@scope/pkg". Null for relative/absolute paths.
function packageNameOf(spec) {
  if (!spec || spec.startsWith('.') || spec.startsWith('/') || spec.startsWith('file:')) return null;
  const parts = spec.split('/');
  return spec.startsWith('@') ? parts.slice(0, 2).join('/') : parts[0];
}

// `declared` is the set of names in the failing package's own dependencies,
// optionalDependencies and peerDependencies. It separates "a declared
// dependency did not install" (a sandbox gap) from "the package require()s
// something it never declared" (a packaging bug) -- still not behavior, but a
// different thing to tell a reader.
function classifyFailure(err, declared) {
  const code = err && err.code;
  const message = String((err && err.message) || err);
  if (code === 'ERR_UNKNOWN_BUILTIN_MODULE') {
    return { failure_kind: 'environment_mismatch' };
  }
  if (code === 'MODULE_NOT_FOUND' || code === 'ERR_MODULE_NOT_FOUND') {
    const match = /Cannot find (?:module|package) '([^']+)'/.exec(message);
    const name = packageNameOf(match && match[1]);
    if (name && name.startsWith('node:')) {
      return { failure_kind: 'environment_mismatch' };
    }
    if (name) {
      return {
        failure_kind: 'dependency_unavailable',
        missing_dependency: name,
        dependency_declared: !!(declared && declared.has(name)),
      };
    }
    return { failure_kind: 'entry_unresolved' };
  }
  if (err instanceof ReferenceError || (err && err.name === 'ReferenceError')) {
    const match = /^(\S+) is not defined$/.exec(message);
    if (match && BROWSER_GLOBALS.has(match[1])) {
      return { failure_kind: 'environment_mismatch' };
    }
  }
  return { failure_kind: 'package_threw' };
}

function declaredDependencyNames(manifest) {
  const names = new Set();
  for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies']) {
    const deps = manifest && manifest[field];
    if (deps && typeof deps === 'object') {
      for (const name of Object.keys(deps)) names.add(name);
    }
  }
  return names;
}

// One kind for a whole failed entry-point resolution. package_threw wins if any
// attempt reached it: the package's code ran, and a later fallback failing for
// a different reason must not hide that. Otherwise the last attempt decides,
// matching the error string summarizeFailure reports. An attempt that never
// loaded anything (declared path missing or outside the package) is
// entry_unresolved, as is having no candidate at all.
function summarizeFailureKind(attempts) {
  const kinds = attempts.map((a) => (a.failure_kind ? a : { ...a, failure_kind: 'entry_unresolved' }));
  const threw = kinds.find((a) => a.failure_kind === 'package_threw');
  if (threw) return { failure_kind: 'package_threw' };
  const last = kinds[kinds.length - 1];
  if (!last) return { failure_kind: 'entry_unresolved' };
  const out = { failure_kind: last.failure_kind };
  const dep = kinds.find((a) => a.failure_kind === 'dependency_unavailable');
  if (last.failure_kind === 'dependency_unavailable' && dep) {
    out.missing_dependency = dep.missing_dependency;
    out.dependency_declared = dep.dependency_declared;
  }
  return out;
}

module.exports = { classifyFailure, declaredDependencyNames, summarizeFailureKind, packageNameOf };
