'use strict';
// Run with: node --test npm/sandbox/instrument/failure-kind.test.cjs

const test = require('node:test');
const assert = require('node:assert/strict');
const { classifyFailure, declaredDependencyNames, summarizeFailureKind, packageNameOf } = require('./failure-kind.cjs');

function notFound(spec, code = 'MODULE_NOT_FOUND') {
  const err = new Error(`Cannot find module '${spec}'\nRequire stack:\n- /app/node_modules/x/index.js`);
  err.code = code;
  return err;
}

test('a declared dependency that did not install is dependency_unavailable', () => {
  // A common shape: coffee-script is declared, never installed.
  const out = classifyFailure(notFound('coffee-script'), new Set(['coffee-script', 'async']));
  assert.deepEqual(out, { failure_kind: 'dependency_unavailable', missing_dependency: 'coffee-script', dependency_declared: true });
});

test('an undeclared bare specifier is still dependency_unavailable, marked undeclared', () => {
  const out = classifyFailure(notFound('left-pad/lib/x'), new Set());
  assert.equal(out.failure_kind, 'dependency_unavailable');
  assert.equal(out.missing_dependency, 'left-pad');
  assert.equal(out.dependency_declared, false);
});

test('a scoped specifier resolves to its scoped package name', () => {
  assert.equal(packageNameOf('@aws-sdk/client-s3/dist/index.js'), '@aws-sdk/client-s3');
});

test('an ESM package-not-found is classified like a CommonJS one', () => {
  const err = new Error("Cannot find package 'chalk' imported from /app/node_modules/x/index.mjs");
  err.code = 'ERR_MODULE_NOT_FOUND';
  assert.equal(classifyFailure(err, new Set(['chalk'])).failure_kind, 'dependency_unavailable');
});

test('a missing relative file is entry_unresolved', () => {
  assert.equal(classifyFailure(notFound('./lib/missing'), new Set()).failure_kind, 'entry_unresolved');
});

test('browser globals and unknown builtins are environment_mismatch', () => {
  assert.equal(classifyFailure(new ReferenceError('window is not defined')).failure_kind, 'environment_mismatch');
  assert.equal(classifyFailure(new ReferenceError('$ is not defined')).failure_kind, 'environment_mismatch');
  const builtin = new Error('No such built-in module: node:sqlite');
  builtin.code = 'ERR_UNKNOWN_BUILTIN_MODULE';
  assert.equal(classifyFailure(builtin).failure_kind, 'environment_mismatch');
});

test('any other exception is package_threw -- the package code ran', () => {
  assert.equal(classifyFailure(new Error('boom')).failure_kind, 'package_threw');
  assert.equal(classifyFailure(new ReferenceError('secretThing is not defined')).failure_kind, 'package_threw');
  assert.equal(classifyFailure(new TypeError('x is not a function')).failure_kind, 'package_threw');
});

test('declaredDependencyNames reads dependencies, optional and peer', () => {
  const names = declaredDependencyNames({
    dependencies: { a: '1' }, optionalDependencies: { b: '1' }, peerDependencies: { c: '1' }, devDependencies: { d: '1' },
  });
  assert.deepEqual([...names].sort(), ['a', 'b', 'c']);
});

test('summarizeFailureKind: package_threw anywhere wins over a later fallback failure', () => {
  const out = summarizeFailureKind([
    { failure_kind: 'package_threw' },
    { failure_kind: 'dependency_unavailable', missing_dependency: 'x', dependency_declared: true },
  ]);
  assert.deepEqual(out, { failure_kind: 'package_threw' });
});

test('summarizeFailureKind: a declared entry that does not exist is entry_unresolved', () => {
  assert.deepEqual(summarizeFailureKind([{ missing: true, declared: 'index.js' }]), { failure_kind: 'entry_unresolved' });
  assert.deepEqual(summarizeFailureKind([]), { failure_kind: 'entry_unresolved' });
});

test('summarizeFailureKind: carries the missing dependency when that is the reason', () => {
  const out = summarizeFailureKind([
    { missing: true },
    { failure_kind: 'dependency_unavailable', missing_dependency: 'coffee-script', dependency_declared: true },
  ]);
  assert.deepEqual(out, { failure_kind: 'dependency_unavailable', missing_dependency: 'coffee-script', dependency_declared: true });
});
