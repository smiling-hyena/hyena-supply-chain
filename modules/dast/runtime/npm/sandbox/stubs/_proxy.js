'use strict';
// A stand-in for a module the package requires but does not declare. Every property read, call and
// construction returns the same stand-in again, so the package's code runs on instead of stopping at
// "Cannot find module". It does nothing else: no file, no process, no network.
// Used only when the package's own tree has no such module (NODE_PATH is searched last).
function make(name) {
  const target = function () {};
  const handler = {
    get(_t, prop) {
      if (prop === 'then') return undefined; // never look like a promise
      if (prop === Symbol.toPrimitive) return () => '[stub ' + name + ']';
      if (prop === 'toString') return () => '[stub ' + name + ']';
      if (prop === '__esModule') return false;
      if (prop === 'default') return proxy;
      return proxy;
    },
    apply() { return proxy; },
    construct() { return proxy; },
    has() { return true; },
  };
  const proxy = new Proxy(target, handler);
  return proxy;
}
module.exports = make;
