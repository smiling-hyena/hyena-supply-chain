'use strict';
// Recursive traversal of a loaded module's exports, producing the list of
// things worth calling. Pure and side-effect-free (no require(), no process
// exit, no I/O) so `node --test` can exercise it without a sandbox -- same
// contract as entry-resolve.cjs.
//
// Follows OSCAR (ASE '24, Algorithm 1), with one addition the paper does not
// need and this does: cycle protection. Real npm packages re-export each other
// (a.exports.b = b; b.exports.a = a), and a plain depth-limited recursion over
// Object.keys revisits the same objects until the depth limit saves it -- or,
// with a self-referential object at depth 0, never terminates at all.

const MAX_DEPTH = Number(process.env.DAST_WALK_MAX_DEPTH || 2);
// A single object with thousands of keys (a generated constants table, a
// bundled locale map) would otherwise produce a candidate list nothing can
// execute inside any budget. The cap is per walk, not per object.
const MAX_CANDIDATES = Number(process.env.DAST_WALK_MAX_CANDIDATES || 500);

// In JS a class and a function are both `typeof "function"`, and calling a
// class without `new` throws "TypeError: Class constructor cannot be invoked
// without 'new'" every single time. Getting this wrong does not lose a bit of
// coverage, it loses *all* coverage for every class a package exports.
//
// Order matters. An `async () => {}` has no .prototype, exactly like a plain
// arrow function, so the async/generator check has to come before the
// prototype check or every async arrow is classified as an ordinary function
// -- and ordinary functions are not awaited, so the body never runs and the
// call is recorded as having produced no behavior.
function classify(obj) {
  if (typeof obj !== 'function') {
    return obj && typeof obj === 'object' ? 'object' : 'other';
  }
  // .constructor is attacker-reachable (a package can set it to anything), so
  // this is read defensively; it is a hint that narrows the answer, never the
  // basis for executing something.
  let ctorName;
  try {
    ctorName = obj.constructor && obj.constructor.name;
  } catch {
    ctorName = undefined;
  }
  if (ctorName === 'AsyncFunction') return 'async_function';
  if (ctorName === 'GeneratorFunction') return 'generator';
  if (ctorName === 'AsyncGeneratorFunction') return 'async_generator';

  let src = '';
  try {
    src = Function.prototype.toString.call(obj);
  } catch {
    return 'ambiguous';
  }
  // Checked before .prototype: a generator function *does* have a prototype,
  // and the source string is the more reliable signal anyway.
  if (/^\s*(async\s+)?function\s*\*/.test(src)) {
    return /^\s*async/.test(src) ? 'async_generator' : 'generator';
  }
  if (/^\s*async\b/.test(src)) return 'async_function';
  // Reading .prototype can throw: on a revoked Proxy every trap raises, and a
  // package is free to define a throwing getter for it. An unguarded read here
  // kills the traversal, which is the one failure this module exists to
  // prevent -- the candidate list dies before a single entry is recorded.
  let proto;
  try {
    proto = obj.prototype;
  } catch {
    return 'ambiguous';
  }
  if (!proto) return 'function'; // arrow function or shorthand method
  if (/^\s*class[\s{]/.test(src)) return 'class';
  if (/^\s*function\b/.test(src)) return 'function';
  // Transpiled classes (Babel's `function X() { _classCallCheck(...) }`) and
  // native code land here. Both are tried as a function first and retried with
  // `new` on the class-constructor TypeError -- twice the cost, no guessing.
  return 'ambiguous';
}

const CALLABLE_KINDS = new Set([
  'function', 'async_function', 'generator', 'async_generator', 'class', 'ambiguous',
]);

// fn.length only counts parameters before the first one with a default or a
// rest element, so it is a lower bound on arity, not the arity. The source text
// is where the names live -- mangled to single letters by a minifier, but the
// count and the presence of defaults survive minification intact.
function extractSignature(fn) {
  const signature = { arity: 0, params: [], source: 'none' };
  try {
    signature.arity = typeof fn.length === 'number' ? fn.length : 0;
  } catch {
    return signature;
  }
  let src;
  try {
    src = Function.prototype.toString.call(fn);
  } catch {
    return signature;
  }
  if (/\{\s*\[native code\]\s*\}/.test(src)) {
    signature.source = 'native';
    return signature;
  }
  const params = parseParams(src);
  if (params) {
    signature.params = params;
    signature.source = 'source';
  }
  return signature;
}

// Deliberately a bracket-depth scan rather than a regex: parameter lists
// contain commas inside destructuring patterns, default values, and nested
// call expressions, and a regex split on "," gets every one of them wrong.
function parseParams(src) {
  const open = src.indexOf('(');
  const arrowAt = src.indexOf('=>');
  // `x => x` -- a single unparenthesized arrow parameter, common after
  // minification and invisible to a paren-based scan.
  if (open === -1 || (arrowAt !== -1 && arrowAt < open)) {
    const arrow = /^\s*(?:async\s+)?([A-Za-z_$][\w$]*)\s*=>/.exec(src);
    return arrow ? [{ name: arrow[1], hasDefault: false, rest: false }] : null;
  }
  let depth = 0;
  let close = -1;
  for (let i = open; i < src.length; i += 1) {
    const ch = src[i];
    if (ch === '(' || ch === '[' || ch === '{') depth += 1;
    else if (ch === ')' || ch === ']' || ch === '}') {
      depth -= 1;
      if (depth === 0) {
        close = i;
        break;
      }
    }
  }
  if (close === -1) return null;
  const inner = src.slice(open + 1, close);
  if (!inner.trim()) return [];
  const parts = [];
  let innerDepth = 0;
  let current = '';
  for (const ch of inner) {
    if (ch === '(' || ch === '[' || ch === '{') innerDepth += 1;
    if (ch === ')' || ch === ']' || ch === '}') innerDepth -= 1;
    if (ch === ',' && innerDepth === 0) {
      parts.push(current);
      current = '';
    } else {
      current += ch;
    }
  }
  parts.push(current);
  return parts.map((raw) => {
    const text = raw.trim();
    const rest = text.startsWith('...');
    const body = rest ? text.slice(3) : text;
    const eq = splitOnDefault(body);
    const name = (eq === -1 ? body : body.slice(0, eq)).trim();
    return { name: /^[A-Za-z_$][\w$]*$/.test(name) ? name : '', hasDefault: eq !== -1, rest };
  });
}

// "=" at bracket depth 0 that is not part of ==, =>, <=, >= or !=.
function splitOnDefault(text) {
  let depth = 0;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === '(' || ch === '[' || ch === '{') depth += 1;
    else if (ch === ')' || ch === ']' || ch === '}') depth -= 1;
    else if (ch === '=' && depth === 0) {
      if (text[i + 1] === '=' || text[i + 1] === '>') return -1;
      if ('=<>!'.includes(text[i - 1])) continue;
      return i;
    }
  }
  return -1;
}

// Reading a property runs its getter. A getter is ordinary JS -- it can spawn a
// process, and it can hang -- so treating `obj[key]` as a cheap read means the
// traversal itself executes package code, and a traversal that dies takes the
// entire candidate list with it before anything has been recorded. Separating
// walking from calling is the whole point of this module, so getters are
// detected by descriptor and recorded as candidates without ever being read.
function walk(obj, basePath, out, options = {}) {
  const maxDepth = options.maxDepth ?? MAX_DEPTH;
  const maxCandidates = options.maxCandidates ?? MAX_CANDIDATES;
  const seen = new WeakSet();

  const visit = (value, path, depth) => {
    if (out.length >= maxCandidates) return;
    if (value === null || value === undefined) return;
    const type = typeof value;
    if (type === 'object' || type === 'function') {
      if (seen.has(value)) return; // re-export cycle
      seen.add(value);
    }
    const kind = classify(value);
    if (CALLABLE_KINDS.has(kind)) {
      out.push({ path, kind, signature: extractSignature(value) });
      return;
    }
    if (kind !== 'object' || depth >= maxDepth) return;

    let keys;
    try {
      keys = Object.keys(value);
    } catch {
      return; // exotic proxy whose ownKeys trap throws
    }
    for (const key of keys) {
      if (out.length >= maxCandidates) return;
      let descriptor;
      try {
        descriptor = Object.getOwnPropertyDescriptor(value, key);
      } catch {
        continue;
      }
      if (!descriptor) continue;
      if (typeof descriptor.get === 'function') {
        out.push({
          path: [...path, key],
          kind: 'getter',
          signature: { arity: 0, params: [], source: 'getter' },
        });
        continue;
      }
      visit(descriptor.value, [...path, key], depth + 1);
    }
  };

  visit(obj, basePath, 0);
  return out;
}

module.exports = { MAX_DEPTH, MAX_CANDIDATES, classify, extractSignature, parseParams, walk };
