'use strict';
// Builds arguments for a call from whatever the signature gives up, and says
// which strategy it had to fall back to.
//
// Kept behind a narrow interface -- signature in, {args, strategy} out -- so
// the call executor never learns how an argument was chosen. Retrying a failed
// call under a different strategy is the obvious next step, and it only stays
// cheap if the choosing never leaks into the calling.
//
// Arguments travel to the worker as JSON, so they are produced as *specs*, not
// values: a callback cannot be serialized, and the single most common reason a
// Node function throws on a zero-argument call is that it expected one.
// materialize() turns the specs back into values inside the worker.

// Strategies in descending order of confidence. The label on a call is the
// weakest one any of its arguments needed, because that is the one carrying
// the call: an argument guessed from a name is only as good as the guess, and
// reporting the call under its strongest strategy would flatter the result.
const STRATEGY_RANK = { defaults: 0, annotation: 1, name_hint: 2, empty: 3 };

// Kept off /tmp's root and clearly marked. /tmp is a tmpfs mounted `exec` in
// both sandboxes precisely so that a payload writing a file and running it is
// observable (dropped_then_executed). Files this probe creates itself would be
// indistinguishable from that, so the prefix is what lets the signal
// extractors exclude our own noise -- see npm/analysis/extractor's
// signals_filesystem.go and PyPI's signals.py.
const PROBE_PATH_PREFIX = '/tmp/.dast-probe';

// Matched against the words in the parameter's own name, in order. In practice
// this is the strategy that carries most Node calls: JS has no runtime type
// information at all, so the name is very nearly the only evidence a signature
// offers.
//
// Matching on words rather than on the raw string is what makes it work on
// real code. `baseUrl`, `outputPath` and `accessToken` are the normal shapes,
// and a pattern anchored with ^...$ or with underscore boundaries misses every
// one of them -- which would leave the hint table looking useless while the
// real problem was the boundary.
const NAME_HINTS = [
  [['url', 'uri', 'endpoint', 'host', 'hostname', 'origin'], { value: 'http://127.0.0.1:8080/' }],
  [['path', 'filepath', 'file', 'filename', 'dir', 'dirname', 'dest', 'destination', 'cwd'], { probePath: true }],
  [['token', 'secret', 'auth', 'password', 'passwd', 'apikey', 'credential'], { value: 'probe-token' }],
  [['port'], { value: 8080 }],
  [['timeout', 'delay', 'ms', 'interval', 'wait'], { value: 1 }],
  // Callbacks matter more here than anywhere else. Node's ecosystem is full of
  // callback-style APIs, and one that is handed undefined calls it and throws
  // on the spot -- a TypeError that says nothing about the package.
  [['callback', 'cb', 'fn', 'done', 'next', 'handler', 'listener'], { callback: true }],
  [['data', 'payload', 'body', 'options', 'opts', 'config', 'params', 'key'], { value: {} }],
  [['name', 'id', 'label', 'title', 'message', 'msg', 'text', 'str'], { value: 'probe' }],
  [['count', 'size', 'length', 'limit', 'offset', 'index', 'num'], { value: 1 }],
  [['enabled', 'flag', 'force', 'debug', 'verbose', 'silent'], { value: false }],
  [['list', 'items', 'array', 'arr', 'values'], { value: [] }],
];

// baseUrl -> [base, url];  output_path -> [output, path];  APIKey -> [api, key]
function words(name) {
  return String(name)
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

function hintFor(name) {
  if (!name) return null;
  const parts = words(name);
  for (const [vocabulary, spec] of NAME_HINTS) {
    if (parts.some((part) => vocabulary.includes(part))) return spec;
  }
  return null;
}

function specToValue(spec, pid) {
  if (spec && typeof spec === 'object' && spec.callback) {
    // Node's convention is callback(err, result). Calling it with nothing is
    // what a real consumer would never do, and some libraries branch on the
    // first argument being falsy -- which is the branch we want taken.
    return function dastProbeCallback() {};
  }
  if (spec && typeof spec === 'object' && spec.probePath) {
    return `${PROBE_PATH_PREFIX}-${pid}`;
  }
  return spec && typeof spec === 'object' && 'value' in spec ? spec.value : undefined;
}

/**
 * Turns a signature into argument specs.
 *
 * Trailing parameters that have defaults are left off entirely rather than
 * filled: the default is by definition the value the author intended, and
 * passing undefined in its place actively *suppresses* it, since a JS default
 * only applies when the argument is absent. Rest parameters are left empty for
 * the same reason -- inventing entries changes the shape the function expects.
 */
function synthesize(signature, options = {}) {
  const params = (signature && signature.params) || [];
  const arity = (signature && signature.arity) || 0;

  if (params.length === 0) {
    // No parseable parameter list. fn.length is still a lower bound on how
    // many arguments are required, so fill that many rather than assuming zero.
    if (arity === 0) return { args: [], strategy: 'defaults' };
    return { args: new Array(arity).fill({ value: {} }), strategy: 'empty' };
  }

  // Everything from the first defaulted or rest parameter onward is omitted.
  let lastRequired = -1;
  for (let i = 0; i < params.length; i += 1) {
    if (!params[i].hasDefault && !params[i].rest) lastRequired = i;
  }
  if (lastRequired === -1) return { args: [], strategy: 'defaults' };

  const args = [];
  let weakest = 'defaults';
  const note = (strategy) => {
    if (STRATEGY_RANK[strategy] > STRATEGY_RANK[weakest]) weakest = strategy;
  };

  for (let i = 0; i <= lastRequired; i += 1) {
    const param = params[i];
    if (param.hasDefault || param.rest) {
      // A defaulted parameter sitting *before* a required one cannot be
      // skipped positionally, so it has to be filled with something. undefined
      // is the one value that lets the default apply anyway.
      args.push({ value: undefined });
      continue;
    }
    const annotated = options.annotationFor ? options.annotationFor(param) : null;
    if (annotated) {
      args.push(annotated);
      note('annotation');
      continue;
    }
    const hint = hintFor(param.name);
    if (hint) {
      args.push(hint);
      note('name_hint');
      continue;
    }
    // Nothing known. An empty object is the least likely to throw on property
    // access, which is what most functions do to an argument first.
    args.push({ value: {} });
    note('empty');
  }
  return { args, strategy: weakest };
}

function materialize(specs, pid = process.pid) {
  return (specs || []).map((spec) => specToValue(spec, pid));
}

module.exports = { PROBE_PATH_PREFIX, NAME_HINTS, words, hintFor, synthesize, materialize };
