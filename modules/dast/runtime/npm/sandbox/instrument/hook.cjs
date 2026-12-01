'use strict';
// Preloaded via NODE_OPTIONS=--require in every Node process started inside
// the sandbox (see sandbox/Dockerfile) -- that includes npm itself, and every
// lifecycle script (preinstall/install/postinstall) npm spawns as a Node
// process, since NODE_OPTIONS is inherited through the environment.
//
// It observes two things gvisor-trace.json's syscall-level tracing can never
// see, because neither one crosses a syscall boundary:
//   - process.env access (env-access.log)      -- a plain JS object read
//   - eval/Function/vm/require/base64 decode
//     calls (code-exec.log)                    -- plain JS function calls
//   - which code opened a TCP connection or
//     looked up a name (net-access.log)        -- the syscall names the
//                                                 process, never the module
//
// npm is itself a Node program and would otherwise show up as noise (its own
// internal env reads, its own internal requires) -- see isNpmProcess() below,
// which suppresses all logging for the top-level npm process itself. Child
// processes npm spawns for lifecycle scripts are separate Node processes
// with their own entry point (the actual script), so they're unaffected by
// that suppression and get instrumented normally.
//
// Known limitation: replacing the global `eval` binding turns every
// subsequent eval(...) call into an *indirect* eval per the JS spec (it runs
// in global scope, not the caller's local scope) -- unavoidable with this
// technique, and could in rare cases change a package's own behavior. Traded
// off deliberately: this is a security observation tool, not meant to be
// invisible to the code it's watching.

const fs = require('fs');
const path = require('path');
const Module = require('module');
const crypto = require('crypto');

const ENV_LOG = process.env.DAST_ENV_ACCESS_LOG || '/tmp/.dast-env-access.log';
const CODE_LOG = process.env.DAST_CODE_EXEC_LOG || '/tmp/.dast-code-exec.log';
const NET_LOG = process.env.DAST_NET_ACCESS_LOG || '/tmp/.dast-net-access.log';
const HOOK_FILE = __filename;
// Stand-ins for undeclared common modules (sandbox/stubs, found through NODE_PATH). Their frames are
// skipped like Node's own when attributing an event, so a request a stub sends on the package's behalf
// is the package's, and the stubs' own requires (http, ../_client.js) are not logged as the package's.
const STUB_DIR = process.env.DAST_STUB_DIR ? path.resolve(process.env.DAST_STUB_DIR) + path.sep : null;
const inStubs = (file) => Boolean(STUB_DIR) && typeof file === 'string' && file.startsWith(STUB_DIR);

let reentrant = false;

function writeLine(file, obj) {
  if (reentrant) return; // never let our own logging re-trigger a hooked trap
  reentrant = true;
  try {
    fs.appendFileSync(file, JSON.stringify(obj) + '\n');
  } catch {
    // best-effort only -- never let instrumentation break the real install
  } finally {
    reentrant = false;
  }
}

// First stack frame outside this file, so events are attributed to the code
// that actually triggered them rather than to this hook. `origin` is the first
// frame that is not Node's own either: when the immediate caller is
// node:child_process building a child's environment, or the loader, the
// immediate frame names Node, and only the origin says whose code asked. An
// origin of '' means the whole stack was Node's -- the runtime acting by
// itself, which the extractor attributes to the runtime rather than the
// package (npm/analysis/extractor/attribution.go).
function callerSite() {
  const orig = Error.prepareStackTrace;
  const origLimit = Error.stackTraceLimit;
  try {
    Error.prepareStackTrace = (_err, stack) => stack;
    // A request a stand-in sends passes through its frames and Node's http layers, which can push the
    // package's frame past the default depth. The deeper stack is used only when a stand-in frame is
    // on it, so every other attribution is exactly what it was.
    if (STUB_DIR && Number.isFinite(origLimit)) Error.stackTraceLimit = Math.max(origLimit, 40);
    const err = {};
    Error.captureStackTrace(err, callerSite);
    const stack = err.stack;
    let site = null;
    let sawStub = false;
    for (const [index, frame] of stack.entries()) {
      const file = frame.getFileName();
      if (inStubs(file)) sawStub = true;
      if (index >= origLimit && !sawStub) break;
      if (!file || file === HOOK_FILE) continue;
      const internal = file.startsWith('node:') || inStubs(file);
      if (!site) {
        site = {
          file,
          line: frame.getLineNumber(),
          function: frame.getFunctionName() || null,
          internal,
          originFile: '',
          originLine: null,
        };
      }
      if (!internal) {
        site.originFile = file;
        site.originLine = frame.getLineNumber();
        return site;
      }
    }
    if (site) return site;
  } catch {
    // fall through
  } finally {
    Error.prepareStackTrace = orig;
    Error.stackTraceLimit = origLimit;
  }
  return { file: null, line: null, function: null, internal: false, originFile: '', originLine: null };
}

// True when this probe's own machinery is anywhere on the stack.
//
// The call runner spawns a worker per batch (batch-runner.cjs), and
// child_process builds the child's environment by enumerating process.env.
// That enumeration is ours, not the package's, but it surfaces with
// node:child_process as its immediate caller -- so it reads as the analysed
// package performing a bulk env read. Left unfiltered it fires on most benign
// packages, which on its own is enough to drown the signal it was meant to provide.
//
// Deliberately narrower than "skip every internal caller": a package that
// spawns a process with the full environment inherited is real behavior and
// must stay visible. Only frames belonging to this instrument directory are
// treated as the harness.
const INSTRUMENT_DIR = require('path').dirname(HOOK_FILE);

function harnessOnStack() {
  const orig = Error.prepareStackTrace;
  try {
    Error.prepareStackTrace = (_err, stack) => stack;
    const err = {};
    Error.captureStackTrace(err, harnessOnStack);
    for (const frame of err.stack) {
      const file = frame.getFileName();
      if (file && file !== HOOK_FILE && file.startsWith(INSTRUMENT_DIR)) return true;
    }
  } catch {
    return false;
  } finally {
    Error.prepareStackTrace = orig;
  }
  return false;
}

function safePreview(value, max = 500) {
  try {
    const s = typeof value === 'string' ? value : String(value);
    return s.length > max ? s.slice(0, max) + `...(${s.length} bytes)` : s;
  } catch {
    return '<unprintable>';
  }
}

function baseEvent(extra, site) {
  site = site || callerSite();
  return Object.assign(
    {
      time: new Date().toISOString(),
      pid: process.pid,
      ppid: process.ppid,
      caller_file: site.file,
      caller_line: site.line,
      caller_function: site.function,
      caller_internal: site.internal,
      origin_file: site.originFile,
      origin_line: site.originLine,
    },
    extra,
  );
}

// --- suppress the npm process itself, not the lifecycle scripts it spawns ---
function isNpmProcess() {
  try {
    // Modules loaded via --require run *before* Node loads the main script,
    // so require.main isn't populated yet at this point -- process.argv[1]
    // (the script path the runtime was invoked with) is what's actually
    // available this early.
    const arg = process.argv[1];
    if (!arg) return false; // e.g. `node -e "..."` has no script file -- never suppress that
    let entry = path.resolve(process.cwd(), arg);
    if (!fs.existsSync(entry)) return false;
    // /usr/local/bin/npm (what process.argv[1] actually holds) is itself a
    // symlink to .../lib/node_modules/npm/bin/npm-cli.js -- walking up from
    // the symlink's own location (/usr/local/bin/) never reaches npm's
    // package.json, so detection silently failed and npm's own process got
    // instrumented like any other script (and broke under it).
    try {
      entry = fs.realpathSync(entry);
    } catch {
      // keep the unresolved path -- realpath failing isn't fatal here
    }
    let dir = path.dirname(entry);
    for (let i = 0; i < 6; i++) {
      const pkgPath = path.join(dir, 'package.json');
      if (fs.existsSync(pkgPath)) {
        const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
        if (pkg.name === 'npm') return true;
        break; // found *a* package.json that isn't npm's -- stop walking up
      }
      const parent = path.dirname(dir);
      if (parent === dir) break;
      dir = parent;
    }
  } catch {
    // fail open: if detection breaks, instrument rather than silently drop signal
  }
  return false;
}

if (isNpmProcess()) {
  module.exports = {};
  return;
}

// ---------------------------------------------------------------- env access
const realEnv = process.env;
const SKIP_KEYS = new Set(['DAST_ENV_ACCESS_LOG', 'DAST_CODE_EXEC_LOG', 'DAST_NET_ACCESS_LOG', 'NODE_OPTIONS']);

process.env = new Proxy(realEnv, {
  get(target, prop, receiver) {
    if (typeof prop === 'string' && !SKIP_KEYS.has(prop)) {
      // Node's own internals (e.g. util.shouldColorize reading FORCE_COLOR)
      // read process.env constantly -- only the package's own code checking
      // env vars (e.g. a CI-detection probe) is a meaningful signal here.
      const site = callerSite();
      if (!site.internal) {
        writeLine(ENV_LOG, baseEvent({ type: 'get', key: prop }, site));
      }
    }
    return Reflect.get(target, prop, receiver);
  },
  ownKeys(target) {
    const keys = Reflect.ownKeys(target);
    if (!harnessOnStack()) {
      writeLine(ENV_LOG, baseEvent({ type: 'enumerate', count: keys.length }));
    }
    return keys;
  },
  getOwnPropertyDescriptor(target, prop) {
    return Reflect.getOwnPropertyDescriptor(target, prop);
  },
  has(target, prop) {
    return Reflect.has(target, prop);
  },
  set(target, prop, value, receiver) {
    return Reflect.set(target, prop, value, receiver);
  },
  deleteProperty(target, prop) {
    return Reflect.deleteProperty(target, prop);
  },
  defineProperty(target, prop, desc) {
    return Reflect.defineProperty(target, prop, desc);
  },
});

// ------------------------------------------------------------ host info
// Recon templates decide whether to act by reading who and where they are:
// a common template checks os.hostname() for a
// container id, os.userInfo().username and its own path, and does nothing at
// all when they look like a sandbox. Nothing of that crosses a syscall the
// trace would attribute, so without this a template that recognised the
// sandbox left no trace of having looked. Logged next to the env reads, in
// env-access.log, and attributed the same way (attribution.go): only the
// package's own frames count.
try {
  const os = require('os');
  for (const api of ['hostname', 'userInfo', 'networkInterfaces']) {
    const original = os[api];
    if (typeof original !== 'function') continue;
    os[api] = function (...args) {
      const site = callerSite();
      if (!site.internal && !harnessOnStack()) {
        writeLine(ENV_LOG, baseEvent({ type: 'host_info', api: `os.${api}` }, site));
      }
      return original.apply(this, args);
    };
  }
  // ESM named imports (`import { hostname } from 'os'`) are bound when the
  // module is first imported; this carries the patched functions over.
  Module.syncBuiltinESMExports();
} catch {
  // os unpatchable -- degrade silently, other hooks still work
}

// ------------------------------------------------------------- network
// Which code opened a connection or asked for a name. The trace knows
// the process that connected, but the require probe loads the package and every
// dependency into one process: an SDK's telemetry (@sentry/node, OpenTelemetry)
// and the package's own request look the same there. The stack does not.
//
// A connection is recorded once it is established, with its local port: the
// sinkhole sees that port as the client's (netsim's client_port), so the
// request and the code that opened it meet on an exact value rather than a
// time. The host it was asked to reach goes with it: Node resolves a name for
// a socket on a later tick, where the stack is Node's alone, so the connect is
// where a DNS query's code is known. The call itself is recorded too
// (connect_call), so a lookup whose connection never came up -- a process that
// exited first -- still has its code. A direct dns.lookup is recorded as it is
// asked.
//
// A socket our own probe opens, if it ever does, is left out -- by the code that
// asked for it, not by "the probe is on the stack": the call worker calls the
// package's functions, so the probe is under every connect the package makes
// there (an exporter in a call worker would otherwise go unrecorded).
function harnessOwns(site) {
  return Boolean(site.originFile) && site.originFile.startsWith(INSTRUMENT_DIR);
}
function connectHost(args) {
  try {
    const first = Array.isArray(args[0]) ? args[0][0] : args[0];
    if (first && typeof first === 'object') return first.host || first.hostname || first.path || null;
    if (typeof args[1] === 'string') return args[1];
  } catch {
    // fall through
  }
  return null;
}

try {
  const net = require('net');
  const dns = require('dns');
  const originalConnect = net.Socket.prototype.connect;
  net.Socket.prototype.connect = function (...args) {
    const site = callerSite();
    if (!harnessOwns(site)) {
      const started = new Date().toISOString();
      const host = connectHost(args);
      writeLine(NET_LOG, baseEvent({ type: 'connect_call', host }, site));
      this.once('connect', () => {
        writeLine(
          NET_LOG,
          Object.assign(
            baseEvent({ type: 'connect', host, local_port: this.localPort, remote_address: this.remoteAddress, remote_port: this.remotePort }, site),
            { started_at: started },
          ),
        );
      });
    }
    return originalConnect.apply(this, args);
  };
  // dns.lookup and its promise form (dns.promises, 'dns/promises') are separate
  // functions; both are what code calls to resolve a name itself.
  for (const target of [dns, dns.promises]) {
    if (!target || typeof target.lookup !== 'function') continue;
    const original = target.lookup;
    target.lookup = function (hostname, ...rest) {
      const site = callerSite();
      if (!harnessOwns(site)) {
        writeLine(NET_LOG, baseEvent({ type: 'lookup', hostname: safePreview(hostname, 253) }, site));
      }
      return original.call(this, hostname, ...rest);
    };
  }
  Module.syncBuiltinESMExports();
} catch {
  // net/dns unpatchable -- degrade silently, the trace still names the process
}

// ------------------------------------------------ code provenance
// A decode followed by an eval within two seconds is not a decode *feeding*
// an eval: a codec decoding an image while a validator compiles a schema has
// the same timing. So each decode keeps its output here, per process, and an
// eval/Function/vm call records which decode (if any) its source contains --
// the link the extractor then requires (signals_code.go).
//
// The same call also records whether its source is written verbatim in the
// file that made the call. Code a package ships as a string literal and then
// evaluates is what bundlers and polyfills do; it is not a payload arriving
// from somewhere, and the extractor keeps it out of eval_calls.
const DECODE_KEEP = 16;
const DECODE_TEXT_MAX = 64 * 1024;
const DECODE_MATCH_MIN = 16;
const DECODE_PROBE_LEN = 256;
const recentDecodes = [];
let decodeSeq = 0;

function sha256(bytes) {
  try {
    return crypto.createHash('sha256').update(bytes).digest('hex');
  } catch {
    return null;
  }
}

function rememberDecode(text) {
  decodeSeq += 1;
  if (typeof text === 'string' && text.trim().length >= DECODE_MATCH_MIN) {
    recentDecodes.push({ seq: decodeSeq, probe: text.trim().slice(0, DECODE_PROBE_LEN) });
    if (recentDecodes.length > DECODE_KEEP) recentDecodes.shift();
  }
  return decodeSeq;
}

function decodedMatch(source) {
  if (typeof source !== 'string') return null;
  for (let i = recentDecodes.length - 1; i >= 0; i--) {
    if (source.includes(recentDecodes[i].probe)) return recentDecodes[i].seq;
  }
  return null;
}

const SHIPPED_FILE_MAX = 8 * 1024 * 1024;
const fileCache = new Map();

function shippedLiteral(source, file) {
  if (typeof source !== 'string' || source.trim().length < 8 || !file || file.startsWith('node:')) {
    return false;
  }
  let text = fileCache.get(file);
  if (text === undefined) {
    text = null;
    try {
      if (fs.statSync(file).size <= SHIPPED_FILE_MAX) text = fs.readFileSync(file, 'utf8');
    } catch {
      // unreadable (eval'd code, a vm context) -- no literal to compare against
    }
    fileCache.set(file, text);
  }
  return text !== null && text.includes(source.trim());
}

function provenance(source, site) {
  const text = typeof source === 'string' ? source : String(source);
  const seq = decodedMatch(text);
  return {
    source_sha256: sha256(text),
    source_length: text.length,
    decoded_match_seq: seq,
    shipped_literal: seq === null && shippedLiteral(text, site.originFile),
  };
}

// -------------------------------------------------------- eval / Function
const origEval = global.eval;
global.eval = function evalHook(src) {
  const site = callerSite();
  writeLine(CODE_LOG, baseEvent(Object.assign({ type: 'eval', source: safePreview(src) }, provenance(src, site)), site));
  return origEval.call(this, src);
};

// new Function(a, b, body): the body is the last argument.
function functionCtorEvent(args) {
  const site = callerSite();
  const body = args.length ? args[args.length - 1] : '';
  return baseEvent(
    Object.assign({ type: 'function_ctor', args: args.map((a) => safePreview(a, 200)) }, provenance(body, site)),
    site,
  );
}

const OrigFunction = Function;
global.Function = new Proxy(OrigFunction, {
  construct(target, args) {
    writeLine(CODE_LOG, functionCtorEvent(args));
    return Reflect.construct(target, args);
  },
  apply(target, thisArg, args) {
    writeLine(CODE_LOG, functionCtorEvent(args));
    return Reflect.apply(target, thisArg, args);
  },
});

// -------------------------------------------------------------------- vm
try {
  const vm = require('vm');
  const OrigScript = vm.Script;
  vm.Script = new Proxy(OrigScript, {
    construct(target, args) {
      const site = callerSite();
      writeLine(
        CODE_LOG,
        baseEvent(Object.assign({ type: 'vm_script', source: safePreview(args[0]) }, provenance(args[0], site)), site),
      );
      return Reflect.construct(target, args);
    },
  });
  for (const fn of ['runInThisContext', 'runInNewContext', 'runInContext']) {
    const orig = vm[fn];
    if (typeof orig !== 'function') continue;
    vm[fn] = function (code, ...rest) {
      const site = callerSite();
      writeLine(
        CODE_LOG,
        baseEvent(Object.assign({ type: `vm_${fn}`, source: safePreview(code) }, provenance(code, site)), site),
      );
      return orig.call(this, code, ...rest);
    };
  }
} catch {
  // vm module unavailable/unpatchable -- degrade silently, other hooks still work
}

// --------------------------------------------------------------- require
// caller_file/caller_line are always Node's internal module loader here --
// Module._load is only ever reached through it -- so `parent_module` (the
// requesting file, from Module._load's own `parent` argument) is the field
// that actually attributes this to a piece of code, not caller_file.
const origLoad = Module._load;
Module._load = function (request, parent, isMain) {
  const parentModule = (parent && parent.filename) || null;
  if (inStubs(parentModule)) return origLoad.call(this, request, parent, isMain);
  const event = { type: 'require', specifier: request, parent_module: parentModule };
  if (STUB_DIR && !request.startsWith('.') && !path.isAbsolute(request) && !request.startsWith('node:')) {
    try {
      // Marked so the record says the module was a stand-in, not the real library.
      if (inStubs(Module._resolveFilename(request, parent, isMain))) event.stubbed = true;
    } catch {
      // unresolvable: the load below fails and logs require_error as before
    }
  }
  writeLine(CODE_LOG, baseEvent(event));
  try {
    return origLoad.call(this, request, parent, isMain);
  } catch (err) {
    // A require that failed loaded nothing. Without this record the attempt
    // above reads as the module having been loaded -- an optional dependency
    // probed with try/require is the common benign shape.
    writeLine(
      CODE_LOG,
      baseEvent({
        type: 'require_error',
        specifier: request,
        parent_module: parentModule,
        error_code: (err && err.code) || 'unknown',
      }),
    );
    throw err;
  }
};

// ------------------------------------------------------- base64 decode
// Logged after decoding, so the event carries what came out: its hash, and a
// sequence number an eval of that output points back to (see provenance).
const OrigBufferFrom = Buffer.from;
Buffer.from = function (...args) {
  const out = OrigBufferFrom.apply(Buffer, args);
  if (args.length >= 2 && typeof args[1] === 'string' && /^base64/i.test(args[1])) {
    let text = null;
    try {
      text = out.subarray(0, DECODE_TEXT_MAX).toString('utf8');
    } catch {
      // not text -- still hashed and sequenced below
    }
    const seq = rememberDecode(text);
    writeLine(
      CODE_LOG,
      baseEvent({
        type: 'base64_decode',
        via: 'Buffer.from',
        input: safePreview(args[0], 200),
        seq,
        output_sha256: sha256(out),
        output_length: out.length,
      }),
    );
  }
  return out;
};

if (typeof global.atob === 'function') {
  const origAtob = global.atob;
  global.atob = function (str) {
    const out = origAtob.call(this, str);
    const seq = rememberDecode(typeof out === 'string' ? out.slice(0, DECODE_TEXT_MAX) : null);
    writeLine(
      CODE_LOG,
      baseEvent({
        type: 'base64_decode',
        via: 'atob',
        input: safePreview(str, 200),
        seq,
        output_sha256: typeof out === 'string' ? sha256(OrigBufferFrom.call(Buffer, out, 'latin1')) : null,
        output_length: typeof out === 'string' ? out.length : 0,
      }),
    );
    return out;
  };
}
