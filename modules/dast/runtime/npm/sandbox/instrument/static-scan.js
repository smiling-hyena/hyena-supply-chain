'use strict';
// Run inside the sandbox via `docker exec` (see collectors/static-scan.sh)
// while the container is still alive, after install finishes. Walks
// node_modules and runs lightweight, non-executing static checks over every
// JS-like source file: byte-entropy (a rough obfuscation/packing signal) and
// regex hits for suspicious APIs -- this catches logic-bombed code that
// never actually ran during this install, which runtime tracing (gvisor
// syscalls, sandbox/instrument/hook.cjs) can't see by definition.
//
// Deliberately not an AST parser: require()/import target extraction and API
// detection are regex-based best-effort, not exact. "Diff against the
// previous published version" (also common in this kind of static pass) needs
// a registry lookup, which is out of scope here -- see reputation_context.json
// in the design notes for where that belongs.
const fs = require('fs');
const path = require('path');

const SOURCE_EXTENSIONS = new Set(['.js', '.cjs', '.mjs', '.ts']);
const MAX_SCAN_BYTES = 2 * 1024 * 1024; // skip pathologically large files -- still note them

const API_PATTERNS = [
  ['eval_call', /\beval\s*\(/g],
  ['function_ctor', /\bnew\s+Function\s*\(|(?<!\.)\bFunction\s*\(\s*['"`]/g],
  ['child_process', /require\(\s*['"]child_process['"]\s*\)|\bspawn(Sync)?\s*\(|\bexec(Sync)?\s*\(/g],
  ['net_module', /require\(\s*['"](?:http|https|net|dgram|tls|dns)['"]\s*\)/g],
  ['base64_decode', /Buffer\.from\([^)]*['"]base64['"]\)|\batob\s*\(/g],
  ['env_access', /process\.env\b/g],
  ['sensitive_path_read', /\.(ssh|aws|npmrc|kube|gnupg)\b|\/etc\/passwd|\/etc\/shadow/g],
  ['obfuscator_identifiers', /\b_0x[0-9a-f]{4,}\b/g],
];

const REQUIRE_RE = /\brequire\(\s*['"]([^'"]+)['"]\s*\)/g;
const IMPORT_FROM_RE = /\bimport\s+(?:[^'"]+\s+from\s+)?['"]([^'"]+)['"]/g;
const DYNAMIC_IMPORT_RE = /\bimport\(\s*['"]([^'"]+)['"]\s*\)/g;

function shannonEntropy(buf) {
  if (buf.length === 0) return 0;
  const counts = new Array(256).fill(0);
  for (const byte of buf) counts[byte]++;
  let entropy = 0;
  for (const c of counts) {
    if (c === 0) continue;
    const p = c / buf.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function extractTargets(re, text) {
  const targets = new Set();
  let m;
  re.lastIndex = 0;
  while ((m = re.exec(text)) !== null) targets.add(m[1]);
  return [...targets];
}

function scanFile(full) {
  const stat = fs.statSync(full);
  const entry = { path: full, size: stat.size };
  if (stat.size > MAX_SCAN_BYTES) {
    entry.skipped = 'too_large';
    return entry;
  }
  let buf;
  try {
    buf = fs.readFileSync(full);
  } catch (err) {
    entry.skipped = `read_error: ${err && err.message}`;
    return entry;
  }
  const text = buf.toString('utf8');
  entry.entropy = Math.round(shannonEntropy(buf) * 1000) / 1000;

  const apis = {};
  for (const [name, re] of API_PATTERNS) {
    re.lastIndex = 0;
    const count = (text.match(re) || []).length;
    if (count > 0) apis[name] = count;
  }
  entry.suspicious_apis = apis;

  entry.require_targets = [
    ...new Set([
      ...extractTargets(REQUIRE_RE, text),
      ...extractTargets(IMPORT_FROM_RE, text),
      ...extractTargets(DYNAMIC_IMPORT_RE, text),
    ]),
  ];
  return entry;
}

function walk(dir, files, seen) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const e of entries) {
    const full = path.join(dir, e.name);
    // A local `file:` dependency (samples/<name>) gets *symlinked* into
    // node_modules by npm, not copied -- Dirent.isDirectory()/.isFile()
    // reflect the symlink entry itself, not what it resolves to, so this
    // silently never scanned a single file of any locally-installed sample.
    // statSync (unlike lstatSync) follows the link; realpath + a seen-set
    // guards against a symlink cycle.
    let stat;
    try {
      stat = fs.statSync(full);
    } catch {
      continue;
    }
    if (stat.isDirectory()) {
      let real;
      try {
        real = fs.realpathSync(full);
      } catch {
        continue;
      }
      if (seen.has(real)) continue;
      seen.add(real);
      walk(full, files, seen);
    } else if (stat.isFile() && SOURCE_EXTENSIONS.has(path.extname(e.name))) {
      files.push(full);
    }
  }
}

const files = [];
walk(path.join(process.env.DAST_APP_ROOT || '/app', 'node_modules'), files, new Set());

const results = files.map((f) => {
  try {
    return scanFile(f);
  } catch (err) {
    return { path: f, skipped: `scan_error: ${err && err.message}` };
  }
});

process.stdout.write(JSON.stringify({ scanned_files: results.length, files: results }));
