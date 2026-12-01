'use strict';
// Run inside the sandbox via `docker exec` (see collectors/package-json-snapshot.sh)
// while the container is still alive. Walks node_modules and dumps every
// package.json it finds (target package + transitive deps) as one JSON array
// on stdout -- gives the signal extractor "what scripts/dependencies were
// *declared*" to compare against what was actually observed running
// (gvisor-trace.json execve, code-exec.log require calls).
const fs = require('fs');
const path = require('path');

function walk(dir, results, seen) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    // A local `file:` dependency (e.g. samples/<name> installed via
    // run.sh's /samples/<name> path) gets *symlinked* into node_modules by
    // npm, not copied -- Dirent.isDirectory()/.isFile() reflect the symlink
    // entry itself, not what it resolves to, so this silently never
    // descended into any locally-installed sample's own directory.
    // statSync (unlike lstatSync) follows the link; realpath + a seen-set
    // guards against a symlink cycle sending this into infinite recursion.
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
      walk(full, results, seen);
    } else if (stat.isFile() && entry.name === 'package.json') {
      try {
        results.push({ path: full, content: JSON.parse(fs.readFileSync(full, 'utf8')) });
      } catch (err) {
        results.push({ path: full, error: String(err && err.message) });
      }
    }
  }
}

const results = [];
walk(path.join(process.env.DAST_APP_ROOT || '/app', 'node_modules'), results, new Set());
process.stdout.write(JSON.stringify(results));
