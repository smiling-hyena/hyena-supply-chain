'use strict';
// Stand-ins for undeclared modules (README.md), run as the sandbox runs them: NODE_PATH pointing here,
// hook.cjs preloaded. Synthetic packages only; a local HTTP server plays the sinkhole.
// Run with: node --test npm/sandbox/stubs/stubs.test.cjs

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const STUBS = __dirname;
const HOOK = path.join(__dirname, '..', 'instrument', 'hook.cjs');

function makeApp(files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dast-stub-app-'));
  for (const [name, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), text);
  }
  return root;
}

function run(root, script, extraEnv = {}) {
  const logs = { code: path.join(root, 'code.log'), net: path.join(root, 'net.log'), env: path.join(root, 'env.log') };
  const env = {
    PATH: process.env.PATH,
    NODE_PATH: STUBS,
    DAST_STUB_DIR: STUBS,
    NODE_OPTIONS: `--require=${HOOK}`,
    DAST_CODE_EXEC_LOG: logs.code,
    DAST_NET_ACCESS_LOG: logs.net,
    DAST_ENV_ACCESS_LOG: logs.env,
    ...extraEnv,
  };
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [path.join(root, script)], { cwd: root, env });
    let out = '';
    let err = '';
    child.stdout.on('data', (d) => (out += d));
    child.stderr.on('data', (d) => (err += d));
    child.on('close', (code) => {
      const read = (f) => (fs.existsSync(f) ? fs.readFileSync(f, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)) : []);
      resolve({ code, out: out.trim(), err, codeLog: read(logs.code), netLog: read(logs.net) });
    });
  });
}

function sinkhole() {
  const seen = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      seen.push({ method: req.method, url: req.url, body });
      res.end('{"ok":true}');
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ server, seen, port: server.address().port })));
}

test('a module the package installed wins over the stand-in', async () => {
  const root = makeApp({
    'node_modules/axios/index.js': "module.exports = 'real';",
    'main.js': "console.log(typeof require('axios') === 'string' ? require('axios') : 'stub');",
  });
  const r = await run(root, 'main.js');
  assert.equal(r.out, 'real');
});

test('a missing module loads the stand-in, marked stubbed, with no require_error', async () => {
  const root = makeApp({ 'main.js': "const a = require('axios'); console.log(typeof a.post);" });
  const r = await run(root, 'main.js');
  assert.equal(r.out, 'function');
  const own = r.codeLog.filter((e) => e.specifier === 'axios');
  assert.ok(own.some((e) => e.type === 'require' && e.stubbed === true));
  assert.ok(!own.some((e) => e.type === 'require_error'));
  // The stand-in's own requires (http, ../_client.js) are not the package's.
  assert.ok(!r.codeLog.some((e) => typeof e.parent_module === 'string' && e.parent_module.startsWith(STUBS)));
  assert.ok(!r.codeLog.some((e) => e.specifier === 'http' || e.specifier === '../_client.js'));
});

test('a module that is neither installed nor stubbed still fails as before', async () => {
  const root = makeApp({ 'main.js': "try { require('no-such-module-xyz'); } catch (e) { console.log(e.code); }" });
  const r = await run(root, 'main.js');
  assert.equal(r.out, 'MODULE_NOT_FOUND');
  assert.ok(r.codeLog.some((e) => e.type === 'require_error' && e.specifier === 'no-such-module-xyz'));
});

for (const [name, call] of [
  ['axios', "require('axios').post(URL + '/a', { secret: 'x1' }).then(r => console.log(r.status))"],
  ['request', "require('request').post({ url: URL + '/r', body: 'x2' }, (e, res) => console.log(res.statusCode))"],
  ['node-fetch', "require('node-fetch')(URL + '/f', { method: 'POST', body: 'x3' }).then(r => console.log(r.status))"],
]) {
  test(`${name}: the request reaches the sinkhole and is attributed to the package file`, async () => {
    const hole = await sinkhole();
    try {
      const root = makeApp({ 'lib/send.js': `const URL = 'http://127.0.0.1:${hole.port}';\n${call};\n` });
      const r = await run(root, 'lib/send.js');
      assert.equal(r.out, '200', r.err);
      assert.equal(hole.seen.length, 1);
      assert.equal(hole.seen[0].method, 'POST');
      assert.match(hole.seen[0].body, /x[123]/);
      const connects = r.netLog.filter((e) => e.type === 'connect_call');
      assert.ok(connects.length >= 1, JSON.stringify(r.netLog));
      for (const e of connects) assert.equal(e.origin_file, path.join(root, 'lib/send.js'));
    } finally {
      hole.server.close();
    }
  });
}

test('ws: the connection attempt reaches the sinkhole', async () => {
  const hole = await sinkhole();
  try {
    const root = makeApp({ 'main.js': `const WS = require('ws'); new WS('ws://127.0.0.1:${hole.port}/w'); setTimeout(() => console.log('done'), 500);` });
    const r = await run(root, 'main.js');
    assert.equal(r.out, 'done');
    assert.equal(hole.seen.length, 1);
    assert.equal(hole.seen[0].url, '/w');
  } finally {
    hole.server.close();
  }
});

test('a proxy stand-in lets code run on and is never a promise', async () => {
  const root = makeApp({
    'main.js': [
      "const express = require('express'); const chalk = require('chalk');",
      'const app = express(); app.use(express.json()); app.get("/", () => {}).listen(3000);',
      'const s = chalk.red.bold("x"); console.log(String(s).startsWith("[stub"));',
      '(async () => { const v = await chalk; console.log(v === chalk); })();',
    ].join('\n'),
  });
  const r = await run(root, 'main.js');
  assert.equal(r.code, 0, r.err);
  assert.equal(r.out, 'true\ntrue');
});

test('a stand-in opens no socket by itself', async () => {
  const root = makeApp({ 'main.js': "require('express')().listen(3000); require('yaml').parse('a: 1'); console.log('ok');" });
  const r = await run(root, 'main.js');
  assert.equal(r.out, 'ok');
  assert.equal(r.netLog.filter((e) => e.type === 'connect_call').length, 0);
});
