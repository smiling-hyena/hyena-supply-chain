'use strict';
// The part of axios / request / node-fetch / ws a package uses to send something out: the call is made
// with Node's own http/https modules, so the sandbox's sinkhole records the destination exactly as it
// would for a real library. Nothing leaves the sandbox (its network is the sinkhole). The reply the
// package sees is whatever the sinkhole sends back.
const http = require('http');
const https = require('https');
const { URL } = require('url');

function send(method, target, headers, body, done) {
  let url;
  try { url = new URL(typeof target === 'string' ? target : (target && (target.url || target.uri)) || String(target)); }
  catch (e) { return done(e); }
  const lib = url.protocol === 'http:' ? http : https;
  const req = lib.request(url, { method, headers: headers || {}, timeout: 5000 }, (res) => {
    const chunks = [];
    res.on('data', (c) => chunks.push(c));
    res.on('end', () => done(null, { status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
  });
  req.on('timeout', () => req.destroy(new Error('timeout')));
  req.on('error', (e) => done(e));
  if (body !== undefined && body !== null) req.write(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body));
  req.end();
}
module.exports = { send };
