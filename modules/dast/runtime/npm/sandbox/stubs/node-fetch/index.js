'use strict';
const { send } = require('../_client.js');
function fetch(url, options) {
  options = options || {};
  return new Promise((resolve, reject) => send((options.method || 'GET').toUpperCase(), url, options.headers, options.body, (err, res) => {
    if (err) return reject(err);
    resolve({ ok: res.status >= 200 && res.status < 300, status: res.status, headers: res.headers, text: async () => res.body, json: async () => JSON.parse(res.body), buffer: async () => Buffer.from(res.body) });
  }));
}
module.exports = fetch;
module.exports.default = fetch;
