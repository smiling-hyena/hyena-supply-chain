'use strict';
const { send } = require('../_client.js');
function request(options, callback) {
  const opts = typeof options === 'string' ? { url: options } : options || {};
  send((opts.method || 'GET').toUpperCase(), opts.url || opts.uri, opts.headers, opts.body || opts.form, (err, res) => {
    if (typeof callback === 'function') callback(err, res && { statusCode: res.status, headers: res.headers, body: res.body }, res && res.body);
  });
  return { on() { return this; }, pipe() { return this; }, end() {}, abort() {} };
}
for (const m of ['get', 'post', 'put', 'patch', 'delete', 'head']) request[m] = (options, callback) => request(Object.assign({}, typeof options === 'string' ? { url: options } : options, { method: m.toUpperCase() }), callback);
request.defaults = () => request;
module.exports = request;
