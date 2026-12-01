'use strict';
const { send } = require('../_client.js');
function call(method, url, data, config) {
  config = config || {};
  return new Promise((resolve, reject) => send(method, config.url || url, config.headers, config.data !== undefined ? config.data : data,
    (err, res) => (err ? reject(err) : resolve({ status: res.status, statusText: '', headers: res.headers, data: res.body, config, request: {} }))));
}
function axios(config) { return call((config && config.method || 'get').toUpperCase(), config && config.url, undefined, config); }
for (const m of ['get', 'delete', 'head', 'options']) axios[m] = (url, config) => call(m.toUpperCase(), url, undefined, config);
for (const m of ['post', 'put', 'patch']) axios[m] = (url, data, config) => call(m.toUpperCase(), url, data, config);
axios.request = axios;
axios.create = () => axios;
axios.defaults = { headers: { common: {} } };
axios.interceptors = { request: { use() {} }, response: { use() {} } };
module.exports = axios;
module.exports.default = axios;
