'use strict';
const { EventEmitter } = require('events');
const { send } = require('../_client.js');
// Opens the connection only far enough for the sinkhole to see the destination.
class WebSocket extends EventEmitter {
  constructor(address) {
    super();
    this.readyState = 0;
    const target = String(address).replace(/^ws/, 'http');
    send('GET', target, { Connection: 'Upgrade', Upgrade: 'websocket' }, undefined, (err) => { if (err) this.emit('error', err); });
  }
  send() {}
  close() { this.readyState = 3; }
}
module.exports = WebSocket;
module.exports.default = WebSocket;
