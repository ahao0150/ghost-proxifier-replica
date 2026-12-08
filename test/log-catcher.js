'use strict';

// 接收原生 DLL 的 UDP 日志（默认 45101），用于诊断注入/重新初始化。
// 用法：node test/log-catcher.js [端口] [秒数]

const dgram = require('dgram');
const port = Number(process.argv[2]) || 45101;
const seconds = Number(process.argv[3]) || 30;

const sock = dgram.createSocket('udp4');
sock.on('message', (m) => {
  const line = m.toString('utf8').trim();
  if (line) console.log(line);
});
sock.bind(port, '127.0.0.1', () => console.log(`listening ${port}`));
setTimeout(() => { try { sock.close(); } catch {} }, seconds * 1000);
