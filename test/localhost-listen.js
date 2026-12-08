'use strict';

// 验证被注入进程能否在 localhost 上监听（复现 Go 语言服务器的
// net.Listen("tcp", "localhost:0") 失败场景）。
// 用法：node test/localhost-listen.js [秒数]

const net = require('net');

const seconds = Number(process.argv[2]) || 15;
let n = 0;

function attempt() {
  n++;
  const stamp = new Date().toISOString().slice(11, 19);
  const srv = net.createServer();
  srv.once('error', (e) => {
    console.log(`[${stamp}] #${n} LISTEN FAIL ${e.code || e.message}`);
  });
  srv.listen(0, 'localhost', () => {
    const port = srv.address().port;
    console.log(`[${stamp}] #${n} LISTEN OK localhost:${port}`);
    srv.close();
  });
}

const timer = setInterval(attempt, 1000);
setTimeout(() => {
  clearInterval(timer);
  console.log('done');
}, seconds * 1000);
