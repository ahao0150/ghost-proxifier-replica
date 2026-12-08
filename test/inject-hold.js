'use strict';

// 注入稳定性测试进程：周期性发起一次 curl 请求并打印结果。
// 被注入时请求经测试代理（HELLO_FROM_PROXY_TARGET）；eject 后直连 TEST-NET-3 失败。
// 用法：node test/inject-hold.js [秒数] [目标 URL]

const { spawnSync } = require('child_process');

const seconds = Number(process.argv[2]) || 40;
const url = process.argv[3] || 'http://203.0.113.9/';
let n = 0;

const timer = setInterval(() => {
  n++;
  const stamp = new Date().toISOString().slice(11, 19);
  const r = spawnSync('curl', ['-s', '-m', '3', url], { encoding: 'utf8', timeout: 6000 });
  const out = (r.stdout || '').trim().slice(0, 48);
  const err = (r.stderr || '').trim().slice(0, 40);
  console.log(`[${stamp}] #${n} exit=${r.status} out=${out}${err ? ` err=${err}` : ''}`);
}, 1500);

setTimeout(() => {
  clearInterval(timer);
  console.log('hold done');
}, seconds * 1000);
