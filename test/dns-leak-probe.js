'use strict';

// 防泄漏探针：每秒解析一次域名，输出到 stdout。
// 用于验证注入后在“代理 DNS 不可用”时不会回退系统解析（leak_guard=1）。
// 用法：node test/dns-leak-probe.js [domain] [seconds]

const dns = require('dns');

const domain = process.argv[2] || 'example.com';
const seconds = Number(process.argv[3]) || 30;
let n = 0;
const t0 = Date.now();

const timer = setInterval(() => {
  n++;
  const t = new Date().toISOString().slice(11, 19);
  dns.lookup(domain, { family: 4 }, (err, addr) => {
    const line = `[${t}] #${n} ${err ? `FAIL ${err.code || err.message}` : `OK ${addr}`}`;
    console.log(line);
  });
}, 1000);

setTimeout(() => {
  clearInterval(timer);
  console.log(`done after ${Math.round((Date.now() - t0) / 1000)}s`);
}, seconds * 1000);
