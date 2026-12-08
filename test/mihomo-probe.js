'use strict';

// 诊断：读取 mihomo 运行配置，查询 GHOST 组并测试前几个订阅节点延迟。
// 用法：node test/mihomo-probe.js [userDataDir]

const http = require('http');
const fs = require('fs');
const path = require('path');

const userData = process.argv[2] || path.join(process.env.APPDATA || '', 'ghost-proxifier-replica');
const cfgPath = path.join(userData, 'mihomo', 'config.yaml');
if (!fs.existsSync(cfgPath)) {
  console.log(`找不到 ${cfgPath}`);
  process.exit(1);
}
const cfg = fs.readFileSync(cfgPath, 'utf8');
const secret = (cfg.match(/secret:\s*"?([0-9a-fA-F]+)"?/) || [])[1] || '';
const portMatch = cfg.match(/external-controller:\s*"?127\.0\.0\.1:(\d+)"?/);
const port = portMatch ? Number(portMatch[1]) : 0;
if (!port) {
  console.log('配置里没有 external-controller');
  process.exit(1);
}

function api(method, apiPath, body, timeout = 8000) {
  return new Promise((resolve) => {
    const data = body ? Buffer.from(JSON.stringify(body)) : null;
    const headers = {};
    if (secret) headers.Authorization = `Bearer ${secret}`;
    if (data) { headers['Content-Type'] = 'application/json'; headers['Content-Length'] = data.length; }
    const req = http.request({ host: '127.0.0.1', port, path: apiPath, method, timeout, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('timeout', () => { req.destroy(); resolve({ status: 0, text: 'timeout' }); });
    req.on('error', (e) => resolve({ status: 0, text: e.message }));
    if (data) req.write(data);
    req.end();
  });
}

(async () => {
  const g = await api('GET', '/proxies/GHOST');
  let info = {};
  try { info = JSON.parse(g.text); } catch {}
  console.log(`controller=127.0.0.1:${port} GHOST now=${info.now || '?'} nodes=${(info.all || []).length}`);
  for (const name of (info.all || []).slice(0, 6)) {
    const t = Date.now();
    const r = await api('GET', `/proxies/${encodeURIComponent(name)}/delay?timeout=6000&url=${encodeURIComponent('http://www.gstatic.com/generate_204')}`);
    let detail = r.text;
    try {
      const j = JSON.parse(r.text);
      detail = j.delay != null ? `${j.delay}ms` : (j.message || r.text);
    } catch {}
    console.log(`  ${String(name).slice(0, 30)} -> HTTP ${r.status} ${String(detail).slice(0, 80)} (${Date.now() - t}ms)`);
  }
})();
