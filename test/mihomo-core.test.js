'use strict';

// 内核端到端测试：node test/mihomo-core.test.js
// 启动 test/proxy.js（本地目标 18080）+ test/ss-server.js（本地 SS 节点），
// 用 mihomo 把 SS 节点转成 mixed 出口，验证代理流量、代理组 API、切换与延迟。

const fs = require('fs');
const os = require('os');
const path = require('path');
const net = require('net');
const http = require('http');
const { spawn, execFileSync } = require('child_process');
const assert = require('assert');
const { buildCoreConfigText } = require('../app/core-config');

const ROOT = path.join(__dirname, '..');
const CORE = path.join(ROOT, 'mihomo', 'mihomo.exe');

if (!fs.existsSync(CORE)) {
  console.log('SKIP 未找到 mihomo/mihomo.exe（先运行 node tools/fetch-mihomo.js）');
  process.exit(0);
}

function freePort() {
  return new Promise((resolve) => {
    const s = net.createServer();
    s.on('error', () => resolve(0));
    s.listen(0, '127.0.0.1', () => {
      const p = s.address().port;
      s.close(() => resolve(p));
    });
  });
}

function waitPort(port, timeout = 10000) {
  return new Promise((resolve, reject) => {
    const t0 = Date.now();
    const tick = () => {
      const s = net.connect({ host: '127.0.0.1', port });
      s.once('connect', () => { s.destroy(); resolve(); });
      s.once('error', () => {
        s.destroy();
        if (Date.now() - t0 > timeout) reject(new Error(`端口 ${port} 未就绪`));
        else setTimeout(tick, 120);
      });
    };
    tick();
  });
}

function api(port, secret, method, apiPath, body) {
  return new Promise((resolve) => {
    const data = body == null ? null : Buffer.from(JSON.stringify(body));
    const headers = { Authorization: `Bearer ${secret}` };
    if (data) { headers['Content-Type'] = 'application/json'; headers['Content-Length'] = data.length; }
    const req = http.request({ host: '127.0.0.1', port, method, path: apiPath, headers, timeout: 8000 }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = text ? JSON.parse(text) : null; } catch {}
        resolve({ status: res.statusCode, json, text });
      });
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', () => resolve({ status: 0, json: null, text: '' }));
    if (data) req.write(data);
    req.end();
  });
}

function proxyRequest(port, host, targetPort) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1', port, method: 'GET',
      path: `http://${host}:${targetPort}/`,
      headers: { Host: `${host}:${targetPort}` },
      timeout: 10000,
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    });
    req.on('timeout', () => req.destroy(new Error('代理请求超时')));
    req.on('error', reject);
    req.end();
  });
}

(async () => {
  const services = [];
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gpp-mihomo-e2e-'));
  let core = null;
  let coreLogs = '';
  try {
    const spawnSvc = (args) => {
      const c = spawn(process.execPath, args, { cwd: ROOT, windowsHide: true, stdio: 'ignore' });
      services.push(c);
      return c;
    };
    spawnSvc([path.join('test', 'proxy.js')]);
    spawnSvc([path.join('test', 'ss-server.js')]);
    await waitPort(18080);
    await waitPort(18388);
    console.log('PASS 本地测试服务就绪（18080 目标 / 18388 SS 节点）');

    const ports = {
      main: await freePort(),
      control: await freePort(),
    };
    const secret = 'e2e-secret-0123456789';
    const nodeName = '本地 SS 测试';
    const nodes = [{
      mihomoName: nodeName,
      mihomo: {
        type: 'ss', name: nodeName, server: '127.0.0.1', port: 18388,
        cipher: 'aes-256-gcm', password: 'test-password', udp: true,
      },
    }];
    const cfgPath = path.join(dir, 'config.yaml');
    fs.writeFileSync(cfgPath, buildCoreConfigText({ nodes, ports, secret }), 'utf8');

    const testOut = execFileSync(CORE, ['-t', '-d', dir, '-f', cfgPath], { encoding: 'utf8', timeout: 60000 });
    assert.ok(/test is successful/i.test(testOut), `mihomo -t 失败：${testOut.slice(-300)}`);
    console.log('PASS mihomo -t 配置校验');

    core = spawn(CORE, ['-d', dir, '-f', cfgPath], { cwd: ROOT, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    core.stdout.on('data', (d) => { coreLogs += d.toString(); });
    core.stderr.on('data', (d) => { coreLogs += d.toString(); });

    const t0 = Date.now();
    let ready = null;
    while (Date.now() - t0 < 15000) {
      ready = await api(ports.control, secret, 'GET', '/version');
      if (ready.status === 200) break;
      await new Promise((r) => setTimeout(r, 200));
    }
    assert.ok(ready && ready.status === 200, `内核未就绪：${coreLogs.slice(-400)}`);
    console.log(`PASS 内核启动（${ready.json && ready.json.version}）`);

    const body = await proxyRequest(ports.main, '203.0.113.9', 80);
    assert.ok(/HELLO_FROM_PROXY_TARGET/.test(body), `HTTP 代理响应异常：${body.slice(0, 200)}`);
    console.log('PASS 主出口：HTTP 代理 → SS 节点 → 本地目标');

    const proxies = await api(ports.control, secret, 'GET', '/proxies');
    assert.ok(proxies.json && proxies.json.proxies, 'GET /proxies 失败');
    assert.ok(proxies.json.proxies.GHOST, '缺少 GHOST 组');
    assert.ok(proxies.json.proxies.GHOST.all.includes(nodeName), 'GHOST 组未包含订阅节点');
    console.log('PASS 代理组 API（GHOST）');

    const put = await api(ports.control, secret, 'PUT', '/proxies/GHOST', { name: nodeName });
    assert.ok(put.status === 204, `切换节点返回 ${put.status}`);
    const now = await api(ports.control, secret, 'GET', '/proxies/GHOST');
    assert.strictEqual(now.json.now, nodeName);
    console.log('PASS 切换节点 API');

    const delayUrl = `/proxies/${encodeURIComponent(nodeName)}/delay?timeout=5000&url=${encodeURIComponent('http://203.0.113.9:80/')}`;
    const delay = await api(ports.control, secret, 'GET', delayUrl);
    assert.ok(delay.json && typeof delay.json.delay === 'number', `延迟测试返回异常：${delay.text.slice(0, 200)}`);
    console.log(`PASS 节点延迟 API（${delay.json.delay}ms）`);
  } catch (e) {
    console.error(`FAIL ${e.message}`);
    if (coreLogs) console.error(coreLogs.slice(-800));
    process.exitCode = 1;
  } finally {
    try { core && core.kill(); } catch {}
    for (const c of services) { try { c.kill(); } catch {} }
    await new Promise((r) => setTimeout(r, 400));
    try { core && core.kill('SIGKILL'); } catch {}
    for (const c of services) { try { c.kill('SIGKILL'); } catch {} }
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
  }
})();
