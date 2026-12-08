'use strict';

// Electron 集成冒烟：应用需先以 --remote-debugging-port=9222 启动，并已启动
// test/proxy.js 与 test/ss-server.js（本地 SS 节点 127.0.0.1:18388）。
// 用法：node test/subscription-smoke.js

const http = require('http');
const fs = require('fs');
const path = require('path');
const assert = require('assert');

const CDP_PORT = process.env.CDP_PORT || 9222;

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

function getJson(url) {
  return new Promise((resolve, reject) => {
    http.get(url, (res) => {
      let d = '';
      res.on('data', (c) => { d += c; });
      res.on('end', () => { try { resolve(JSON.parse(d)); } catch (e) { reject(e); } });
    }).on('error', reject);
  });
}

async function connect(wsUrl) {
  const ws = new WebSocket(wsUrl);
  let seq = 0;
  const pending = new Map();
  ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) reject(new Error(JSON.stringify(msg.error)));
      else resolve(msg.result);
    }
  };
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
  const send = (method, params = {}) => new Promise((resolve, reject) => {
    const id = ++seq;
    pending.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params }));
  });
  return { send, close: () => ws.close() };
}

(async () => {
  let targets = [];
  for (let i = 0; i < 80; i++) {
    try {
      targets = await getJson(`http://127.0.0.1:${CDP_PORT}/json`);
      if (targets.find((t) => t.type === 'page')) break;
    } catch {}
    await sleep(500);
  }
  const page = targets.find((t) => t.type === 'page');
  if (!page) throw new Error('CDP 页面未就绪');
  const { send, close } = await connect(page.webSocketDebuggerUrl);
  await send('Runtime.enable');
  const evalJs = async (expr) => {
    const r = await send('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) {
      throw new Error(`页面异常：${r.exceptionDetails.exception?.description || r.exceptionDetails.text}`);
    }
    return r.result?.value;
  };

  let passed = 0;
  const ok = (name) => { passed++; console.log(`PASS ${name}`); };

  assert.ok(await evalJs('!!(window.gpp && window.gpp.subscriptions && window.gpp.core)'), 'preload 未暴露订阅/内核 API');
  ok('preload API 可用');

  const ssLink = `ss://${Buffer.from('aes-256-gcm:test-password').toString('base64')}@127.0.0.1:18388#本地SS`;
  const add = await evalJs(`window.gpp.subscriptions.add({ input: 'text', text: ${JSON.stringify(ssLink)}, name: '本地测试订阅', kind: 'v2ray', autoUpdate: false })`);
  assert.ok(add && add.ok, `订阅添加失败：${JSON.stringify(add)}`);
  assert.strictEqual(add.nodeCount, 1);
  assert.strictEqual(add.kind, 'v2ray');
  ok('添加 V2Ray 订阅（1 个节点）');

  const preview = await evalJs(`window.gpp.subscriptions.preview({ input: 'text', text: ${JSON.stringify(ssLink)}, kind: 'auto' })`);
  assert.ok(preview && preview.ok && preview.nodeCount === 1, `预览失败：${JSON.stringify(preview)}`);
  assert.ok(preview.protocols && preview.protocols.ss === 1);
  ok('订阅预览解析（不写入配置）');

  await sleep(1800);
  const snap = await evalJs(`(() => {
    const s = window.__gppDebug.state;
    return {
      core: s.core,
      activeId: s.config.activeUpstreamId,
      subs: s.config.subscriptions.map((x) => ({ id: x.id, name: x.name, nodeCount: x.nodeCount, kind: x.kind })),
      nodes: s.config.upstreams.filter((u) => u.source === 'subscription').map((u) => ({ id: u.id, name: u.name, protocol: u.protocol, server: u.server, port: u.serverPort })),
    };
  })()`);
  assert.ok(snap.subs.length === 1 && snap.subs[0].nodeCount === 1, `订阅状态异常：${JSON.stringify(snap.subs)}`);
  assert.ok(snap.nodes.length === 1 && snap.nodes[0].protocol === 'ss', `订阅节点异常：${JSON.stringify(snap.nodes)}`);
  assert.strictEqual(snap.core && snap.core.status, 'running', `内核未运行：${JSON.stringify(snap.core)}`);
  assert.ok(snap.core.ports && snap.core.ports.main > 0, '内核端口未分配');
  ok('内核自动启动并分配本机出口端口');

  const nodeId = snap.nodes[0].id;
  const activated = await evalJs(`window.gpp.upstream.activate(${JSON.stringify(nodeId)})`);
  assert.ok(activated && activated.ok, `激活订阅节点失败：${JSON.stringify(activated)}`);
  await sleep(600);
  const stateNow = await evalJs('window.__gppDebug.state.config.activeUpstreamId');
  assert.strictEqual(stateNow, nodeId);
  ok('激活订阅节点（写入 INI + 切换内核出口）');

  const ini = process.env.GPP_INI || path.join(__dirname, '..', 'native', 'bin', 'gpp_config.ini');
  const readIni = () => (fs.existsSync(ini) ? fs.readFileSync(ini, 'utf8') : '');
  if (fs.existsSync(ini)) {
    const text = readIni();
    assert.ok(/proxy=127\.0\.0\.1/.test(text), `INI 未指向本机内核：${text.slice(0, 120)}`);
    assert.ok(/proxy_type=socks5/.test(text), 'INI 未使用 socks5');
    assert.ok(/udp_proxy=1/.test(text), '订阅节点应支持 UDP 转发');
    assert.ok(/leak_guard=1/.test(text), 'INI 未开启严格防泄漏');
    ok('原生引擎 INI 指向内核 SOCKS5 出口（含 UDP + 防泄漏）');
  }

  const latency = await evalJs(`window.gpp.upstream.test(${JSON.stringify(nodeId)})`);
  assert.ok(latency && latency.ok, `延迟测试失败：${JSON.stringify(latency)}`);
  assert.ok(typeof latency.latency === 'number' && latency.latency >= 0);
  ok(`订阅节点延迟测试（${latency.latency}ms）`);

  const rendered = await evalJs(`(() => {
    window.__gppDebug.setPage('upstream');
    window.__gppDebug.renderUpstreams();
    return {
      cards: document.querySelectorAll('.upstream-card').length,
      chips: document.querySelectorAll('#upstream-filters .chip').length,
      active: document.querySelectorAll('.upstream-card.active').length,
    };
  })()`);
  assert.ok(rendered.cards >= 5, `上游卡片数量异常：${JSON.stringify(rendered)}`);
  assert.ok(rendered.chips >= 3, `筛选 chips 数量异常：${JSON.stringify(rendered)}`);
  assert.strictEqual(rendered.active, 1);
  ok('上游页渲染卡片与订阅筛选');

  const shot = await send('Page.captureScreenshot', { format: 'png' });
  const shotPath = path.join(__dirname, '..', 'screenshots', 'subscriptions.png');
  fs.writeFileSync(shotPath, Buffer.from(shot.data, 'base64'));
  console.log(`SHOT ${shotPath}`);

  const stopped = await evalJs('window.gpp.core.stop()');
  assert.ok(stopped && stopped.ok, `停止内核失败：${JSON.stringify(stopped)}`);
  ok('停止内核');

  // 严格防泄漏：内核不可用时出口必须被阻断（INI 指向 127.0.0.1:1）
  await sleep(2500);
  if (fs.existsSync(ini)) {
    const blockedIni = readIni();
    assert.ok(/^port=1$/m.test(blockedIni), `内核停止后 INI 未阻断：${blockedIni.slice(0, 200)}`);
    const cardState = await evalJs(`(() => {
      window.__gppDebug.renderUpstreams();
      const el = document.querySelector('.upstream-card.active .node-state');
      return el ? el.textContent.trim() : '';
    })()`);
    assert.ok(/已阻断|Blocked/.test(cardState), `上游卡片未显示阻断：${cardState}`);
    ok('内核不可用时 INI 指向黑洞端口且界面显示已阻断');
  }

  const restarted = await evalJs('window.gpp.core.restart()');
  assert.ok(restarted && restarted.ok, `内核重启失败：${JSON.stringify(restarted)}`);
  await sleep(2500);
  if (fs.existsSync(ini)) {
    const restored = readIni();
    assert.ok(!/^port=1$/m.test(restored), `内核恢复后 INI 仍被阻断：${restored.slice(0, 200)}`);
    ok('内核恢复后出口自动恢复');
  }

  close();
  console.log(`\n${passed} passed`);
})().catch((e) => { console.error(`FAIL ${e.message}`); process.exit(1); });
