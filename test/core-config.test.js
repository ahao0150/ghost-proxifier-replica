'use strict';

// 内核配置生成单测：node test/core-config.test.js
// 有 mihomo 内核时额外执行 `mihomo -t` 做语法校验。

const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const { execFileSync } = require('child_process');

const { buildCoreConfig, buildCoreConfigText, MAIN_GROUP } = require('../app/core-config');
const { parseYamlDocument } = require('../app/subscription');

const ROOT = path.join(__dirname, '..');
const CORE = path.join(ROOT, 'mihomo', 'mihomo.exe');

const nodes = [
  { mihomoName: 'HK-01', mihomo: { type: 'ss', name: 'HK-01', server: 'hk.example.com', port: 8388, cipher: 'aes-256-gcm', password: 'p#1', udp: true } },
  { mihomoName: 'US-VMess', mihomo: { type: 'vmess', name: 'US-VMess', server: 'us.example.com', port: 443, uuid: '11111111-2222-3333-4444-555555555555', alterId: 0, cipher: 'auto', tls: true, network: 'ws', 'ws-opts': { path: '/ws', headers: { Host: 'cdn.example.com' } }, udp: true } },
  { mihomoName: 'JP-Trojan', mihomo: { type: 'trojan', name: 'JP-Trojan', server: 'jp.example.com', port: 443, password: 'tpass', tls: true, sni: 'jp.example.com', udp: true } },
];
const ports = { main: 31234, control: 31236 };
const secret = 'test-secret-0123456789';

let passed = 0;
function ok(name, fn) {
  try {
    fn();
    passed++;
    console.log(`PASS ${name}`);
  } catch (e) {
    console.error(`FAIL ${name}\n  ${e && e.stack ? e.stack.split('\n').slice(0, 3).join('\n  ') : e}`);
    process.exitCode = 1;
  }
}

ok('配置结构：组、监听器、规则', () => {
  const cfg = buildCoreConfig({ nodes, ports, secret });
  assert.strictEqual(cfg['external-controller'], '127.0.0.1:31236');
  assert.strictEqual(cfg.secret, secret);
  assert.strictEqual(cfg.proxies.length, 3);
  assert.strictEqual(cfg.proxies[0].name, 'HK-01');
  assert.strictEqual(cfg.proxies[1]['ws-opts'].headers.Host, 'cdn.example.com');
  const groups = cfg['proxy-groups'];
  assert.strictEqual(groups.length, 1);
  assert.deepStrictEqual(groups[0].proxies, ['HK-01', 'US-VMess', 'JP-Trojan']);
  assert.strictEqual(groups[0].name, MAIN_GROUP);
  assert.deepStrictEqual(cfg.listeners.map((l) => l.port), [31234]);
  assert.deepStrictEqual(cfg.listeners.map((l) => l.proxy), [MAIN_GROUP]);
  assert.deepStrictEqual(cfg.rules, [`MATCH,${MAIN_GROUP}`]);
});

ok('无节点时组内补 DIRECT', () => {
  const cfg = buildCoreConfig({ nodes: [], ports, secret });
  assert.deepStrictEqual(cfg.proxies, []);
  assert.deepStrictEqual(cfg['proxy-groups'][0].proxies, ['DIRECT']);
});

ok('YAML 往返：解析回来结构一致', () => {
  const text = buildCoreConfigText({ nodes, ports, secret });
  // 生成的配置能被本项目的 YAML 解析器读回（校验缩进与转义）
  const parsed = parseYamlDocument(text);
  assert.strictEqual(parsed.proxies.length, 3);
  assert.strictEqual(parsed.proxies[2].password, 'tpass');
  assert.strictEqual(parsed.listeners[0].proxy, MAIN_GROUP);
  assert.strictEqual(parsed['proxy-groups'][0].proxies[1], 'US-VMess');
});

ok('名称含特殊字符时仍合法', () => {
  const weird = [{ mihomoName: '香港 "01" #节点', mihomo: { type: 'ss', server: 'a.example.com', port: 1, cipher: 'aes-256-gcm', password: 'x' } }];
  const text = buildCoreConfigText({ nodes: weird, ports, secret });
  const parsed = parseYamlDocument(text);
  assert.strictEqual(parsed.proxies[0].name, '香港 "01" #节点');
});

if (fs.existsSync(CORE)) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gpp-corecfg-'));
  const cfgPath = path.join(dir, 'config.yaml');
  fs.writeFileSync(cfgPath, buildCoreConfigText({ nodes, ports, secret }), 'utf8');
  try {
    const out = execFileSync(CORE, ['-t', '-d', dir, '-f', cfgPath], { encoding: 'utf8', timeout: 60000 });
    if (!/test is successful|configuration file .* test is successful/i.test(out)) {
      throw new Error(`内核返回：${out.split('\n').slice(-3).join(' ')}`);
    }
    passed++;
    console.log('PASS mihomo -t 校验通过');
  } catch (e) {
    console.error(`FAIL mihomo -t 校验失败：${(e.stdout || e.message || '').toString().split('\n').slice(-4).join(' ')}`);
    process.exitCode = 1;
  } finally {
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
  }
} else {
  console.log('SKIP mihomo -t（未找到 mihomo/mihomo.exe）');
}

console.log(`\n${passed} passed`);
