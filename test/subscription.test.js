'use strict';

// 订阅解析单测：node test/subscription.test.js
// 只依赖 app/subscription.js（纯 Node），不启动 Electron。

const fs = require('fs');
const path = require('path');
const assert = require('assert');

const sub = require('../app/subscription.js');

let passed = 0;
function ok(name, fn) {
  try {
    fn();
    passed++;
    console.log(`PASS ${name}`);
  } catch (e) {
    console.error(`FAIL ${name}`);
    console.error('  ' + (e && e.stack ? e.stack.split('\n').slice(0, 4).join('\n  ') : e));
    process.exitCode = 1;
  }
}

const clashText = fs.readFileSync(path.join(__dirname, 'fixtures', 'clash-sub.yaml'), 'utf8');
const v2rayLines = fs.readFileSync(path.join(__dirname, 'fixtures', 'v2ray-sub.txt'), 'utf8')
  .split(/\r?\n/).filter(Boolean);

ok('clash: 解析 5 个节点（重复的 ss 被去重为 4）', () => {
  const r = sub.parseSubscription(clashText, 'clash');
  assert.strictEqual(r.kind, 'clash');
  assert.strictEqual(r.nodes.length, 4, `实际节点数 ${r.nodes.length}: ${r.nodes.map((n) => n.name).join(', ')}`);
  const names = r.nodes.map((n) => n.name);
  assert.deepStrictEqual(names, ['香港 01', '香港 02', '日本 01', '美国 Reality']);
  assert.strictEqual(r.nodes[0].protocol, 'ss');
  assert.strictEqual(r.nodes[0].mihomo.password, 'pass#1');
  assert.strictEqual(r.nodes[1].mihomo['ws-opts'].path, '/ws');
  assert.strictEqual(r.nodes[1].mihomo['ws-opts'].headers.Host, 'cdn.example.com');
  assert.strictEqual(r.nodes[1].mihomo.alterId, 0);
  assert.strictEqual(r.nodes[3].mihomo['reality-opts']['public-key'], 'PUBKEY123');
  assert.strictEqual(r.nodes[3].mihomo['reality-opts']['short-id'], 'abcd');
});

ok('clash: flow 写法节点被正确解析', () => {
  const r = sub.parseSubscription(clashText, 'clash');
  const vmess = r.nodes.find((n) => n.protocol === 'vmess');
  assert.ok(vmess, '未解析出 vmess');
  assert.strictEqual(vmess.mihomo.tls, true);
  assert.strictEqual(vmess.mihomo.network, 'ws');
});

ok('clash: 重复节点去重', () => {
  const r = sub.parseSubscription(clashText, 'clash');
  const ss = r.nodes.filter((n) => n.protocol === 'ss');
  assert.strictEqual(ss.length, 1);
});

ok('v2ray: 整体 base64 自动识别', () => {
  const b64 = Buffer.from(v2rayLines.join('\n'), 'utf8').toString('base64');
  const r = sub.parseSubscription(b64, 'auto');
  assert.strictEqual(r.kind, 'v2ray');
  assert.strictEqual(r.nodes.length, 5, `实际 ${r.nodes.length} 个：${r.nodes.map((n) => n.name).join(', ')}`);
  const protocols = r.nodes.map((n) => n.protocol).sort();
  assert.deepStrictEqual(protocols, ['hysteria2', 'socks5', 'trojan', 'vless', 'vmess']);
  const trojan = r.nodes.find((n) => n.protocol === 'trojan');
  assert.strictEqual(trojan.mihomo.password, 'tpass');
  assert.strictEqual(trojan.mihomo['skip-cert-verify'], true);
  const hy = r.nodes.find((n) => n.protocol === 'hysteria2');
  assert.strictEqual(hy.mihomo.obfs, 'salamander');
  assert.strictEqual(hy.mihomo['obfs-password'], 'hm');
});

ok('v2ray: 明文链接列表', () => {
  const r = sub.parseSubscription(v2rayLines.join('\n'), 'v2ray');
  assert.strictEqual(r.nodes.length, 5);
  assert.ok(r.errors.some((e) => /not-a-valid-link/.test(e.reason)));
});

ok('vmess: JSON base64 解析', () => {
  const obj = {
    v: '2', ps: 'VMess 节点', add: 'vm.example.com', port: '443', id: '11111111-2222-3333-4444-555555555555',
    aid: '0', scy: 'auto', net: 'ws', type: 'none', host: 'vm.example.com', path: '/vm', tls: 'tls', sni: 'vm.example.com',
  };
  const link = 'vmess://' + Buffer.from(JSON.stringify(obj), 'utf8').toString('base64');
  const r = sub.parseSubscription(link, 'v2ray');
  assert.strictEqual(r.nodes.length, 1);
  const n = r.nodes[0];
  assert.strictEqual(n.protocol, 'vmess');
  assert.strictEqual(n.mihomo.uuid, obj.id);
  assert.strictEqual(n.mihomo.tls, true);
  assert.strictEqual(n.mihomo['ws-opts'].path, '/vm');
  assert.strictEqual(n.mihomo['ws-opts'].headers.Host, 'vm.example.com');
});

ok('ss: SIP002 与旧式链接', () => {
  const enc = Buffer.from('aes-256-gcm:pass', 'utf8').toString('base64');
  const sip = `ss://${enc}@ss.example.com:8388#SS`;
  const old = `ss://${Buffer.from('aes-256-gcm:pass@ss2.example.com:8388').toString('base64')}#SS2`;
  const r = sub.parseSubscription(`${sip}\n${old}`, 'v2ray');
  assert.strictEqual(r.nodes.length, 2);
  assert.strictEqual(r.nodes[0].mihomo.cipher, 'aes-256-gcm');
  assert.strictEqual(r.nodes[0].mihomo.password, 'pass');
  assert.strictEqual(r.nodes[1].mihomo.server, 'ss2.example.com');
});

ok('名称唯一化', () => {
  const lines = [
    `ss://${Buffer.from('aes-256-gcm:pass').toString('base64')}@a.example.com:1#dup`,
    `ss://${Buffer.from('aes-256-gcm:pass').toString('base64')}@b.example.com:2#dup`,
  ];
  const r = sub.parseSubscription(lines.join('\n'), 'v2ray');
  assert.strictEqual(r.nodes.length, 2);
  assert.notStrictEqual(r.nodes[0].name, r.nodes[1].name);
  assert.ok(r.nodes[1].name.startsWith('dup'));
});

ok('空数据与坏数据不抛异常', () => {
  const r1 = sub.parseSubscription('', 'auto');
  assert.strictEqual(r1.nodes.length, 0);
  assert.ok(r1.errors.length > 0);
  const r2 = sub.parseSubscription('<html>请先登录</html>', 'auto');
  assert.strictEqual(r2.nodes.length, 0);
  const r3 = sub.parseSubscription('proxies:\n  - [broken\n', 'clash');
  assert.strictEqual(r3.nodes.length, 0);
});

ok('toYaml: 数组/嵌套对象缩进正确', () => {
  const text = sub.toYaml({
    a: 1,
    b: 'x y',
    list: [{ name: 'n1', nested: { path: '/p' } }, { name: 'n2' }],
    arr: ['h2', 'http/1.1'],
    empty: [],
  });
  const parsed = sub.parseYamlDocument(text);
  assert.strictEqual(parsed.a, 1);
  assert.strictEqual(parsed.b, 'x y');
  assert.strictEqual(parsed.list.length, 2);
  assert.strictEqual(parsed.list[0].name, 'n1');
  assert.strictEqual(parsed.list[0].nested.path, '/p');
  assert.deepStrictEqual(parsed.arr, ['h2', 'http/1.1']);
  assert.deepStrictEqual(parsed.empty, []);
});

ok('toYaml: 字符串转义（引号/换行/中文）', () => {
  const text = sub.toYaml({ name: 'a"b\nc中文', path: '/x?y=1#z' });
  const parsed = sub.parseYamlDocument(text);
  assert.strictEqual(parsed.name, 'a"b\nc中文');
  assert.strictEqual(parsed.path, '/x?y=1#z');
});

ok('sanitizeProxy: 缺凭证/端口越界被拒', () => {
  assert.ok(sub.sanitizeProxy({ type: 'vmess', name: 'x', server: 'a', port: 443 }).error);
  assert.ok(sub.sanitizeProxy({ type: 'ss', name: 'x', server: 'a', port: 0, cipher: 'aes-256-gcm', password: 'p' }).error);
  assert.ok(sub.sanitizeProxy({ type: 'juicity', name: 'x', server: 'a', port: 443 }).error);
});

console.log(`\n${passed} passed`);
