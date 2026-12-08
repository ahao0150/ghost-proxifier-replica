'use strict';

// 生成 mihomo 配置（纯函数，便于单测）。mihomo.js 负责进程与文件，这里只拼配置对象。

const subscription = require('./subscription');

const MAIN_GROUP = 'GHOST';

function buildCoreConfig({ nodes, ports, secret }) {
  const names = (nodes || []).map((n) => n.mihomoName);
  const group = (name) => ({
    name,
    type: 'select',
    proxies: names.length ? names.slice() : ['DIRECT'],
  });
  const p = ports || {};
  return {
    mode: 'rule',
    'log-level': 'warning',
    ipv6: false,
    'unified-delay': true,
    'external-controller': `127.0.0.1:${Number(p.control) || 0}`,
    secret: String(secret || ''),
    profile: { 'store-selected': true },
    proxies: (nodes || []).map((n) => Object.assign({}, n.mihomo, { name: n.mihomoName })),
    'proxy-groups': [group(MAIN_GROUP)],
    rules: [`MATCH,${MAIN_GROUP}`],
    listeners: [
      {
        name: 'ghost-main',
        type: 'mixed',
        listen: '127.0.0.1',
        port: Number(p.main) || 0,
        proxy: MAIN_GROUP,
        udp: true,
      },
    ],
  };
}

function buildCoreConfigText(opts) {
  return subscription.toYaml(buildCoreConfig(opts)) + '\n';
}

module.exports = {
  MAIN_GROUP,
  buildCoreConfig,
  buildCoreConfigText,
};
