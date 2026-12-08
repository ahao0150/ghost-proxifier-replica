'use strict';

// Clash / V2Ray 订阅解析与 mihomo 节点归一化。
// 纯 Node 模块，不依赖 electron，便于用 node 直接单测。
// 设计取舍：
//   - 只解析订阅里真正需要的字段（Clash 的 proxies、V2Ray 的分享链接），
//     不实现完整 YAML 规范；遇到不支持的写法跳过该节点并计入 errors，不影响其它节点。
//   - 解析结果不做对象展开合并，逐字段白名单复制，避免污染配置对象。

const crypto = require('crypto');

const MAX_NODES = 3000;
const MAX_NAME = 120;
const MAX_LINK = 8192;

// mihomo 能直接识别的代理类型；其它类型（juicity / wireguard 等）先跳过并提示。
const SUPPORTED_TYPES = new Set([
  'ss', 'ssr', 'vmess', 'vless', 'trojan', 'hysteria', 'hysteria2',
  'tuic', 'socks5', 'http', 'snell',
]);

// 常见 Shadowsocks cipher。白名单之外的 cipher 仍会保留，但可能让内核启动失败，
// mihomo 启动失败时会在配置层剔除（见 app/mihomo.js 的降级重试）。
const SS_CIPHERS = new Set([
  'aes-128-gcm', 'aes-192-gcm', 'aes-256-gcm',
  'chacha20-ietf-poly1305', 'chacha20-poly1305', 'xchacha20-ietf-poly1305',
  'aes-128-ctr', 'aes-192-ctr', 'aes-256-ctr',
  'aes-128-cfb', 'aes-192-cfb', 'aes-256-cfb',
  'rc4-md5', 'none',
  '2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm', '2022-blake3-chacha20-poly1305',
]);

function sha1(s) {
  return crypto.createHash('sha1').update(String(s)).digest('hex');
}

function cleanName(value, fallback = '节点') {
  let s = String(value == null ? '' : value)
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (!s) s = fallback;
  if (s.length > MAX_NAME) s = s.slice(0, MAX_NAME);
  return s;
}

function asPort(value) {
  const n = Number(value);
  if (!Number.isInteger(n) || n < 1 || n > 65535) return 0;
  return n;
}

function asBool(value, fallback = false) {
  if (value === undefined || value === null || value === '') return fallback;
  if (typeof value === 'boolean') return value;
  const s = String(value).trim().toLowerCase();
  if (['1', 'true', 'yes', 'on'].includes(s)) return true;
  if (['0', 'false', 'no', 'off'].includes(s)) return false;
  return fallback;
}

function asNumber(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
}

function uniqueName(name, used) {
  let s = cleanName(name);
  if (!used.has(s)) {
    used.add(s);
    return s;
  }
  for (let i = 2; i < 10000; i++) {
    const candidate = `${s} (${i})`;
    if (!used.has(candidate)) {
      used.add(candidate);
      return candidate;
    }
  }
  const fallback = `${s} ${used.size}`;
  used.add(fallback);
  return fallback;
}

/* ============================== 行内 YAML 标量 / flow ============================== */

function stripInlineComment(text) {
  let quote = '';
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (quote === '"' && ch === '\\') { i++; continue; }
      if (ch === quote) {
        if (quote === "'" && text[i + 1] === "'") { i++; continue; }
        quote = '';
      }
      continue;
    }
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    if (ch === '[' || ch === '{') depth++;
    else if (ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
    else if (ch === '#' && depth === 0 && (i === 0 || /\s/.test(text[i - 1]))) {
      return text.slice(0, i);
    }
  }
  return text;
}

function unquoteDouble(s) {
  const body = s.slice(1, -1);
  let out = '';
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (ch !== '\\') { out += ch; continue; }
    const n = body[i + 1];
    i++;
    switch (n) {
      case 'n': out += '\n'; break;
      case 't': out += '\t'; break;
      case 'r': out += '\r'; break;
      case '0': out += '\0'; break;
      case '"': out += '"'; break;
      case '\\': out += '\\'; break;
      case '/': out += '/'; break;
      case 'b': out += '\b'; break;
      case 'f': out += '\f'; break;
      case 'u': {
        const hex = body.slice(i + 1, i + 5);
        if (/^[0-9a-fA-F]{4}$/.test(hex)) { out += String.fromCharCode(parseInt(hex, 16)); i += 4; }
        else out += 'u';
        break;
      }
      case 'x': {
        const hex = body.slice(i + 1, i + 3);
        if (/^[0-9a-fA-F]{2}$/.test(hex)) { out += String.fromCharCode(parseInt(hex, 16)); i += 2; }
        else out += 'x';
        break;
      }
      default: out += n == null ? '' : n;
    }
  }
  return out;
}

function parseScalar(raw) {
  const s = String(raw == null ? '' : raw).trim();
  if (s === '') return '';
  if (s.startsWith('"')) {
    const end = findClosingQuote(s, 0, '"');
    if (end < 0) return s.slice(1);
    return unquoteDouble(s.slice(0, end + 1));
  }
  if (s.startsWith("'")) {
    const end = findClosingQuote(s, 0, "'");
    const body = end < 0 ? s.slice(1) : s.slice(1, end);
    return body.replace(/''/g, "'");
  }
  if (/^(true|True|TRUE|yes|Yes|on|On)$/.test(s)) return true;
  if (/^(false|False|FALSE|no|No|off|Off)$/.test(s)) return false;
  if (/^(null|Null|NULL|~)$/.test(s)) return null;
  if (/^-?\d+$/.test(s)) return Number(s);
  if (/^-?\d+\.\d+$/.test(s)) return Number(s);
  if (s.startsWith('*') || s.startsWith('&')) return s.slice(1);
  return s;
}

function findClosingQuote(s, start, quote) {
  for (let i = start + 1; i < s.length; i++) {
    if (quote === '"' && s[i] === '\\') { i++; continue; }
    if (s[i] === quote) {
      if (quote === "'" && s[i + 1] === "'") { i++; continue; }
      return i;
    }
  }
  return -1;
}

function parseFlow(text) {
  let pos = 0;
  const src = String(text);

  function ws() {
    while (pos < src.length && /\s/.test(src[pos])) pos++;
  }

  function value() {
    ws();
    if (src[pos] === '[') return list();
    if (src[pos] === '{') return map();
    if (src[pos] === '"') {
      const end = findClosingQuote(src, pos, '"');
      const s = end < 0 ? src.slice(pos + 1) : src.slice(pos + 1, end);
      pos = end < 0 ? src.length : end + 1;
      return unquoteDouble('"' + s + '"');
    }
    if (src[pos] === "'") {
      const end = findClosingQuote(src, pos, "'");
      const s = end < 0 ? src.slice(pos + 1) : src.slice(pos + 1, end);
      pos = end < 0 ? src.length : end + 1;
      return s.replace(/''/g, "'");
    }
    const start = pos;
    while (pos < src.length && !/[,\]}]/.test(src[pos])) pos++;
    return parseScalar(src.slice(start, pos));
  }

  function list() {
    const out = [];
    pos++; // [
    ws();
    if (src[pos] === ']') { pos++; return out; }
    while (pos < src.length) {
      out.push(value());
      ws();
      if (src[pos] === ',') { pos++; continue; }
      if (src[pos] === ']') { pos++; break; }
      break;
    }
    return out;
  }

  function map() {
    const out = {};
    pos++; // {
    ws();
    if (src[pos] === '}') { pos++; return out; }
    while (pos < src.length) {
      ws();
      let key;
      if (src[pos] === '"') {
        const end = findClosingQuote(src, pos, '"');
        key = end < 0 ? src.slice(pos + 1) : src.slice(pos + 1, end);
        pos = end < 0 ? src.length : end + 1;
      } else if (src[pos] === "'") {
        const end = findClosingQuote(src, pos, "'");
        key = end < 0 ? src.slice(pos + 1) : src.slice(pos + 1, end);
        pos = end < 0 ? src.length : end + 1;
      } else {
        const start = pos;
        while (pos < src.length && src[pos] !== ':' && !/[}\]\n]/.test(src[pos])) pos++;
        key = src.slice(start, pos).trim();
      }
      ws();
      if (src[pos] === ':') pos++;
      out[key] = value();
      ws();
      if (src[pos] === ',') { pos++; continue; }
      if (src[pos] === '}') { pos++; break; }
      break;
    }
    return out;
  }

  return value();
}

function parseValue(text) {
  const s = String(text == null ? '' : text).trim();
  if (s.startsWith('[') || s.startsWith('{')) return parseFlow(s);
  return parseScalar(s);
}

function splitKeyValue(text) {
  const s = String(text == null ? '' : text);
  let quote = '';
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (quote) {
      if (quote === '"' && ch === '\\') { i++; continue; }
      if (ch === quote) quote = '';
      continue;
    }
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    if (ch === ':' && (i + 1 >= s.length || /\s/.test(s[i + 1]))) {
      let key = s.slice(0, i).trim();
      if ((key.startsWith('"') && key.endsWith('"')) || (key.startsWith("'") && key.endsWith("'"))) key = parseScalar(key);
      return [String(key), s.slice(i + 1).trim()];
    }
  }
  return null;
}

/* ============================== 缩进 YAML（订阅子集） ============================== */

function tokenizeYaml(text) {
  const raw = String(text).replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n').split('\n');
  const lines = [];
  for (let n = 0; n < raw.length; n++) {
    const line = raw[n];
    if (!line.trim()) { lines.push({ lineNo: n + 1, blank: true, indent: 0, text: '', raw: line }); continue; }
    let indent = 0;
    while (indent < line.length && (line[indent] === ' ' || line[indent] === '\t')) {
      indent += line[indent] === '\t' ? 2 : 1;
    }
    let body = line.slice(indent);
    if (/^---(\s|$)/.test(body) || /^\.\.\.(\s|$)/.test(body)) continue;
    if (body.startsWith('#')) { lines.push({ lineNo: n + 1, comment: true, indent, text: '', raw: line }); continue; }
    const text = stripInlineComment(body).trimEnd();
    if (!text) { lines.push({ lineNo: n + 1, comment: true, indent, text: '', raw: line }); continue; }
    lines.push({ lineNo: n + 1, indent, text, raw: line });
  }
  return lines;
}

function skipTransparent(lines, i) {
  while (i < lines.length && (lines[i].blank || lines[i].comment)) i++;
  return i;
}

function isSeqLine(text) {
  return /^-(\s|$)/.test(text);
}

function looksLikeKeyValue(text) {
  const kv = splitKeyValue(text);
  return !!(kv && kv[0] !== '');
}

function parseYamlBlock(lines, i, minIndent) {
  i = skipTransparent(lines, i);
  if (i >= lines.length) return [null, i];
  if (lines[i].indent < minIndent) return [null, i];
  if (isSeqLine(lines[i].text)) return parseYamlSeq(lines, i, lines[i].indent);
  return parseYamlMap(lines, i, lines[i].indent);
}

function parseYamlSeq(lines, i, indent) {
  const out = [];
  while (i < lines.length) {
    i = skipTransparent(lines, i);
    if (i >= lines.length) break;
    const line = lines[i];
    if (line.indent !== indent || !isSeqLine(line.text)) break;
    const afterDash = line.text.slice(1);
    const spaces = (/^ */).exec(afterDash)[0].length;
    const rest = afterDash.trim();
    if (!rest) {
      const [v, ni] = parseYamlBlock(lines, i + 1, indent + 1);
      out.push(v);
      i = ni > i ? ni : i + 1;
      continue;
    }
    if (rest.startsWith('{') || rest.startsWith('[')) {
      out.push(parseValue(rest));
      i++;
      continue;
    }
    if (looksLikeKeyValue(rest)) {
      const virtualIndent = indent + 1 + spaces;
      const [v, ni] = parseYamlMap(lines, i + 1, virtualIndent, rest);
      out.push(v);
      i = ni;
      continue;
    }
    out.push(parseValue(rest));
    i++;
  }
  return [out, i];
}

function parseYamlMap(lines, i, indent, firstText = null) {
  const out = {};
  let pending = firstText;
  while (true) {
    let text;
    if (pending != null) {
      text = pending;
      pending = null;
    } else {
      const j = skipTransparent(lines, i);
      if (j >= lines.length) { i = j; break; }
      if (lines[j].indent !== indent) { i = j; break; }
      text = lines[j].text;
      i = j + 1;
    }
    const kv = splitKeyValue(text);
    if (!kv) {
      // 无法识别的行：跳过，保留已解析部分
      continue;
    }
    const [key, rest] = kv;
    if (key === '<<') continue;
    if (rest === '') {
      const j = skipTransparent(lines, i);
      if (j < lines.length && lines[j].indent > indent) {
        const [v, ni] = parseYamlBlock(lines, j, indent + 1);
        out[key] = v;
        i = ni > i ? ni : i + 1;
      } else {
        out[key] = null;
      }
      continue;
    }
    if (rest === '|' || rest === '>' || rest === '|-' || rest === '>-' || rest === '|+' || rest === '>+') {
      // 块标量：按缩进收集原始行
      const collected = [];
      let j = i;
      while (j < lines.length) {
        const ln = lines[j];
        if (ln.blank) { collected.push(''); j++; continue; }
        if (ln.indent <= indent) break;
        collected.push(ln.text);
        j++;
      }
      out[key] = collected.join(rest.startsWith('|') ? '\n' : ' ').trim();
      i = j;
      continue;
    }
    out[key] = parseValue(rest);
  }
  return [out, i];
}

function parseYamlDocument(text) {
  const lines = tokenizeYaml(text);
  const i = skipTransparent(lines, 0);
  if (i >= lines.length) return null;
  if (isSeqLine(lines[i].text)) {
    const [arr] = parseYamlSeq(lines, i, lines[i].indent);
    return arr;
  }
  const [obj] = parseYamlMap(lines, i, lines[i].indent);
  return obj;
}

/* ============================== Clash 订阅 ============================== */

function parseClashYaml(text) {
  const doc = parseYamlDocument(text);
  let proxies = null;
  if (Array.isArray(doc)) proxies = doc;
  else if (doc && Array.isArray(doc.proxies)) proxies = doc.proxies;
  else if (doc && doc.proxies && typeof doc.proxies === 'object') {
    // 兼容 proxies 被写成单对象（少见）
    proxies = [doc.proxies];
  }
  if (!proxies) {
    return { kind: 'clash', nodes: [], errors: [{ line: 0, reason: '未找到 proxies 列表（不是 Clash 订阅？）' }], stats: { total: 0 } };
  }
  return { kind: 'clash', nodes: proxies, errors: [], stats: { total: proxies.length } };
}

/* ============================== V2Ray 分享链接 ============================== */

function b64decodeLoose(s) {
  let t = String(s || '').trim().replace(/\s+/g, '');
  t = t.replace(/-/g, '+').replace(/_/g, '/');
  if (t.length % 4 === 2) t += '==';
  else if (t.length % 4 === 3) t += '=';
  else if (t.length % 4 === 1) t = t.slice(0, -1) + '=';
  try { return Buffer.from(t, 'base64').toString('utf8'); }
  catch { return ''; }
}

function looksLikeShareList(text) {
  return /(^|\n)\s*(vmess|vless|trojan|ss|ssr|hysteria2?|hy2|tuic|socks5?|http):\/\//i.test(text);
}

function decodeV2RayText(text) {
  const raw = String(text || '').trim();
  if (!raw) return { text: '', base64: false };
  if (looksLikeShareList(raw)) return { text: raw, base64: false };
  const decoded = b64decodeLoose(raw);
  if (decoded && looksLikeShareList(decoded)) return { text: decoded, base64: true };
  // 可能是逐行 base64 或混合内容，交给逐行解析
  return { text: decoded && decoded.trim() ? decoded : raw, base64: !!decoded };
}

function parseQuery(qs) {
  const out = {};
  if (!qs) return out;
  const params = new URLSearchParams(qs);
  for (const [k, v] of params.entries()) out[k.toLowerCase()] = v;
  return out;
}

function parseHostPort(s) {
  const text = String(s || '').trim();
  if (!text) return null;
  if (text.startsWith('[')) {
    const end = text.indexOf(']');
    if (end < 0) return null;
    const host = text.slice(1, end);
    const port = text.slice(end + 1).replace(/^:/, '');
    return { host, port: asPort(port) };
  }
  const idx = text.lastIndexOf(':');
  if (idx < 0) return { host: text, port: 0 };
  return { host: text.slice(0, idx), port: asPort(text.slice(idx + 1)) };
}

function safeDecodeUri(s) {
  try { return decodeURIComponent(s); }
  catch { return s; }
}

function splitHash(uri) {
  const idx = uri.indexOf('#');
  if (idx < 0) return { base: uri, name: '' };
  return { base: uri.slice(0, idx), name: safeDecodeUri(uri.slice(idx + 1)) };
}

function splitQuery(uri) {
  const idx = uri.indexOf('?');
  if (idx < 0) return { base: uri, query: {} };
  return { base: uri.slice(0, idx), query: parseQuery(uri.slice(idx + 1)) };
}

function tlsBridge(uriScheme, host, port, query, name) {
  const network = (query.type || query.network || 'tcp').toLowerCase();
  const security = (query.security || '').toLowerCase();
  const tls = security === 'tls' || security === 'reality' || query.tls === '1' || query.tls === 'true';
  const m = {
    type: uriScheme,
    name,
    server: host,
    port,
    udp: true,
    network,
  };
  if (tls) {
    m.tls = true;
    const sni = query.sni || query.peer || query.serverName || query.servername || query.host;
    if (sni) m.servername = sni;
    if (query.alpn) m.alpn = query.alpn.split(',').map((x) => x.trim()).filter(Boolean);
    if (query.fp) m['client-fingerprint'] = query.fp;
    if (security === 'reality') {
      m['reality-opts'] = {};
      if (query.pbk) m['reality-opts']['public-key'] = query.pbk;
      if (query.sid != null) m['reality-opts']['short-id'] = query.sid;
      if (!m['client-fingerprint']) m['client-fingerprint'] = 'chrome';
      m.tls = true;
    }
  }
  if (
    asBool(query.allowinsecure, false) || asBool(query.allow_insecure, false) ||
    asBool(query.insecure, false) || asBool(query['skip-cert-verify'], false)
  ) {
    m['skip-cert-verify'] = true;
  }
  if (network === 'ws') {
    m['ws-opts'] = { path: query.path || '/' };
    if (query.host) m['ws-opts'].headers = { Host: query.host };
    if (query['early-data-header-name']) m['ws-opts']['early-data-header-name'] = query['early-data-header-name'];
  } else if (network === 'grpc') {
    m['grpc-opts'] = { 'grpc-service-name': query.servicename || query.serviceName || query.path || '' };
  } else if (network === 'h2' || network === 'http') {
    m['h2-opts'] = { path: query.path || '/' };
    if (query.host) m['h2-opts'].host = query.host.split(',');
  } else if (network === 'httpupgrade') {
    m['ws-opts'] = { path: query.path || '/' };
    if (query.host) m['ws-opts'].headers = { Host: query.host };
  }
  return m;
}

function parseShareLink(uri) {
  let s = String(uri || '').trim();
  if (!s) return null;
  if (!/^[a-z0-9]+:\/\//i.test(s)) return null;
  const scheme = s.slice(0, s.indexOf('://')).toLowerCase();

  if (scheme === 'vmess') {
    const body = s.slice('vmess://'.length);
    const text = b64decodeLoose(body);
    let obj;
    try { obj = JSON.parse(text); }
    catch { return null; }
    if (!obj || typeof obj !== 'object') return null;
    const host = String(obj.add || obj.host || '').trim();
    const port = asPort(obj.port);
    const uuid = String(obj.id || '').trim();
    const name = cleanName(obj.ps || obj.remark || `${host}:${port}`, 'vmess');
    if (!host || !port || !uuid) return null;
    const network = String(obj.net || 'tcp').toLowerCase();
    const tls = String(obj.tls || '').toLowerCase() === 'tls';
    const m = {
      type: 'vmess', name, server: host, port, uuid,
      alterId: asNumber(obj.aid, 0) || 0,
      cipher: ['auto', 'aes-128-gcm', 'chacha20-poly1305', 'none'].includes(String(obj.scy || '').toLowerCase())
        ? String(obj.scy || '').toLowerCase() : 'auto',
      udp: true,
      network,
    };
    if (tls) {
      m.tls = true;
      const sni = obj.sni || obj.host || '';
      if (sni) m.servername = String(sni);
      if (asBool(obj.allowInsecure, false) || asBool(obj.skip_cert_verify, false)) m['skip-cert-verify'] = true;
      if (obj.alpn) m.alpn = String(obj.alpn).split(',').map((x) => x.trim()).filter(Boolean);
      if (obj.fp) m['client-fingerprint'] = String(obj.fp);
    }
    if (network === 'ws') {
      m['ws-opts'] = { path: obj.path || '/' };
      const wsHost = obj.host || obj.sni;
      if (wsHost) m['ws-opts'].headers = { Host: String(wsHost) };
      if (obj['early-data-header-name']) m['ws-opts']['early-data-header-name'] = String(obj['early-data-header-name']);
    } else if (network === 'grpc') {
      m['grpc-opts'] = { 'grpc-service-name': String(obj.path || '') };
    } else if (network === 'h2' || network === 'http') {
      m['h2-opts'] = { path: obj.path || '/' };
      if (obj.host) m['h2-opts'].host = [String(obj.host)];
    } else if (network === 'httpupgrade') {
      m['ws-opts'] = { path: obj.path || '/' };
      if (obj.host) m['ws-opts'].headers = { Host: String(obj.host) };
    }
    return m;
  }

  // 其它协议：标准 URL 结构 scheme://userinfo@host:port?query#name
  const { base: noHash, name: fragName } = splitHash(s);
  const { base, query } = splitQuery(noHash);
  const rest = base.slice(base.indexOf('://') + 3);
  const at = rest.lastIndexOf('@');
  const userinfo = at >= 0 ? rest.slice(0, at) : '';
  const hostPart = at >= 0 ? rest.slice(at + 1) : rest;
  const hp = parseHostPort(hostPart);
  if (!hp || !hp.host) return null;
  const name = cleanName(fragName || `${hp.host}:${hp.port}`, scheme);
  const host = hp.host;

  if (scheme === 'vless') {
    const uuid = safeDecodeUri(userinfo);
    if (!uuid || !hp.port) return null;
    const m = tlsBridge('vless', host, hp.port, query, name);
    m.uuid = uuid;
    if (query.flow) m.flow = query.flow;
    return m;
  }
  if (scheme === 'trojan') {
    const password = safeDecodeUri(userinfo);
    if (!password || !hp.port) return null;
    const m = tlsBridge('trojan', host, hp.port, query, name);
    m.password = password;
    m.tls = true; // trojan 必须 TLS
    if (query.sni && !m.servername) m.servername = query.sni;
    return m;
  }
  if (scheme === 'hysteria2' || scheme === 'hy2') {
    const password = safeDecodeUri(userinfo);
    if (!password || !hp.port) return null;
    const m = { type: 'hysteria2', name, server: host, port: hp.port, password, udp: true };
    const sni = query.sni || query.peer;
    if (sni) m.sni = sni;
    if (asBool(query.insecure, false) || asBool(query.allowinsecure, false)) m['skip-cert-verify'] = true;
    if (query.obfs) m.obfs = query.obfs;
    if (query['obfs-password']) m['obfs-password'] = query['obfs-password'];
    if (query.mport) m.ports = query.mport;
    if (query.up) m.up = query.up;
    if (query.down) m.down = query.down;
    if (query.alpn) m.alpn = query.alpn.split(',').map((x) => x.trim()).filter(Boolean);
    return m;
  }
  if (scheme === 'tuic') {
    const parts = userinfo.split(':');
    const uuid = safeDecodeUri(parts[0] || '');
    const password = safeDecodeUri(parts.slice(1).join(':') || '');
    if (!uuid || !hp.port) return null;
    const m = { type: 'tuic', name, server: host, port: hp.port, uuid, password, udp: true };
    const sni = query.sni || query.peer;
    if (sni) m.sni = sni;
    if (query.alpn) m.alpn = query.alpn.split(',').map((x) => x.trim()).filter(Boolean);
    if (query.congestion_control) m['congestion-controller'] = query.congestion_control;
    if (query.udp_relay_mode) m['udp-relay-mode'] = query.udp_relay_mode;
    if (asBool(query.allow_insecure, false) || asBool(query.insecure, false)) m['skip-cert-verify'] = true;
    return m;
  }
  if (scheme === 'socks5' || scheme === 'socks') {
    if (!hp.port) return null;
    const parts = userinfo.split(':');
    const m = { type: 'socks5', name, server: host, port: hp.port, udp: true };
    if (parts[0]) m.username = safeDecodeUri(parts[0]);
    if (parts.length > 1) m.password = safeDecodeUri(parts.slice(1).join(':'));
    return m;
  }
  if (scheme === 'http' || scheme === 'https') {
    if (!hp.port) return null;
    const parts = userinfo.split(':');
    const m = { type: 'http', name, server: host, port: hp.port, tls: scheme === 'https' };
    if (parts[0]) m.username = safeDecodeUri(parts[0]);
    if (parts.length > 1) m.password = safeDecodeUri(parts.slice(1).join(':'));
    if (asBool(query.allowinsecure, false)) m['skip-cert-verify'] = true;
    return m;
  }
  if (scheme === 'ss') {
    return parseSsLink(noHash, fragName, query);
  }
  if (scheme === 'ssr') {
    return parseSsrLink(base, fragName);
  }
  return null;
}

function parseSsLink(base, fragName, preQuery) {
  const rest = base.slice(base.indexOf('://') + 3);
  const qIdx = rest.indexOf('?');
  const inlineQuery = qIdx >= 0 ? parseQuery(rest.slice(qIdx + 1)) : {};
  const query = Object.assign({}, inlineQuery, preQuery || {});
  const core = qIdx >= 0 ? rest.slice(0, qIdx) : rest;
  let method = '';
  let password = '';
  let host = '';
  let port = 0;

  const at = core.lastIndexOf('@');
  if (at >= 0) {
    let userinfo = core.slice(0, at);
    const hostPart = core.slice(at + 1);
    if (!userinfo.includes(':')) userinfo = b64decodeLoose(userinfo);
    const sep = userinfo.indexOf(':');
    method = sep >= 0 ? userinfo.slice(0, sep) : userinfo;
    password = sep >= 0 ? userinfo.slice(sep + 1) : '';
    const hp = parseHostPort(hostPart);
    if (!hp) return null;
    host = hp.host;
    port = hp.port;
  } else {
    const decoded = b64decodeLoose(core);
    const m = /^([^:]+):(.*)@(.+):(\d+)$/.exec(decoded);
    if (!m) return null;
    method = m[1];
    password = m[2];
    host = m[3];
    port = asPort(m[4]);
  }

  method = String(method || '').trim().toLowerCase();
  if (!method || !password || !host || !port) return null;
  if (SS_CIPHERS.size && !SS_CIPHERS.has(method)) {
    // 未知 cipher 仍保留（mihomo 可能支持），但记录为普通字符串
  }
  const name = cleanName(fragName || `${host}:${port}`, 'ss');
  const node = {
    type: 'ss', name, server: host, port, cipher: method, password, udp: true,
  };
  if (query.plugin) {
    const plugin = safeDecodeUri(query.plugin);
    const [pluginName, ...optsRaw] = plugin.split(';');
    node.plugin = pluginName;
    const opts = {};
    for (const part of optsRaw) {
      const eq = part.indexOf('=');
      if (eq < 0) opts[part] = true;
      else opts[part.slice(0, eq)] = safeDecodeUri(part.slice(eq + 1));
    }
    if (Object.keys(opts).length) node['plugin-opts'] = opts;
  }
  return node;
}

function parseSsrLink(base, fragName) {
  const raw = b64decodeLoose(base.slice(base.indexOf('://') + 3));
  const qIdx = raw.indexOf('/?');
  const body = qIdx >= 0 ? raw.slice(0, qIdx) : raw;
  const qs = qIdx >= 0 ? parseQuery(raw.slice(qIdx + 2)) : {};
  const parts = body.split(':');
  if (parts.length < 6) return null;
  const host = parts[0];
  const port = asPort(parts[1]);
  const protocol = parts[2];
  const cipher = parts[3];
  const obfs = parts[4];
  const password = b64decodeLoose(parts.slice(5).join(':'));
  if (!host || !port || !protocol || !cipher || !password) return null;
  const name = cleanName(fragName || qs.remarks || `${host}:${port}`, 'ssr');
  const node = {
    type: 'ssr', name, server: host, port, cipher, password,
    protocol, obfs, udp: true,
  };
  if (qs.protoparam) node['protocol-param'] = b64decodeLoose(qs.protoparam);
  if (qs.obfsparam) node['obfs-param'] = b64decodeLoose(qs.obfsparam);
  return node;
}

/* ============================== 归一化 ============================== */

function requiredFields(type) {
  switch (type) {
    case 'vmess': return (m) => !!m.uuid;
    case 'vless': return (m) => !!m.uuid;
    case 'trojan': return (m) => !!m.password;
    case 'ss': return (m) => !!m.cipher && !!m.password;
    case 'ssr': return (m) => !!m.cipher && !!m.password;
    case 'hysteria2': return (m) => !!m.password;
    case 'hysteria': return (m) => !!m['auth-str'] || !!m['auth_str'];
    case 'tuic': return (m) => !!m.uuid || !!m.token;
    default: return () => true;
  }
}

function sanitizeProxy(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { error: '节点不是对象' };
  const type = String(raw.type || '').trim().toLowerCase();
  if (!type) return { error: '缺少 type' };
  if (!SUPPORTED_TYPES.has(type)) return { error: `暂不支持的协议 ${type}` };

  const name = cleanName(raw.name || raw.ps || raw.server || raw.server_port, '节点');
  const server = String(raw.server || raw.host || '').trim();
  const port = asPort(raw.port || raw.server_port);
  if (!server) return { error: `${name} 缺少 server` };
  if (!port) return { error: `${name} 端口无效` };

  // 白名单复制常见字段，避免把任意键带进配置。
  const copy = {};
  const fieldMap = {
    'type': 'type', 'name': 'name', 'server': 'server', 'port': 'port',
    'cipher': 'cipher', 'password': 'password', 'uuid': 'uuid', 'alterId': 'alterId', 'alterid': 'alterId',
    'udp': 'udp', 'tls': 'tls', 'servername': 'servername', 'sni': 'sni', 'skip-cert-verify': 'skip-cert-verify',
    'network': 'network', 'flow': 'flow', 'encryption': 'encryption',
    'ws-opts': 'ws-opts', 'grpc-opts': 'grpc-opts', 'h2-opts': 'h2-opts',
    'http-opts': 'http-opts', 'reality-opts': 'reality-opts',
    'plugin': 'plugin', 'plugin-opts': 'plugin-opts',
    'client-fingerprint': 'client-fingerprint', 'fingerprint': 'client-fingerprint',
    'alpn': 'alpn', 'obfs': 'obfs', 'obfs-password': 'obfs-password',
    'up': 'up', 'down': 'down', 'ports': 'ports', 'protocol': 'protocol',
    'protocol-param': 'protocol-param', 'obfs-param': 'obfs-param',
    'username': 'username', 'auth-str': 'auth-str', 'token': 'token',
    'congestion-controller': 'congestion-controller', 'udp-relay-mode': 'udp-relay-mode',
    'disable-sni': 'disable-sni', 'reduce-rtt': 'reduce-rtt',
  };
  for (const [k, v] of Object.entries(raw)) {
    if (v === undefined || v === null) continue;
    const target = fieldMap[k] || fieldMap[k.toLowerCase()];
    if (!target) continue;
    if (typeof v === 'string' && v.length > 4096) continue;
    if (target === 'alterId') copy.alterId = asNumber(v, 0) || 0;
    else if (target === 'port') copy.port = port;
    else if (target === 'udp') copy.udp = asBool(v, true);
    else if (target === 'tls') copy.tls = asBool(v, false);
    else copy[target] = v;
  }
  copy.type = type;
  copy.name = name;
  copy.server = server;
  copy.port = port;
  if (['vmess', 'vless', 'trojan', 'http'].includes(type) && copy.tls === undefined) copy.tls = false;
  if (['vmess', 'vless', 'trojan'].includes(type) && !copy.network) copy.network = 'tcp';
  if (type === 'vmess') {
    if (!['auto', 'aes-128-gcm', 'chacha20-poly1305', 'none'].includes(String(copy.cipher || '').toLowerCase())) {
      copy.cipher = 'auto';
    }
    if (copy.alterId === undefined) copy.alterId = 0;
  }

  const ok = requiredFields(type);
  if (ok && !ok(copy)) return { error: `${name} 缺少必要凭证` };
  return { proxy: copy };
}

function nodeKey(proxy) {
  const fp = [
    proxy.type, proxy.server, proxy.port,
    proxy.uuid || proxy.password || proxy.token || proxy['auth-str'] || '',
    proxy.network || '', proxy.tls ? 'tls' : '',
    proxy['ws-opts'] && proxy['ws-opts'].path ? String(proxy['ws-opts'].path) : '',
    proxy.servername || proxy.sni || '',
  ].join('|');
  return sha1(fp);
}

function normalizeNodes(rawNodes) {
  const errors = [];
  const nodes = [];
  const usedNames = new Set();
  const seenKeys = new Set();
  for (const raw of rawNodes) {
    if (nodes.length >= MAX_NODES) {
      errors.push({ reason: `节点数超过上限 ${MAX_NODES}，已截断` });
      break;
    }
    const result = sanitizeProxy(raw);
    if (result.error) {
      errors.push({ reason: result.error });
      continue;
    }
    const proxy = result.proxy;
    const key = nodeKey(proxy);
    if (seenKeys.has(key)) continue;
    seenKeys.add(key);
    proxy.name = uniqueName(proxy.name, usedNames);
    nodes.push({
      name: proxy.name,
      protocol: proxy.type,
      mihomo: proxy,
      link: typeof raw.__link === 'string' && raw.__link.length <= MAX_LINK ? raw.__link : '',
      key,
    });
  }
  return { nodes, errors };
}

/* ============================== 订阅入口 ============================== */

function detectKind(text) {
  const s = String(text || '').trim();
  if (!s) return 'unknown';
  if (looksLikeShareList(s)) return 'v2ray';
  const decoded = b64decodeLoose(s);
  if (decoded && looksLikeShareList(decoded)) return 'v2ray';
  // Clash 订阅一般包含面量 less 的 "proxies:" 或形如 "- {name: ...}"
  if (/\bproxies\s*:/i.test(s) || /^\s*-\s+(\{|name\s*:)/m.test(s) || /\bproxy-groups\s*:/i.test(s)) return 'clash';
  return 'unknown';
}

function parseSubscription(text, kind = 'auto') {
  const raw = String(text == null ? '' : text);
  const trimmed = raw.trim();
  if (!trimmed) {
    return { kind, nodes: [], errors: [{ reason: '订阅内容为空' }], stats: { total: 0 } };
  }
  if (trimmed.length > 32 * 1024 * 1024) {
    return { kind, nodes: [], errors: [{ reason: '订阅内容超过 32MB' }], stats: { total: 0 } };
  }
  const detected = kind === 'auto' ? detectKind(trimmed) : kind;
  if (detected === 'clash' || (detected === 'auto' && /proxies\s*:/i.test(trimmed))) {
    try {
      const parsed = parseClashYaml(trimmed);
      const normalized = normalizeNodes(parsed.nodes.map((n) => Object.assign({}, n, { __link: '' })));
      return {
        kind: 'clash',
        nodes: normalized.nodes,
        errors: normalized.errors.concat(parsed.errors || []),
        stats: { total: parsed.nodes.length, parsed: normalized.nodes.length },
      };
    } catch (e) {
      return { kind: 'clash', nodes: [], errors: [{ reason: `YAML 解析失败：${e.message}` }], stats: { total: 0 } };
    }
  }
  const decoded = decodeV2RayText(trimmed);
  const lines = decoded.text.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
  const rawNodes = [];
  const errors = [];
  for (const line of lines) {
    if (!line || line.startsWith('#')) continue;
    if (!/^[a-z0-9]+:\/\//i.test(line)) {
      if (line.length > 3) errors.push({ reason: `无法识别的链接：${line.slice(0, 60)}` });
      continue;
    }
    const node = parseShareLink(line);
    if (!node) {
      errors.push({ reason: `无法解析：${line.slice(0, 60)}` });
      continue;
    }
    node.__link = line;
    rawNodes.push(node);
  }
  const normalized = normalizeNodes(rawNodes);
  return {
    kind: 'v2ray',
    nodes: normalized.nodes,
    errors: errors.concat(normalized.errors),
    stats: { total: lines.length, parsed: normalized.nodes.length, base64: decoded.base64 },
  };
}

/* ============================== YAML 输出（mihomo 配置） ============================== */

function yamlQuoteString(s) {
  // JSON 字符串转义是 YAML 双引号标量的合法子集
  return JSON.stringify(String(s));
}

function yamlKey(key) {
  const s = String(key);
  if (/^[A-Za-z_][A-Za-z0-9_.-]*$/.test(s)) return s;
  return yamlQuoteString(s);
}

function toYaml(value, indent = 0) {
  const pad = '  '.repeat(indent);
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'number') return Number.isFinite(value) ? String(value) : '0';
  if (typeof value === 'string') return yamlQuoteString(value);
  if (Array.isArray(value)) {
    if (!value.length) return '[]';
    const lines = [];
    for (const item of value) {
      if (item && typeof item === 'object' && !Array.isArray(item)) {
        const body = toYaml(item, indent + 1);
        const parts = body.split('\n');
        const first = parts.shift().slice(pad.length + 2);
        lines.push(`${pad}- ${first}${parts.length ? '\n' + parts.join('\n') : ''}`);
      } else if (Array.isArray(item)) {
        const body = toYaml(item, indent + 1);
        const parts = body.split('\n');
        const first = parts.shift().trimStart();
        lines.push(`${pad}- ${first}${parts.length ? '\n' + parts.join('\n') : ''}`);
      } else {
        lines.push(`${pad}- ${toYaml(item, 0)}`);
      }
    }
    return lines.join('\n');
  }
  if (typeof value === 'object') {
    const keys = Object.keys(value);
    if (!keys.length) return '{}';
    const lines = [];
    for (const k of keys) {
      const v = value[k];
      if (v === undefined) continue;
      if (v && typeof v === 'object') {
        if (Array.isArray(v) && !v.length) lines.push(`${pad}${yamlKey(k)}: []`);
        else if (!Array.isArray(v) && !Object.keys(v).length) lines.push(`${pad}${yamlKey(k)}: {}`);
        else lines.push(`${pad}${yamlKey(k)}:\n${toYaml(v, indent + 1)}`);
      } else {
        lines.push(`${pad}${yamlKey(k)}: ${toYaml(v, 0)}`);
      }
    }
    return lines.join('\n');
  }
  return yamlQuoteString(String(value));
}

module.exports = {
  MAX_NODES,
  SUPPORTED_TYPES,
  SS_CIPHERS,
  parseSubscription,
  parseClashYaml,
  parseShareLink,
  decodeV2RayText,
  detectKind,
  normalizeNodes,
  sanitizeProxy,
  nodeKey,
  toYaml,
  cleanName,
  parseYamlDocument,
};
