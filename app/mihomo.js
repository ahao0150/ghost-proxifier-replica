'use strict';

// mihomo 内核子进程管理：定位 / 安装 / 配置生成 / 启动 / 停止 / 外部控制 API。
// 设计参考 app/subscription.js 的工厂模式；所有持久化状态都落在 cfg.core 上。
// mihomo 只监听 127.0.0.1，作为 Clash / V2Ray 订阅节点的本机协议转换出口。

const path = require('path');
const fs = require('fs');
const fsp = fs.promises;
const net = require('net');
const http = require('http');
const crypto = require('crypto');
const { execFile, spawn } = require('child_process');
const { promisify } = require('util');
const { once } = require('events');
const { buildCoreConfigText } = require('./core-config');

const execFileAsync = promisify(execFile);

const EXE_NAME = 'mihomo.exe';
const CORE_DIR_NAME = 'mihomo';
const PORT_BASE = 31000;
const PORT_SPAN = 900;
const READY_TIMEOUT = 15000;
const MAX_RESTARTS = 3;
const RESTART_WINDOW = 5 * 60 * 1000;

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

module.exports = function createMihomoController(deps) {
  const {
    app,
    ROOT,
    getConfig,
    saveConfig,
    log = () => {},
    fetchBuffer,
  } = deps;

  const state = {
    status: 'absent', // absent | stopped | starting | running | error
    path: '',
    version: '',
    pid: 0,
    ports: { main: 0, control: 0 },
    lastError: '',
    startedAt: 0,
    restarts: 0,
    nodeCount: 0,
  };

  let current = null;
  let starting = false;
  let stopping = false;
  let restartTimer = null;
  let restartTimes = [];
  let versionCache = '';

  function coreDir() {
    return path.join(app.getPath('userData'), CORE_DIR_NAME);
  }

  function configPath() {
    return path.join(coreDir(), 'config.yaml');
  }

  function cfgCore() {
    const cfg = getConfig();
    if (!cfg.core || typeof cfg.core !== 'object') cfg.core = {};
    if (!cfg.core.ports || typeof cfg.core.ports !== 'object') {
      cfg.core.ports = { main: 0, control: 0 };
    }
    if (!Array.isArray(cfg.core.nodes)) cfg.core.nodes = [];
    return cfg.core;
  }

  function locate() {
    const core = cfgCore();
    const candidates = [];
    if (core.path) candidates.push(String(core.path));
    candidates.push(path.join(coreDir(), EXE_NAME));
    if (app.isPackaged) candidates.push(path.join(process.resourcesPath, CORE_DIR_NAME, EXE_NAME));
    if (ROOT) candidates.push(path.join(ROOT, CORE_DIR_NAME, EXE_NAME));
    for (const p of candidates) {
      try {
        if (p && fs.statSync(p).isFile()) return p;
      } catch {}
    }
    return '';
  }

  async function readVersion(exe) {
    if (versionCache && state.path === exe) return versionCache;
    try {
      const r = await execFileAsync(exe, ['-v'], { timeout: 5000, windowsHide: true, encoding: 'utf8' });
      const out = `${r.stdout || ''}${r.stderr || ''}`;
      const m = /v?(\d+\.\d+\.\d+)/.exec(out);
      versionCache = m ? `v${m[1]}` : out.trim().split(/\r?\n/)[0].slice(0, 60);
    } catch (e) {
      const out = `${(e && e.stdout) || ''}${(e && e.stderr) || ''}`;
      const m = /v?(\d+\.\d+\.\d+)/.exec(out);
      versionCache = m ? `v${m[1]}` : '';
    }
    return versionCache;
  }

  function isPortFree(port) {
    return new Promise((resolve) => {
      const s = net.createServer();
      s.once('error', () => resolve(false));
      s.listen(port, '127.0.0.1', () => s.close(() => resolve(true)));
    });
  }

  async function pickPort(taken) {
    for (let i = 0; i < 60; i++) {
      const p = PORT_BASE + Math.floor(Math.random() * PORT_SPAN);
      if (taken.has(p)) continue;
      if (await isPortFree(p)) {
        taken.add(p);
        return p;
      }
    }
    return 0;
  }

  async function ensurePorts() {
    const core = cfgCore();
    const taken = new Set();
    for (const key of ['main', 'control']) {
      const cur = Number(core.ports[key]) || 0;
      if (cur && !taken.has(cur) && (await isPortFree(cur))) {
        taken.add(cur);
        continue;
      }
      const p = await pickPort(taken);
      if (!p) throw new Error('无法分配本机端口（31000-31899 全部被占用）');
      core.ports[key] = p;
    }
    state.ports = { main: core.ports.main, control: core.ports.control };
    saveConfig();
  }

  function secret() {
    const core = cfgCore();
    if (!core.secret || typeof core.secret !== 'string' || core.secret.length < 16) {
      core.secret = crypto.randomBytes(18).toString('hex');
      saveConfig();
    }
    return core.secret;
  }

  /* ---------------------------- 配置生成 ---------------------------- */

  function buildConfig(nodes) {
    const core = cfgCore();
    return buildCoreConfigText({ nodes, ports: core.ports, secret: secret() });
  }

  function writeConfig(nodes) {
    const text = buildConfig(nodes);
    fs.mkdirSync(coreDir(), { recursive: true });
    const target = configPath();
    const tmp = target + '.tmp';
    fs.writeFileSync(tmp, text, 'utf8');
    fs.renameSync(tmp, target);
    return text;
  }

  async function testConfig(exe) {
    try {
      const r = await execFileAsync(exe, ['-t', '-d', coreDir(), '-f', configPath()], {
        timeout: 25000, windowsHide: true, encoding: 'utf8',
      });
      return { ok: true, out: `${r.stdout || ''}${r.stderr || ''}` };
    } catch (e) {
      return { ok: false, out: `${(e && e.stdout) || ''}${(e && e.stderr) || ''}${e && e.message ? `\n${e.message}` : ''}` };
    }
  }

  function summarize(text, limit = 300) {
    const s = String(text || '').replace(/\s+/g, ' ').trim();
    return s.length > limit ? s.slice(0, limit) + '…' : s;
  }

  function extractUnsupported(text, nodes) {
    const bad = new Set();
    const out = String(text || '');
    for (const n of nodes) {
      if (n.mihomoName && out.includes(n.mihomoName)) bad.add(n.mihomoName);
    }
    const re = /prox(?:y|ies)\s*\[(\d+)\]/gi;
    let m;
    while ((m = re.exec(out))) {
      const idx = Number(m[1]);
      if (nodes[idx] && nodes[idx].mihomoName) bad.add(nodes[idx].mihomoName);
    }
    return bad;
  }

  /* ---------------------------- 外部控制 API ---------------------------- */

  function apiRaw(method, apiPath, body, timeout = 4000) {
    return new Promise((resolve) => {
      const core = cfgCore();
      const port = state.ports.control || Number(core.ports.control) || 0;
      const key = core.secret || '';
      if (!port) return resolve({ ok: false, status: 0, error: '内核控制端口未分配' });
      const data = body == null ? null : Buffer.from(JSON.stringify(body));
      const headers = {};
      if (key) headers.Authorization = `Bearer ${key}`;
      if (data) {
        headers['Content-Type'] = 'application/json';
        headers['Content-Length'] = data.length;
      }
      const req = http.request({ host: '127.0.0.1', port, path: apiPath, method, timeout, headers }, (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try { json = text ? JSON.parse(text) : null; } catch {}
          resolve({
            ok: res.statusCode >= 200 && res.statusCode < 300,
            status: res.statusCode,
            text,
            data: json,
          });
        });
      });
      req.on('timeout', () => req.destroy(new Error('控制接口超时')));
      req.on('error', (e) => resolve({ ok: false, status: 0, error: e.message }));
      if (data) req.write(data);
      req.end();
    });
  }

  async function select(group, name) {
    const r = await apiRaw('PUT', `/proxies/${encodeURIComponent(group)}`, { name });
    if (!r.ok) {
      const msg = (r.data && r.data.message) || r.error || `HTTP ${r.status}`;
      throw new Error(`切换内核节点失败：${msg}`);
    }
    return true;
  }

  async function groupInfo(group) {
    const r = await apiRaw('GET', `/proxies/${encodeURIComponent(group)}`);
    if (!r.ok || !r.data) return { all: [], now: '' };
    return { all: Array.isArray(r.data.all) ? r.data.all : [], now: r.data.now || '' };
  }

  async function delay(name, timeout = 6000) {
    const testUrl = 'http://www.gstatic.com/generate_204';
    const p = `/proxies/${encodeURIComponent(name)}/delay?timeout=${timeout}&url=${encodeURIComponent(testUrl)}`;
    const r = await apiRaw('GET', p, null, timeout + 2000);
    if (r.ok && r.data && typeof r.data.delay === 'number') return r.data.delay;
    const msg = (r.data && r.data.message) || r.error || `HTTP ${r.status}`;
    throw new Error(msg);
  }

  async function waitReady(timeout = READY_TIMEOUT) {
    const started = Date.now();
    while (Date.now() - started < timeout) {
      if (!current || current.exitCode !== null) {
        throw new Error(`内核进程已退出${state.lastError ? `：${state.lastError}` : ''}`);
      }
      const r = await apiRaw('GET', '/version', null, 1200);
      if (r.ok) return true;
      await sleep(250);
    }
    throw new Error('等待内核就绪超时');
  }

  /* ---------------------------- 生命周期 ---------------------------- */

  function activeSubscriptionNodes() {
    const core = cfgCore();
    return core.nodes.filter((n) => n && n.mihomoName && n.mihomo && typeof n.mihomo === 'object');
  }

  async function syncSelections() {
    const cfg = getConfig();
    const nodes = activeSubscriptionNodes();
    if (!nodes.length) return;
    const active = (cfg.upstreams || []).find((u) => u.id === cfg.activeUpstreamId);
    const apply = async (group, want) => {
      const info = await groupInfo(group);
      if (!info.all.length) return;
      const target = want && info.all.includes(want) ? want : info.all.find((x) => x !== 'DIRECT') || info.all[0];
      if (!target || target === info.now) return;
      try { await select(group, target); } catch (e) { log(`[mihomo] ${group} 选择 ${target} 失败：${e.message}`); }
    };
    await apply('GHOST', active && active.source === 'subscription' ? active.mihomoName : '');
  }

  function pipeLog(chunk) {
    const text = String(chunk || '');
    for (const line of text.split(/\r?\n/)) {
      const s = line.trim();
      if (!s) continue;
      log(`[mihomo] ${s}`);
    }
  }

  function scheduleRestart(reason) {
    if (restartTimer) return;
    const cfg = getConfig();
    if (cfg.core && cfg.core.autoRestart === false) {
      state.status = 'error';
      state.lastError = `内核异常退出，自动重启已关闭：${reason || ''}`;
      log(`[mihomo] ${state.lastError}`);
      return;
    }
    const now = Date.now();
    restartTimes = restartTimes.filter((t) => now - t < RESTART_WINDOW);
    if (restartTimes.length >= MAX_RESTARTS) {
      state.status = 'error';
      state.lastError = `内核连续崩溃 ${MAX_RESTARTS} 次，已停止自动重启：${reason || ''}`;
      log(`[mihomo] ${state.lastError}`);
      return;
    }
    restartTimes.push(now);
    state.restarts = restartTimes.length;
    restartTimer = setTimeout(async () => {
      restartTimer = null;
      if (stopping) return;
      if (!activeSubscriptionNodes().length) return;
      log('[mihomo] 内核异常退出，5 秒后重启');
      const r = await start({ force: true }).catch((e) => ({ ok: false, message: e.message }));
      if (!r || !r.ok) log(`[mihomo] 重启失败：${(r && (r.message || r.code)) || '未知错误'}`);
    }, 5000);
  }

  function onExit(code, signal) {
    if (current && current.exitCode === null) return;
    const pid = state.pid;
    state.pid = 0;
    current = null;
    if (stopping) {
      state.status = state.status === 'running' ? 'stopped' : state.status;
      return;
    }
    state.status = 'error';
    state.lastError = `内核进程退出（code=${code}${signal ? `, signal=${signal}` : ''}）`;
    log(`[mihomo] ${state.lastError} pid=${pid}`);
    scheduleRestart(state.lastError);
  }

  async function killTree(pid) {
    if (!pid) return;
    try {
      const p = spawn('taskkill', ['/PID', String(pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' });
      await Promise.race([once(p, 'exit'), sleep(3000)]);
    } catch {
      try { process.kill(pid); } catch {}
    }
  }

  async function stop(opts = {}) {
    stopping = true;
    if (restartTimer) { clearTimeout(restartTimer); restartTimer = null; }
    const child = current;
    current = null;
    if (child && child.exitCode === null) {
      try { child.kill(); } catch {}
      await Promise.race([once(child, 'exit').catch(() => {}), sleep(1500)]);
      if (child.exitCode === null) await killTree(child.pid);
    }
    state.pid = 0;
    state.status = opts.quiet ? state.status : 'stopped';
    stopping = false;
    return { ok: true };
  }

  async function start(opts = {}) {
    if (starting) return { ok: false, code: 'E_BUSY', message: '内核正在启动' };
    if (state.status === 'running' && !opts.force) {
      return { ok: true, already: true, status: getStatus() };
    }
    starting = true;
    try {
      const nodes = activeSubscriptionNodes();
      state.nodeCount = nodes.length;
      if (!nodes.length) {
        state.status = 'stopped';
        return { ok: false, code: 'E_NO_NODES', message: '还没有可用的订阅节点' };
      }
      const exe = locate();
      if (!exe) {
        state.status = 'absent';
        return { ok: false, code: 'E_NO_CORE', message: '未安装 mihomo 内核（设置 → 内核 中导入或下载）' };
      }
      state.path = exe;
      state.version = await readVersion(exe);
      await stop({ quiet: true });
      await ensurePorts();
      secret();
      let list = nodes.slice();
      let lastOut = '';
      for (let attempt = 0; attempt < 3; attempt++) {
        writeConfig(list);
        const t = await testConfig(exe);
        lastOut = t.out;
        if (t.ok) break;
        const bad = extractUnsupported(t.out, list);
        if (!bad.size || attempt === 2) {
          throw new Error(`内核配置校验失败：${summarize(t.out)}`);
        }
        list = list.filter((n) => !bad.has(n.mihomoName));
        log(`[mihomo] 配置校验跳过 ${bad.size} 个内核不支持的节点：${[...bad].join('、')}`);
        if (!list.length) throw new Error('所有订阅节点都不受内核支持');
      }
      state.status = 'starting';
      const child = spawn(exe, ['-d', coreDir(), '-f', configPath()], {
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      current = child;
      state.pid = child.pid || 0;
      child.stdout.on('data', pipeLog);
      child.stderr.on('data', pipeLog);
      child.on('exit', (code, signal) => onExit(code, signal));
      child.on('error', (e) => {
        state.lastError = `无法启动内核：${e.message}`;
        log(`[mihomo] ${state.lastError}`);
      });
      await waitReady(READY_TIMEOUT);
      state.status = 'running';
      state.startedAt = Date.now();
      state.lastError = '';
      // 校验通过但实际有节点不被支持的兜底：剔除后重启一次
      await syncSelections();
      log(`[mihomo] 内核已启动 ${state.version || ''}，${list.length} 个订阅节点，出口 127.0.0.1:${state.ports.main}`);
      return { ok: true, status: getStatus() };
    } catch (e) {
      state.status = 'error';
      state.lastError = e.message;
      log(`[mihomo] 启动失败：${e.message}`);
      await stop({ quiet: true });
      state.status = 'error';
      return { ok: false, code: 'E_START', message: e.message };
    } finally {
      starting = false;
    }
  }

  async function restart() {
    await stop({ quiet: true });
    return start({ force: true });
  }

  async function ensureReady() {
    if (state.status === 'running') return { ok: true, status: getStatus() };
    return start();
  }

  async function testNode(node) {
    if (!node || !node.mihomoName) return { ok: false, error: '节点无效' };
    const ready = await ensureReady();
    if (!ready.ok) return { ok: false, error: ready.message || '内核未就绪' };
    try {
      const ms = await delay(node.mihomoName);
      return { ok: true, latency: ms, at: Date.now() };
    } catch (e) {
      return { ok: false, error: e.message, at: Date.now() };
    }
  }

  async function rebuild(opts = {}) {
    const wasRunning = state.status === 'running';
    if (restartTimer) { clearTimeout(restartTimer); restartTimer = null; }
    await stop({ quiet: true });
    const nodes = activeSubscriptionNodes();
    state.nodeCount = nodes.length;
    if (!nodes.length) {
      state.status = 'stopped';
      return { ok: true, running: false, nodes: 0 };
    }
    if (wasRunning || opts.start) {
      const r = await start({ force: true });
      return { ok: r.ok, running: state.status === 'running', nodes: nodes.length, message: r.message || '' };
    }
    return { ok: true, running: false, nodes: nodes.length };
  }

  /* ---------------------------- 安装与下载 ---------------------------- */

  async function installFromFile(filePath) {
    const src = String(filePath || '').trim();
    if (!src) return { ok: false, code: 'E_NO_FILE', message: '未选择文件' };
    try {
      if (!fs.statSync(src).isFile()) return { ok: false, code: 'E_NO_FILE', message: '文件不存在' };
    } catch {
      return { ok: false, code: 'E_NO_FILE', message: '文件不存在' };
    }
    const ver = await readVersion(src);
    if (!ver) return { ok: false, code: 'E_BAD_CORE', message: '该文件不是可用的 mihomo 内核（mihomo -v 执行失败）' };
    await stop({ quiet: true });
    const target = path.join(coreDir(), EXE_NAME);
    fs.mkdirSync(coreDir(), { recursive: true });
    try {
      fs.copyFileSync(src, target);
    } catch (e) {
      return { ok: false, code: 'E_COPY', message: `复制内核失败：${e.message}` };
    }
    versionCache = '';
    const core = cfgCore();
    core.path = target;
    saveConfig();
    state.path = target;
    state.version = await readVersion(target);
    state.status = 'stopped';
    log(`[mihomo] 已导入内核 ${state.version} → ${target}`);
    return { ok: true, path: target, version: state.version };
  }

  function pickReleaseAsset(assets) {
    const list = (assets || []).filter((a) => /^mihomo-windows-amd64.*\.zip$/i.test(a.name || ''));
    if (!list.length) return null;
    // 优先通用 amd64 构建，避开 -v1/-v2/-v3（GOAMD64 变体）、compatible 与 go120 变体
    const preferred = list.filter((a) => !/compatible|go\d+|-v[123]-/i.test(a.name));
    return (preferred[0] || list[0]);
  }

  async function download() {
    if (typeof fetchBuffer !== 'function') {
      return { ok: false, code: 'E_UNSUPPORTED', message: '当前版本不支持内置下载，请手动导入 mihomo.exe' };
    }
    try {
      log('[mihomo] 正在查询最新内核版本…');
      const raw = await fetchBuffer('https://api.github.com/repos/MetaCubeX/mihomo/releases/latest', 4 * 1024 * 1024);
      const meta = JSON.parse(raw.toString('utf8'));
      const asset = pickReleaseAsset(meta.assets);
      if (!asset) return { ok: false, code: 'E_NO_ASSET', message: '该版本没有 Windows amd64 内核包' };
      const tag = String(meta.tag_name || '').replace(/^v/, '');
      if (!tag) return { ok: false, code: 'E_NO_TAG', message: '无法读取内核版本号' };
      const tmpDir = path.join(app.getPath('temp'), `gpp-mihomo-${Date.now()}`);
      fs.mkdirSync(tmpDir, { recursive: true });
      const zipPath = path.join(tmpDir, 'mihomo.zip');
      log(`[mihomo] 正在下载 ${tag}（${Math.round((asset.size || 0) / 1048576)} MB）…`);
      const buf = await fetchBuffer(asset.browser_download_url, 96 * 1024 * 1024);
      fs.writeFileSync(zipPath, buf);
      // 有 sha256 校验文件就校验，没有则跳过（GitHub Release 不强制提供）
      try {
        const shaBuf = await fetchBuffer(`${asset.browser_download_url}.sha256`, 4096);
        const expect = (shaBuf.toString('utf8').match(/[0-9a-f]{64}/i) || [])[0];
        if (expect) {
          const actual = crypto.createHash('sha256').update(buf).digest('hex');
          if (actual.toLowerCase() !== expect.toLowerCase()) {
            fs.rmSync(tmpDir, { recursive: true, force: true });
            return { ok: false, code: 'E_HASH', message: '内核哈希校验失败，已放弃安装' };
          }
        }
      } catch {}
      const outDir = path.join(tmpDir, 'out');
      fs.mkdirSync(outDir, { recursive: true });
      const ps = `Expand-Archive -LiteralPath '${zipPath.replace(/'/g, "''")}' -DestinationPath '${outDir.replace(/'/g, "''")}' -Force`;
      await execFileAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], {
        windowsHide: true, timeout: 120000,
      });
      const exe = findExe(outDir);
      if (!exe) {
        fs.rmSync(tmpDir, { recursive: true, force: true });
        return { ok: false, code: 'E_NO_EXE', message: '压缩包内没有 mihomo.exe' };
      }
      const ver = await readVersion(exe);
      if (!ver) {
        fs.rmSync(tmpDir, { recursive: true, force: true });
        return { ok: false, code: 'E_BAD_CORE', message: '下载的内核无法运行' };
      }
      const r = await installFromFile(exe);
      try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
      if (!r.ok) return r;
      log(`[mihomo] 内核 ${ver} 已安装`);
      return { ok: true, version: ver, path: r.path };
    } catch (e) {
      return { ok: false, code: 'E_DOWNLOAD', message: `下载内核失败：${e.message}（可在设置中手动导入 mihomo.exe）` };
    }
  }

  function findExe(dir) {
    const stack = [dir];
    while (stack.length) {
      const cur = stack.pop();
      let entries = [];
      try { entries = fs.readdirSync(cur, { withFileTypes: true }); } catch { continue; }
      for (const e of entries) {
        const p = path.join(cur, e.name);
        if (e.isDirectory()) stack.push(p);
        else if (e.isFile() && /^mihomo.*\.exe$/i.test(e.name)) return p;
      }
    }
    return '';
  }

  function getPort(scope) {
    const core = cfgCore();
    return Number((core.ports && core.ports[scope]) || 0);
  }

  function getStatus() {
    const core = cfgCore();
    return {
      status: state.status,
      path: state.path || locate(),
      version: state.version || versionCache,
      pid: state.pid,
      ports: { ...core.ports, ...state.ports },
      lastError: state.lastError,
      startedAt: state.startedAt,
      restarts: state.restarts,
      nodeCount: activeSubscriptionNodes().length,
      configPath: configPath(),
    };
  }

  function openDir() {
    fs.mkdirSync(coreDir(), { recursive: true });
    return coreDir();
  }

  return {
    coreDir,
    configPath,
    locate,
    getStatus,
    status: getStatus,
    start,
    stop,
    restart,
    ensureReady,
    rebuild,
    select,
    delay,
    testNode,
    syncSelections,
    installFromFile,
    download,
    getPort,
    isRunning: () => state.status === 'running',
    buildConfigText: (nodes) => buildConfig(nodes || activeSubscriptionNodes()),
    getNodes: () => activeSubscriptionNodes(),
    _state: state,
  };
};

module.exports.EXE_NAME = EXE_NAME;
module.exports.CORE_DIR_NAME = CORE_DIR_NAME;
