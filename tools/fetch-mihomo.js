'use strict';

// 开发辅助：从 GitHub Releases 下载 Windows amd64 的 mihomo 内核到 <root>/mihomo/mihomo.exe。
// 用法：node tools/fetch-mihomo.js [目标目录]
// 应用内的「下载内核」按钮走同一套逻辑（app/mihomo.js），此脚本仅用于本地开发/打包前准备。

const https = require('https');
const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const { execFileSync } = require('child_process');

const ROOT = path.join(__dirname, '..');
const OUT_DIR = process.argv[2] ? path.resolve(process.argv[2]) : path.join(ROOT, 'mihomo');

function get(url, redirects = 0) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { timeout: 30000, headers: { 'user-agent': 'ghost-proxifier-dev' } }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && redirects < 5) {
        res.resume();
        return get(new URL(res.headers.location, url).toString(), redirects + 1).then(resolve, reject);
      }
      if (res.statusCode !== 200) {
        res.resume();
        return reject(new Error(`HTTP ${res.statusCode} ${url}`));
      }
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve(Buffer.concat(chunks)));
      res.on('error', reject);
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
  });
}

(async () => {
  const meta = JSON.parse((await get('https://api.github.com/repos/MetaCubeX/mihomo/releases/latest')).toString('utf8'));
  const assets = (meta.assets || []).filter((a) => /^mihomo-windows-amd64.*\.zip$/i.test(a.name || ''));
  const preferred = assets.filter((a) => !/compatible|go\d+|-v[123]-/i.test(a.name));
  const asset = preferred[0] || assets[0];
  if (!asset) throw new Error('没有找到 Windows amd64 内核包');
  console.log(`release ${meta.tag_name} asset ${asset.name} (${(asset.size / 1048576).toFixed(1)} MB)`);
  const buf = await get(asset.browser_download_url);
  let verified = 'skipped';
  try {
    const sha = (await get(`${asset.browser_download_url}.sha256`)).toString('utf8');
    const expect = (sha.match(/[0-9a-f]{64}/i) || [])[0];
    if (expect) {
      const actual = crypto.createHash('sha256').update(buf).digest('hex');
      if (actual.toLowerCase() !== expect.toLowerCase()) throw new Error('sha256 mismatch');
      verified = actual;
    }
  } catch (e) {
    if (/mismatch/.test(e.message)) throw e;
  }
  const tmp = path.join(os.tmpdir(), `gpp-mihomo-${Date.now()}`);
  fs.mkdirSync(tmp, { recursive: true });
  const zip = path.join(tmp, 'mihomo.zip');
  fs.writeFileSync(zip, buf);
  execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command',
    `Expand-Archive -LiteralPath '${zip.replace(/'/g, "''")}' -DestinationPath '${tmp.replace(/'/g, "''")}\\out' -Force`]);
  const found = [];
  (function walk(dir) {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) walk(p);
      else if (/^mihomo.*\.exe$/i.test(e.name)) found.push(p);
    }
  })(path.join(tmp, 'out'));
  if (!found.length) throw new Error('压缩包里没有 mihomo.exe');
  fs.mkdirSync(OUT_DIR, { recursive: true });
  const target = path.join(OUT_DIR, 'mihomo.exe');
  fs.copyFileSync(found[0], target);
  const ver = execFileSync(target, ['-v'], { encoding: 'utf8' }).trim();
  console.log(`installed ${target}`);
  console.log(`verified sha256: ${verified}`);
  console.log(ver.split('\n')[0]);
})();
