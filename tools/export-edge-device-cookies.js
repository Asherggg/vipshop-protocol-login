#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const childProcess = require('child_process');

const DEVICE_COOKIE_ALLOW = new Set([
  'mars_pid', 'mars_cid', 'mars_sid', 'visit_id', '_jzqco', 'sfl_d', 'tfs_c', 'pg_session_no',
  'vip_tracker_source_from', 'vip_sec_fp_vvid', 'vip_sec_fp_smtoken', 'tfs_fp_token',
  'vip_sec_fp_wtk', 'tfs_fp_timestamp', 'smidV2', 'VIP_QR_FIRST', 'VipCI_te',
  'fdc_area_id', 'pc_fdc_area_id', 'pc_fdc_source_ip', 'vip_city_code',
  'vip_province', 'vip_wh', 'vip_ipver', 'vipshop_passport_src',
]);

const LOGIN_COOKIE_DENY = new Set([
  'PASSPORT_ACCESS_TOKEN', 'VipDegree', 'VipLID', 'VipRNAME', 'VipRUID', 'VipUID',
  'WXK_JSESSIONID', 'user_class', 'JSESSIONID', 'VipUINFO', 'VipRINFO',
]);

function isVipDomain(domain) {
  return String(domain || '').toLowerCase().includes('vip.com');
}

function isDeviceCookieName(name) {
  const s = String(name || '');
  return DEVICE_COOKIE_ALLOW.has(s) || s.startsWith('.thumbcache_');
}

function filterDeviceCookies(cookies) {
  const out = {};
  for (const c of cookies || []) {
    const name = String(c.name || '');
    const value = c.value == null ? '' : String(c.value);
    if (!isVipDomain(c.domain)) continue;
    if (!value) continue;
    if (LOGIN_COOKIE_DENY.has(name)) continue;
    if (!isDeviceCookieName(name)) continue;
    out[name] = value;
  }
  return out;
}

function parseArgs(argv) {
  const args = {
    out: path.join('captures', 'edge-device-cookies.json'),
    profile: 'Default',
    port: 9222,
    closeExistingEdge: false,
    keepEdge: false,
    noLaunch: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`missing value for ${a}`);
      return argv[++i];
    };
    if (a === '--out') args.out = next();
    else if (a === '--profile') args.profile = next();
    else if (a === '--port') args.port = Number(next());
    else if (a === '--close-existing-edge') args.closeExistingEdge = true;
    else if (a === '--keep-edge') args.keepEdge = true;
    else if (a === '--no-launch') args.noLaunch = true;
    else if (a === '--help' || a === '-h') args.help = true;
    else throw new Error(`unknown arg: ${a}`);
  }
  if (!Number.isInteger(args.port) || args.port <= 0) throw new Error('--port must be a positive integer');
  return args;
}

function usage() {
  return `Usage:
  node tools/export-edge-device-cookies.js --close-existing-edge --out captures/edge-device-cookies.json

Options:
  --out <path>              输出 JSON 文件，默认 captures/edge-device-cookies.json
  --profile <name>          Edge profile 名称，默认 Default
  --port <port>             临时 DevTools 端口，默认 9222
  --close-existing-edge     导出前关闭已有 Edge，确保同一 Profile 可开启 CDP
  --keep-edge               导出后不关闭由本脚本启动的 Edge
  --no-launch               不启动 Edge，只连接已存在的 CDP 端口

This tool exports device/fingerprint cookies only. It excludes login-session cookies such as PASSPORT_ACCESS_TOKEN and VipUID.
`;
}

function getEdgeExecutable() {
  const candidates = [
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
  ];
  for (const p of candidates) if (fs.existsSync(p)) return p;
  throw new Error('Microsoft Edge executable not found');
}

function closeEdgeProcesses() {
  if (process.platform !== 'win32') return;
  childProcess.spawnSync('taskkill.exe', ['/IM', 'msedge.exe', '/F', '/T'], { stdio: 'ignore', windowsHide: true });
}

function launchEdgeForCdp({ port, profile }) {
  const edge = getEdgeExecutable();
  const child = childProcess.spawn(edge, [
    `--remote-debugging-port=${port}`,
    `--profile-directory=${profile}`,
    '--no-first-run',
    '--no-default-browser-check',
    'about:blank',
  ], { detached: true, stdio: 'ignore', windowsHide: true });
  child.unref();
  return child.pid;
}

async function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

async function fetchJson(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`${url} returned ${res.status}`);
  return res.json();
}

async function waitForCdp(port, timeoutMs = 10000) {
  const start = Date.now();
  let lastError;
  while (Date.now() - start < timeoutMs) {
    try {
      return await fetchJson(`http://127.0.0.1:${port}/json/version`);
    } catch (err) {
      lastError = err;
      await sleep(300);
    }
  }
  throw new Error(`CDP port ${port} not ready: ${lastError && lastError.message || lastError}`);
}

function cdpCall(wsUrl, method, params = {}) {
  if (typeof WebSocket === 'undefined') {
    throw new Error('global WebSocket is not available. Use Node.js 22+ for this exporter.');
  }
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    const id = 1;
    const timer = setTimeout(() => {
      try { ws.close(); } catch {}
      reject(new Error(`CDP ${method} timeout`));
    }, 10000);
    ws.onopen = () => ws.send(JSON.stringify({ id, method, params }));
    ws.onerror = ev => {
      clearTimeout(timer);
      reject(ev.error || new Error('WebSocket error'));
    };
    ws.onmessage = ev => {
      const msg = JSON.parse(ev.data);
      if (msg.id !== id) return;
      clearTimeout(timer);
      ws.close();
      if (msg.error) reject(new Error(JSON.stringify(msg.error)));
      else resolve(msg.result || {});
    };
  });
}

async function getPageWebSocketUrl(port) {
  const pages = await fetchJson(`http://127.0.0.1:${port}/json`);
  const page = pages.find(p => p.type === 'page' && p.webSocketDebuggerUrl) || pages.find(p => p.webSocketDebuggerUrl);
  if (!page) throw new Error('No CDP page target found');
  return page.webSocketDebuggerUrl;
}

async function getAllCookiesFromCdp(port) {
  const wsUrl = await getPageWebSocketUrl(port);
  try {
    const result = await cdpCall(wsUrl, 'Network.getAllCookies');
    return result.cookies || [];
  } catch (err) {
    const result = await cdpCall(wsUrl, 'Storage.getCookies');
    return result.cookies || [];
  }
}

async function exportDeviceCookies(args) {
  if (process.platform !== 'win32') {
    throw new Error('This exporter is for Windows Edge. Use --cookie-file or --edge-cookies on other platforms.');
  }

  let launched = false;
  if (args.closeExistingEdge) {
    closeEdgeProcesses();
    await sleep(1500);
  }

  try {
    await waitForCdp(args.port, 1500);
  } catch (err) {
    if (args.noLaunch) throw err;
    launchEdgeForCdp(args);
    launched = true;
    await waitForCdp(args.port, 10000);
  }

  const allCookies = await getAllCookiesFromCdp(args.port);
  const deviceCookies = filterDeviceCookies(allCookies);
  fs.mkdirSync(path.dirname(path.resolve(args.out)), { recursive: true });
  fs.writeFileSync(args.out, JSON.stringify(deviceCookies, null, 2), 'utf8');

  return {
    count: Object.keys(deviceCookies).length,
    out: path.resolve(args.out),
    names: Object.keys(deviceCookies),
    launched,
  };
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    console.log(usage());
    return;
  }
  const result = await exportDeviceCookies(args);
  console.log(JSON.stringify(result, null, 2));
  if (result.launched && !args.keepEdge) closeEdgeProcesses();
}

if (require.main === module) {
  main().catch(err => {
    console.error('[ERROR]', err && err.stack || err);
    process.exit(1);
  });
}

module.exports = {
  DEVICE_COOKIE_ALLOW,
  LOGIN_COOKIE_DENY,
  filterDeviceCookies,
  parseArgs,
  exportDeviceCookies,
};
