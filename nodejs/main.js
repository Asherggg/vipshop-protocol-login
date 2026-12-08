#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');
const os = require('os');
const childProcess = require('child_process');
const { SLIDER_YUNMA_TYPE, isSliderCaptcha, imageDimensions, sliderSolution } = require('./captcha-slider');

const DEFAULT_LOGIN_URL = 'https://passport.vip.com/login?whereFrom=vipotd&src=https%3A%2F%2Fe.vip.com%2Fmain.html';
const UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36';
const API_KEY = '70f71280d5d547b2a7bb370a529aeea1';
const SKEY = '3c5ad16dbc06cd16ae1fd3344d87f16b';
const PARAM_SECRET = '00e5358a4ddd6be5d5212c01b42c4967';
const SIGN_SECRET = 'ea6f62dad8ee40638832f3bd125f1a37';
const WAP_API_KEY = '8cec5243ade04ed3a02c5972bcda0d3f';
const WAP_SIGN_SECRET = 'd97f3d38280d4c64a55c48a8f589907a';
const BOOTSTRAP_VERSION = 'vsc-3025eccc.js';
const DEFAULT_YUNMA_TYPE = '30026';

function parseArgs(argv) {
  const out = { loginUrl: DEFAULT_LOGIN_URL, saveDir: path.resolve(process.cwd(), 'captures'), yunmaType: DEFAULT_YUNMA_TYPE, yunmaSliderType: SLIDER_YUNMA_TYPE };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => argv[++i];
    if (a === '--username' || a === '-u') out.username = next();
    else if (a === '--password' || a === '-p') out.password = next();
    else if (a === '--login-url') out.loginUrl = next();
    else if (a === '--yunma-token') out.yunmaToken = next();
    else if (a === '--yunma-type') out.yunmaType = next();
    else if (a === '--yunma-slider-type') out.yunmaSliderType = next();
    else if (a === '--manual-points') out.manualPoints = next();
    else if (a === '--send-defend-code') out.sendDefendCode = true;
    else if (a === '--defend-code') out.defendCode = next();
    else if (a === '--defend-way') out.defendWay = next();
    else if (a === '--cookie-string') out.cookieString = next();
    else if (a === '--cookie-file') out.cookieFile = path.resolve(next());
    else if (a === '--edge-cookies') out.edgeCookies = true;
    else if (a === '--edge-profile') out.edgeProfile = next();
    else if (a === '--save-dir') out.saveDir = path.resolve(next());
    else if (a === '--stop-after-ticket') out.stopAfterTicket = true;
    else if (a === '--help' || a === '-h') out.help = true;
    else throw new Error(`unknown arg: ${a}`);
  }
  out.yunmaToken = out.yunmaToken || process.env.YUNMA_TOKEN;
  return out;
}

function usage() {
  return `Usage:
  YUNMA_TOKEN=*** node main.js -u <mobile/user/email> -p <password>
  node main.js -u <user> -p <pass> --manual-points '132,62|68,61|199,62'

Options:
  --stop-after-ticket     只跑到验证码 check 成功并输出 ticket，不做第二次登录
  --save-dir <dir>        保存 q/a 验证码图片，默认 ./captures；兼容 30009 时也保存 combined
  --yunma-type 30026      默认：云码唯品会双图点选；传 30009 可回退到旧拼接图方案
  --yunma-slider-type 22222  滑块验证码识别类型
  --send-defend-code      进入 VerifyBoundPhone 后调用 getData 发送/重发短信验证码
  --defend-code <code>    提交手机验证码 validate，并回调 checkChallengeLogin
  --edge-cookies         从本机 Microsoft Edge 导入 vip.com 设备指纹 cookie
  --edge-profile <name>  Edge profile 名称，默认 Profile 1，找不到再尝试 Default
  --cookie-string <str>  手工导入 Cookie header
  --cookie-file <path>   从文件导入 Cookie header 或 JSON 对象
`;
}

function md5(s) { return crypto.createHash('md5').update(String(s), 'utf8').digest('hex'); }
function sha1(s) { return crypto.createHash('sha1').update(String(s), 'utf8').digest('hex'); }
function randHex(bytes) { return crypto.randomBytes(bytes).toString('hex'); }
function nowMs() { return Date.now(); }

function encodeForm(obj) {
  const usp = new URLSearchParams();
  for (const [k, v] of Object.entries(obj)) usp.append(k, v == null ? '' : String(v));
  return usp.toString();
}

function vipEncryptParams(params) {
  const plain = Object.entries(params).map(([k, v]) => `${k}=${encodeURIComponent(v == null ? '' : String(v))}`).join('&');
  const iv = crypto.randomBytes(16);
  const key = crypto.createHash('md5').update(PARAM_SECRET, 'utf8').digest();
  const cipher = crypto.createCipheriv('aes-128-cbc', key, iv);
  const ct = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
  return Buffer.concat([iv, ct]).toString('base64');
}

function vipAuth(url, params, jar, signSecret = SIGN_SECRET, opts = {}) {
  const u = new URL(url);
  const p = { ...params };
  for (const [k, v] of u.searchParams) p[k] = v;
  const hashInput = Object.keys(p).sort().filter(k => k !== 'api_key').map(k => `${k}=${p[k] ?? ''}`).join('&');
  const hashParam = sha1(hashInput);
  const api = u.pathname + (u.search || '');
  const cid = jar.get('mars_cid') || '';
  const sid = jar.get('mars_sid') || '';
  const cookiePart = opts.cidFirst ? (cid + sid) : (sid + cid);
  return 'OAuth api_sign=' + sha1(api + hashParam + cookiePart + signSecret);
}

class CookieJar {
  constructor() { this.map = new Map(); }
  set(name, value) { this.map.set(name, String(value)); }
  get(name) { return this.map.get(name); }
  setFromSetCookie(headers) {
    if (!headers) return;
    const arr = Array.isArray(headers) ? headers : [headers];
    for (const h of arr) {
      if (!h) continue;
      const first = String(h).split(';')[0];
      const i = first.indexOf('=');
      if (i > 0) this.set(first.slice(0, i).trim(), first.slice(i + 1));
    }
  }
  mergeCookieString(cookieString) {
    if (!cookieString) return;
    for (const part of String(cookieString).split(/;\s*/)) {
      const i = part.indexOf('=');
      if (i > 0) this.set(part.slice(0, i).trim(), part.slice(i + 1));
    }
  }
  mergeObject(obj) {
    for (const [k, v] of Object.entries(obj || {})) if (v != null && v !== '') this.set(k, v);
  }
  header() { return [...this.map.entries()].map(([k, v]) => `${k}=${v}`).join('; '); }
}

const EDGE_COOKIE_ALLOW = new Set([
  'mars_pid', 'mars_cid', 'mars_sid', 'visit_id', '_jzqco', 'sfl_d', 'tfs_c', 'pg_session_no',
  'vip_tracker_source_from', 'vip_sec_fp_vvid', 'vip_sec_fp_smtoken', 'tfs_fp_token',
  'vip_sec_fp_wtk', 'tfs_fp_timestamp', 'smidV2', 'VIP_QR_FIRST', 'VipCI_te',
  'fdc_area_id', 'pc_fdc_area_id', 'pc_fdc_source_ip', 'vip_city_code',
  'vip_province', 'vip_wh', 'vip_ipver', 'vipshop_passport_src',
]);
function shouldImportEdgeCookie(name) { return EDGE_COOKIE_ALLOW.has(name) || String(name).startsWith('.thumbcache_'); }

function decryptEdgeCookie(host, value, encryptedHex, password) {
  if (value) return value;
  if (!encryptedHex) return '';
  let enc = Buffer.from(encryptedHex, 'hex');
  if (enc.subarray(0, 3).toString() === 'v10' || enc.subarray(0, 3).toString() === 'v11') enc = enc.subarray(3);
  const key = crypto.pbkdf2Sync(Buffer.from(password, 'utf8'), Buffer.from('saltysalt'), 1003, 16, 'sha1');
  const iv = Buffer.alloc(16, 0x20);
  const decipher = crypto.createDecipheriv('aes-128-cbc', key, iv);
  let pt = Buffer.concat([decipher.update(enc), decipher.final()]);
  const hostHash = crypto.createHash('sha256').update(host).digest();
  if (pt.length > 32 && pt.subarray(0, 32).equals(hostHash)) pt = pt.subarray(32);
  return pt.toString('utf8');
}

function loadEdgeVipCookies(profileName) {
  const base = path.join(os.homedir(), 'Library/Application Support/Microsoft Edge');
  const profiles = [profileName, 'Profile 1', 'Default'].filter(Boolean);
  const cookiePath = profiles.map(p => path.join(base, p, 'Cookies')).find(p => fs.existsSync(p)) ||
    profiles.map(p => path.join(base, p, 'Network', 'Cookies')).find(p => fs.existsSync(p));
  if (!cookiePath) throw new Error('Microsoft Edge Cookies DB not found');
  const tmp = path.join(os.tmpdir(), `edge-cookies-${Date.now()}-${Math.random().toString(16).slice(2)}.sqlite`);
  fs.copyFileSync(cookiePath, tmp);
  try {
    const password = childProcess.execFileSync('security', ['find-generic-password', '-w', '-s', 'Microsoft Edge Safe Storage'], { encoding: 'utf8' }).trim();
    const sql = "select host_key,name,value,hex(encrypted_value) as encrypted_hex from cookies where host_key like '%vip.com%'";
    const raw = childProcess.execFileSync('sqlite3', ['-json', tmp, sql], { encoding: 'utf8', maxBuffer: 10 * 1024 * 1024 });
    const rows = JSON.parse(raw || '[]');
    const out = {};
    for (const row of rows) {
      if (!shouldImportEdgeCookie(row.name)) continue;
      const val = decryptEdgeCookie(row.host_key, row.value, row.encrypted_hex, password);
      if (val && /^[\x00-\xff]*$/.test(val)) out[row.name] = val;
    }
    return out;
  } finally {
    try { fs.unlinkSync(tmp); } catch {}
  }
}

function loadCookieFile(file) {
  const text = fs.readFileSync(file, 'utf8').trim();
  if (!text) return {};
  if (text[0] === '{') return JSON.parse(text);
  return Object.fromEntries(text.split(/;\s*/).filter(Boolean).map(p => { const i = p.indexOf('='); return [p.slice(0, i), p.slice(i + 1)]; }));
}


async function fetchWithCookies(url, opts, jar) {
  opts = opts || {};
  opts.headers = { ...(opts.headers || {}) };
  if (jar && jar.header()) opts.headers.cookie = jar.header();
  const res = await fetch(url, opts);
  if (jar) {
    if (typeof res.headers.getSetCookie === 'function') jar.setFromSetCookie(res.headers.getSetCookie());
    else jar.setFromSetCookie(res.headers.get('set-cookie'));
  }
  return res;
}

function initSyntheticCookies(jar, loginUrl) {
  const ts = nowMs();
  const src = new URL(loginUrl).searchParams.get('src') || '';
  if (src && !jar.get('vipshop_passport_src')) jar.set('vipshop_passport_src', encodeURIComponent(src));
  if (!jar.get('mars_pid')) jar.set('mars_pid', '0');
  if (!jar.get('mars_cid')) jar.set('mars_cid', `${ts}_${randHex(16)}`);
  if (!jar.get('mars_sid')) jar.set('mars_sid', randHex(16));
  if (!jar.get('visit_id')) jar.set('visit_id', randHex(16).toUpperCase());
  if (!jar.get('sfl_d')) jar.set('sfl_d', '0');
  if (!jar.get('tfs_c')) jar.set('tfs_c', '1');
  if (!jar.get('pg_session_no')) jar.set('pg_session_no', '1');
  if (!jar.get('vip_tracker_source_from')) jar.set('vip_tracker_source_from', '');
}

function fingerprintData(jar) {
  return {
    type: ['browser', 'screen', 'mars', 'bootstrap'],
    browser: { ua: UA },
    screen: { width: 1920, height: 1243 },
    mars: { cid: jar.get('mars_cid') || '' },
    bootstrap: { version: BOOTSTRAP_VERSION },
  };
}

function secretTimePoint(pointsJoin) {
  const s = String(pointsJoin).slice(0, 16);
  const n = parseInt(s, 10);
  const tail = Number.isFinite(n) ? (n % 991) : (992 + Math.floor(Math.random() * 4));
  return Math.floor(Date.now() / 1000) * 1000 + tail;
}

async function postLogin({ jar, loginUrl, username, password, captchaId = '', captchaTicket = '' }) {
  const whereFrom = new URL(loginUrl).searchParams.get('whereFrom') || '';
  const originData = {
    loginName: username,
    password: md5(password),
    remUser: 0,
    whereFrom,
    captchaId,
    captchaTicket,
    api_key: API_KEY,
  };
  const body = {
    api_key: API_KEY,
    pc_eversion: 1,
    skey: SKEY,
    pc_edata: vipEncryptParams(originData),
  };
  const url = 'https://passport.vip.com/login/postLogin';
  const res = await fetchWithCookies(url, {
    method: 'POST',
    headers: {
      accept: 'application/json, text/javascript, */*; q=0.01',
      'content-type': 'application/x-www-form-urlencoded; charset=UTF-8',
      origin: 'https://passport.vip.com',
      referer: loginUrl,
      'user-agent': UA,
      'x-requested-with': 'XMLHttpRequest',
      authorization: vipAuth(url, body, jar),
      'sec-ch-ua': '"Not/A)Brand";v="99", "Chromium";v="148"',
      'sec-ch-ua-mobile': '?0',
      'sec-ch-ua-platform': '"macOS"',
    },
    body: encodeForm(body),
  }, jar);
  const text = await res.text();
  try { return JSON.parse(text); } catch { return { raw: text, status: res.status }; }
}

async function captchaGetURL(jar, flow) {
  const templateId = `${flow.templateId}?v=${Date.now()}`;
  const body = {
    v: 1,
    source: 0,
    captchaId: flow.captchaId,
    captchaType: flow.captchaType,
    data: JSON.stringify(fingerprintData(jar)),
    templateId,
    language: '',
  };
  const res = await fetchWithCookies('https://captcha-pc.vip.com/getURL', {
    method: 'POST',
    headers: {
      accept: 'text/javascript, text/html, application/xml, text/xml, */*',
      'content-type': 'application/x-www-form-urlencoded',
      origin: 'https://passport.vip.com',
      referer: 'https://passport.vip.com/',
      'user-agent': UA,
      'sec-ch-ua': '"Not/A)Brand";v="99", "Chromium";v="148"',
      'sec-ch-ua-mobile': '?0',
      'sec-ch-ua-platform': '"macOS"',
    },
    body: encodeForm(body),
  }, jar);
  const json = JSON.parse(await res.text());
  if (json.code !== 0) throw new Error(`getURL failed: ${JSON.stringify(json)}`);
  return { templateId, info: json.data };
}

async function downloadCaptchaImage(jar, captchaType, imageId, outPath) {
  const url = `https://captcha-pc.vip.com/getImage?v=1&captchaType=${encodeURIComponent(captchaType)}&imageId=${encodeURIComponent(imageId)}`;
  const res = await fetchWithCookies(url, {
    headers: { accept: 'image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8', referer: 'https://passport.vip.com/', 'user-agent': UA },
  }, jar);
  if (!res.ok) throw new Error(`getImage ${res.status}`);
  const buf = Buffer.from(await res.arrayBuffer());
  fs.writeFileSync(outPath, buf);
  return buf;
}

function paeth(a, b, c) {
  const p = a + b - c, pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
  return pa <= pb && pa <= pc ? a : (pb <= pc ? b : c);
}
function readPngRGBA(file) {
  const data = fs.readFileSync(file);
  if (!data.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) throw new Error('not png');
  let off = 8, w = 0, h = 0, bit = 0, color = 0, idat = [];
  while (off < data.length) {
    const len = data.readUInt32BE(off); off += 4;
    const typ = data.toString('ascii', off, off + 4); off += 4;
    const chunk = data.subarray(off, off + len); off += len + 4;
    if (typ === 'IHDR') { w = chunk.readUInt32BE(0); h = chunk.readUInt32BE(4); bit = chunk[8]; color = chunk[9]; if (bit !== 8 || ![2, 6].includes(color)) throw new Error('unsupported png'); }
    else if (typ === 'IDAT') idat.push(chunk);
    else if (typ === 'IEND') break;
  }
  const bpp = color === 6 ? 4 : 3;
  const raw = zlib.inflateSync(Buffer.concat(idat));
  const stride = w * bpp;
  const rows = [];
  let prev = Buffer.alloc(stride), p = 0;
  for (let y = 0; y < h; y++) {
    const filter = raw[p++];
    const cur = Buffer.from(raw.subarray(p, p + stride)); p += stride;
    for (let x = 0; x < stride; x++) {
      const a = x >= bpp ? cur[x - bpp] : 0, b = prev[x], c = x >= bpp ? prev[x - bpp] : 0;
      if (filter === 1) cur[x] = (cur[x] + a) & 255;
      else if (filter === 2) cur[x] = (cur[x] + b) & 255;
      else if (filter === 3) cur[x] = (cur[x] + Math.floor((a + b) / 2)) & 255;
      else if (filter === 4) cur[x] = (cur[x] + paeth(a, b, c)) & 255;
      else if (filter !== 0) throw new Error('bad png filter');
    }
    if (color === 2) {
      const rgba = Buffer.alloc(w * 4);
      for (let i = 0, j = 0; i < cur.length; i += 3, j += 4) { cur.copy(rgba, j, i, i + 3); rgba[j + 3] = 255; }
      rows.push(rgba);
    } else rows.push(cur);
    prev = cur;
  }
  return { w, h, rows };
}
function pngChunk(typ, payload) {
  const t = Buffer.from(typ, 'ascii');
  const len = Buffer.alloc(4); len.writeUInt32BE(payload.length);
  const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(Buffer.concat([t, payload])) >>> 0);
  return Buffer.concat([len, t, payload, crc]);
}
// Small CRC32 for PNG chunks.
const CRC_TABLE = (() => { const table = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; table[n] = c >>> 0; } return table; })();
function crc32(buf) { let c = 0xffffffff; for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; }
function writePngRGBA(file, w, h, rows) {
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4); ihdr[8] = 8; ihdr[9] = 6;
  const raw = Buffer.concat(rows.map(r => Buffer.concat([Buffer.from([0]), r])));
  fs.writeFileSync(file, Buffer.concat([Buffer.from([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a]), pngChunk('IHDR', ihdr), pngChunk('IDAT', zlib.deflateSync(raw)), pngChunk('IEND', Buffer.alloc(0))]));
}
function stackPng(qPath, aPath, outPath) {
  const q = readPngRGBA(qPath), a = readPngRGBA(aPath);
  const w = Math.max(q.w, a.w);
  const whitePixel = Buffer.from([255,255,255,255]);
  const pad = (row, oldW) => oldW === w ? row : Buffer.concat([row, Buffer.concat(Array.from({ length: w - oldW }, () => whitePixel))]);
  writePngRGBA(outPath, w, q.h + a.h, [...q.rows.map(r => pad(r, q.w)), ...a.rows.map(r => pad(r, a.w))]);
}

function parsePoints(s) {
  return String(s).split('|').filter(Boolean).map(p => {
    const [x, y] = p.split(',').map(v => Math.round(Number(v.trim())));
    if (!Number.isFinite(x) || !Number.isFinite(y)) throw new Error(`bad point: ${p}`);
    return [x, y];
  });
}

function usesDualYunmaImages(type) {
  return String(type) === '30026';
}

function buildYunmaPayload({ token, imagePath, type = DEFAULT_YUNMA_TYPE, image2Path }) {
  if (!token) throw new Error('missing YUNMA_TOKEN or --yunma-token');
  const payload = { token, type: String(type), image: fs.readFileSync(imagePath).toString('base64') };
  if (usesDualYunmaImages(type)) {
    if (!image2Path) throw new Error('yunma type 30026 requires image2Path');
    payload.image2 = fs.readFileSync(image2Path).toString('base64');
  }
  return payload;
}

function adjustYunmaPoints(rawPoints, { type = DEFAULT_YUNMA_TYPE, offsetY = 0 } = {}) {
  const points = rawPoints.slice(0, 3);
  if (usesDualYunmaImages(type)) return points;
  return points.map(([x, y]) => [x, Math.max(0, y - offsetY)]);
}

async function yunmaSolve({ token, imagePath, image2Path, type = DEFAULT_YUNMA_TYPE }) {
  const payload = buildYunmaPayload({ token, type, imagePath, image2Path });
  const res = await fetch('https://api.jfbym.com/api/YmServer/customApi', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(payload),
  });
  const text = await res.text();
  let json;
  try { json = JSON.parse(text); } catch { throw new Error(`yunma non-json: ${text}`); }
  if (json.code !== 10000) throw new Error(`yunma failed: ${text}`);
  const coordStr = json.data && (json.data.data || json.data.code || json.data);
  return parsePoints(coordStr);
}

async function yunmaRecognize({ token, imagePath, type = SLIDER_YUNMA_TYPE, extra = 'true' }) {
  if (!token) throw new Error('missing YUNMA_TOKEN or --yunma-token');
  const payload = { token, type: String(type), image: fs.readFileSync(imagePath).toString('base64') };
  if (extra != null) payload.extra = String(extra);
  const res = await fetch('https://api.jfbym.com/api/YmServer/customApi', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(payload),
  });
  const text = await res.text();
  let json;
  try { json = JSON.parse(text); } catch { throw new Error(`yunma non-json: ${text}`); }
  if (json.code !== 10000) throw new Error(`yunma failed: ${text}`);
  return json.data && (json.data.data || json.data.code || json.data);
}


function defendBaseBody(redirectUrl, way) {
  const u = new URL(redirectUrl);
  const body = {
    sign: u.searchParams.get('sign') || '',
    challengeId: u.searchParams.get('challengeId') || '',
  };
  if (way) body.challengeWayName = way;
  body.api_key = WAP_API_KEY;
  return body;
}

async function safePost(jar, endpoint, body) {
  const url = `https://safe.vip.com/Challenge/v2/${endpoint}`;
  const res = await fetchWithCookies(url, {
    method: 'POST',
    headers: {
      accept: 'application/json, text/javascript, */*; q=0.01',
      'content-type': 'application/x-www-form-urlencoded; charset=UTF-8',
      origin: 'https://defend.vip.com',
      referer: 'https://defend.vip.com/',
      'user-agent': UA,
      authorization: vipAuth(url, body, jar, WAP_SIGN_SECRET, { cidFirst: true }),
    },
    body: encodeForm(body),
  }, jar);
  const text = await res.text();
  try { return { status: res.status, data: JSON.parse(text), request: body }; }
  catch { return { status: res.status, raw: text, request: body }; }
}

async function safeGetWay(jar, redirectUrl) {
  return safePost(jar, 'getWay', defendBaseBody(redirectUrl));
}

async function safeGetData(jar, redirectUrl, way) {
  return safePost(jar, 'getData', defendBaseBody(redirectUrl, way));
}

async function safeValidate(jar, redirectUrl, way, code) {
  const body = defendBaseBody(redirectUrl, way);
  body.input = code;
  const out = await safePost(jar, 'validate', body);
  const token = out?.data?.data?.challengeToken || out?.data?.challengeToken;
  if (token) out.callback = await checkChallengeLogin(jar, redirectUrl, token);
  return out;
}

async function checkChallengeLogin(jar, redirectUrl, challengeToken) {
  const u = new URL(redirectUrl);
  const callback = u.searchParams.get('callback') || 'https://passport.vip.com/login/checkChallengeLogin';
  const cb = new URL(callback);
  cb.searchParams.set('challengeId', u.searchParams.get('challengeId') || '');
  cb.searchParams.set('challengeToken', challengeToken);
  const res = await fetchWithCookies(cb.toString(), {
    headers: {
      accept: 'application/json, text/javascript, */*; q=0.01',
      referer: redirectUrl,
      'user-agent': UA,
      'x-requested-with': 'XMLHttpRequest',
    },
  }, jar);
  const text = await res.text();
  try { return { status: res.status, data: JSON.parse(text), url: cb.toString() }; }
  catch { return { status: res.status, raw: text, url: cb.toString() }; }
}

async function solveCaptcha({ jar, flow, saveDir, yunmaToken, yunmaType, yunmaSliderType = SLIDER_YUNMA_TYPE, manualPoints }) {
  fs.mkdirSync(saveDir, { recursive: true });
  const { templateId, info } = await captchaGetURL(jar, flow);
  const stamp = `${Date.now()}-${randHex(3)}`;
  const slider = isSliderCaptcha(flow, info);
  const data = fingerprintData(jar);
  let points;
  let solution;
  let images;
  if (slider) {
    if (manualPoints) throw new Error('--manual-points is only supported for click captchas');
    const pieceTempPath = path.join(saveDir, `piece_${stamp}.img`);
    const backgroundTempPath = path.join(saveDir, `background_${stamp}.img`);
    const pieceBuffer = await downloadCaptchaImage(jar, flow.captchaType, info.qp, pieceTempPath);
    const backgroundBuffer = await downloadCaptchaImage(jar, flow.captchaType, info.bp, backgroundTempPath);
    const piece = imageDimensions(pieceBuffer);
    const background = imageDimensions(backgroundBuffer);
    const piecePath = pieceTempPath.replace(/\.img$/, piece.format === 'jpeg' ? '.jpg' : '.png');
    const backgroundPath = backgroundTempPath.replace(/\.img$/, background.format === 'jpeg' ? '.jpg' : '.png');
    fs.renameSync(pieceTempPath, piecePath);
    fs.renameSync(backgroundTempPath, backgroundPath);
    images = { piecePath, backgroundPath };
    const recognizedX = await yunmaRecognize({
      token: yunmaToken, imagePath: backgroundPath, type: yunmaSliderType, extra: 'true',
    });
    solution = sliderSolution({ recognizedX, background, piece, info });
    data.slidePercent = solution.slidePercent;
  } else {
    const qPath = path.join(saveDir, `q_${stamp}.png`);
    const aPath = path.join(saveDir, `a_${stamp}.png`);
    await downloadCaptchaImage(jar, flow.captchaType, info.qp, qPath);
    await downloadCaptchaImage(jar, flow.captchaType, info.ap, aPath);
    let combined;
    if (manualPoints) points = parsePoints(manualPoints);
    else {
      let rawPoints;
      if (usesDualYunmaImages(yunmaType)) {
        rawPoints = await yunmaSolve({ token: yunmaToken, imagePath: qPath, image2Path: aPath, type: yunmaType });
      } else {
        combined = path.join(saveDir, `combined_${stamp}.png`);
        stackPng(qPath, aPath, combined);
        rawPoints = await yunmaSolve({ token: yunmaToken, imagePath: combined, type: yunmaType });
      }
      points = adjustYunmaPoints(rawPoints, { type: yunmaType, offsetY: Number(info.qh || 0) });
    }
    if (points.length < 3) throw new Error(`need 3 points, got ${JSON.stringify(points)}`);
    const flat = points.slice(0, 3).flat().map(v => String(Math.round(v)));
    data.points = flat;
    data.antiCacheTime = secretTimePoint(flat.join(''));
    images = { qPath, aPath };
    if (combined) images.combined = combined;
  }
  const body = {
    v: 1,
    source: 0,
    captchaId: flow.captchaId,
    captchaType: flow.captchaType,
    data: JSON.stringify(data),
    templateId,
    language: '',
    _: Math.random(),
  };
  const res = await fetchWithCookies('https://captcha-pc.vip.com/check', {
    method: 'POST',
    headers: {
      accept: 'application/json, text/javascript',
      'content-type': 'application/x-www-form-urlencoded',
      origin: 'https://passport.vip.com',
      referer: 'https://passport.vip.com/',
      'user-agent': UA,
      'sec-ch-ua': '"Not/A)Brand";v="99", "Chromium";v="148"',
      'sec-ch-ua-mobile': '?0',
      'sec-ch-ua-platform': '"macOS"',
    },
    body: encodeForm(body),
  }, jar);
  const json = JSON.parse(await res.text());
  if (json.code !== 0 || (slider && !json.data?.ticket)) throw new Error(`captcha check failed: ${JSON.stringify(json)}; points=${JSON.stringify(points)}; images=${JSON.stringify(images)}`);
  return { ticket: json.data.ticket, points, solution, images, kind: slider ? 'slider' : 'click' };
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || !args.username || !args.password) { console.log(usage()); process.exit(args.help ? 0 : 2); }
  const jar = new CookieJar();
  await fetchWithCookies(args.loginUrl, { headers: { 'user-agent': UA, referer: 'https://www.google.com/' } }, jar);
  if (args.edgeCookies) {
    const edgeCookies = loadEdgeVipCookies(args.edgeProfile);
    jar.mergeObject(edgeCookies);
    console.log(`[0] imported ${Object.keys(edgeCookies).length} Edge vip.com cookies`);
  }
  if (args.cookieFile) jar.mergeObject(loadCookieFile(args.cookieFile));
  if (args.cookieString) jar.mergeCookieString(args.cookieString);
  initSyntheticCookies(jar, args.loginUrl);
  console.log('[1] postLogin 获取 captchaFlowData ...');
  const first = await postLogin({ jar, loginUrl: args.loginUrl, username: args.username, password: args.password });
  console.log(JSON.stringify(first, null, 2));
  const flow = first?.data?.captchaFlowData;
  if (!flow) return;
  console.log('[2] getURL/getImage/check 验证码 ...');
  const solved = await solveCaptcha({ jar, flow, saveDir: args.saveDir, yunmaToken: args.yunmaToken, yunmaType: args.yunmaType, yunmaSliderType: args.yunmaSliderType, manualPoints: args.manualPoints });
  console.log('[captcha passed]', { kind: solved.kind, points: solved.points, slidePercent: solved.solution?.slidePercent, ticket: solved.ticket.slice(0, 48) + '...', images: solved.images });
  if (args.stopAfterTicket) return;
  console.log('[3] 带 captchaTicket 再次 postLogin ...');
  const second = await postLogin({ jar, loginUrl: args.loginUrl, username: args.username, password: args.password, captchaId: flow.captchaId, captchaTicket: solved.ticket });
  console.log(JSON.stringify(second, null, 2));
  if (second && second.data && second.data.redirectUrl && String(second.data.redirectUrl).includes('defend.vip.com')) {
    console.log('[4] 纯协议读取 defend getWay ...');
    const way = await safeGetWay(jar, second.data.redirectUrl);
    console.log(JSON.stringify(way, null, 2));
    const defendWay = args.defendWay || way?.data?.data?.[0]?.name;
    if (args.sendDefendCode && defendWay) {
      console.log(`[5] 纯协议 getData 发送/重发 ${defendWay} 验证码 ...`);
      console.log(JSON.stringify(await safeGetData(jar, second.data.redirectUrl, defendWay), null, 2));
    }
    if (args.defendCode && defendWay) {
      console.log(`[6] 纯协议 validate ${defendWay} ...`);
      console.log(JSON.stringify(await safeValidate(jar, second.data.redirectUrl, defendWay, args.defendCode), null, 2));
    }
  }
}

if (require.main === module) {
  main().catch(err => { console.error('[ERROR]', err && err.stack || err); process.exit(1); });
}

module.exports = {
  DEFAULT_YUNMA_TYPE,
  SLIDER_YUNMA_TYPE,
  parseArgs,
  parsePoints,
  buildYunmaPayload,
  adjustYunmaPoints,
  usesDualYunmaImages,
  isSliderCaptcha,
  imageDimensions,
  sliderSolution,
  solveCaptcha,
};
