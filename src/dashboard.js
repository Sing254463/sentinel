// แดชบอร์ด + API: ดูประวัติ, สถิติ, จัดการบล็อก, รับเหตุการณ์จากแอปอื่น (ingest), สตรีมสด (SSE)
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { ROOT, config, updateConfig } from './config.js';
import { bus, runtime } from './bus.js';
import * as store from './db.js';
import { inspect, SEV_RANK, cvesForRules } from './detector.js';
import { cveReport, kevEntry, kevLoaded, kevStatus, refreshKev } from './kev.js';
import { checkResponse } from './behavior.js';
import { record, pickHeaders, currentScore } from './pipeline.js';
import { DEFENSE, defenseFor } from './defense.js';
import { mitreFor } from './mitre.js';
import { configuredChannels, testAlert, alertSettings, saveAlertSettings, alertCustomers } from './alerts.js';
import { trapList } from './honeypot.js';
import { collectorStatus, setCollectorEnabled } from './collector.js';
import { listAgents, removeAgent } from './agents.js';
import { evaluate, evaluateNode } from './inventory.js';
import { checkSite, parseZapReport, saveScan, listScans, getScan, deleteScan, KB } from './scans.js';
import { startSession, stopSession, sessionStatus } from './session.js';
import { renderScanReport } from './report.js';
import { listVulns, markVulnsRead, refreshVulnFeed, vulnStatus } from './vulnfeed.js';
import { exploitStatus, runExploitScan, stopExploitScan, detectNuclei } from './exploit.js';
import { createWebServer, dashboardTls } from './tls.js';
import { resolveKey, listKeys, getKey, createKey, setKeyDisabled, deleteKey, sharedKeyEnabled, cleanCustomer } from './apikeys.js';
import { VERSION, whatsNew } from './whatsnew.js';
import * as auth from './auth.js';
import { backupStatus, listBackups, runBackup } from './backup.js';

const PUBLIC = path.join(ROOT, 'public');
// CSP: โหลดสคริปต์ได้เฉพาะจาก Sentinel เอง — ถ้ามี payload XSS หลุดเข้ามา ก็รันสคริปต์จากที่อื่นไม่ได้
const CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'";
const STATIC = { '/': 'index.html', '/app.js': 'app.js', '/style.css': 'style.css' };
const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css' };

const RANGES = {
  '1h': { ms: 3600_000, bucket: 5 * 60_000 },
  '24h': { ms: 24 * 3600_000, bucket: 3600_000 },
  '7d': { ms: 7 * 24 * 3600_000, bucket: 6 * 3600_000 },
  '30d': { ms: 30 * 24 * 3600_000, bucket: 24 * 3600_000 },
  '90d': { ms: 90 * 24 * 3600_000, bucket: 24 * 3600_000 },
};

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

function json(res, status, data, extra = {}) {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...extra });
  res.end(JSON.stringify(data));
}

function readJson(req, limit = 256 * 1024) {
  return new Promise((resolve, reject) => {
    let b = '';
    req.on('data', (c) => {
      b += c;
      if (b.length > limit) {
        reject(new Error('body too large'));
        req.destroy();
      }
    });
    req.on('end', () => {
      try {
        resolve(b ? JSON.parse(b) : {});
      } catch {
        reject(new Error('invalid JSON'));
      }
    });
  });
}

// แอป desktop: token เดียว (ถ้าตั้งไว้) · โหมด server: ใช้ login แทน
function tokenOk(req, url) {
  const token = config.dashboard.token;
  if (!token) return true;
  return safeEqual(req.headers['x-sentinel-token'] || url.searchParams.get('token') || '', token);
}

/** ผู้ใช้ของคำขอนี้ — แอป desktop = local (สิทธิ์เต็ม), โหมด server = จาก session cookie */
function userOf(req, url) {
  if (!auth.serverMode()) return tokenOk(req, url) ? auth.LOCAL_USER : null;
  return auth.sessionUser(auth.cookieToken(req));
}

/** สิทธิ์ที่ต้องมีสำหรับแต่ละ API — ไม่อยู่ในตาราง = ต้องเป็น admin (ปฏิเสธไว้ก่อน) */
const WRITE_PERMS = [
  [/^\/api\/blocks(\/|$)/, 'defend'],
  [/^\/api\/mode$/, 'defend'],
  [/^\/api\/collector$/, 'agents'],
  [/^\/api\/agents\//, 'agents'],
  [/^\/api\/keys(\/|$)/, 'agents'],
  [/^\/api\/scan\//, 'scan'],
  [/^\/api\/session\/(start|stop)$/, 'scan'],
  [/^\/api\/scans\/\d+$/, 'scan'],
  [/^\/api\/exploit\/(run|stop)$/, 'exploit'],
  [/^\/api\/(kev|vulns)\/(refresh|read)$/, 'view'],
  [/^\/api\/(alerts|test-alert)$/, 'settings'],
  [/^\/api\/vulns\/watch$/, 'settings'],
  [/^\/api\/backup\/run$/, 'settings'],
  [/^\/api\/users(\/|$)/, 'users'],
];
const READ_PERMS = [
  [/^\/api\/(users|audit)$/, 'users'],
  [/^\/api\/keys$/, 'agents'],
  [/^\/api\/(alerts|backup)$/, 'settings'],
];
function permFor(method, p) {
  const table = method === 'GET' || method === 'HEAD' ? READ_PERMS : WRITE_PERMS;
  for (const [re, perm] of table) if (re.test(p)) return perm;
  return method === 'GET' || method === 'HEAD' ? 'view' : 'users';
}

/** API ที่ผู้ใช้ซึ่งจำกัดลูกค้าเรียกได้ — ทุกตัวในนี้ต้องกรองตามลูกค้าที่ดูแล หรือเป็นข้อมูลที่ไม่เกี่ยวกับลูกค้า
    ไม่อยู่ในตาราง = ปฏิเสธ (เพิ่ม API ใหม่แล้วลืมคิดเรื่องขอบเขต จะเรียกไม่ได้ ไม่ใช่ข้อมูลรั่ว) */
const SCOPED_ROUTES = [
  /^GET \/api\/(stream|info|overview|events|events\/\d+|export\.csv|customers|collector|keys|scans|scans\/\d+|defense|kev|vulns|whatsnew)$/,
  /^GET \/report\/scan\/\d+$/,
  /^DELETE \/api\/(agents\/.+|keys\/\d+|scans\/\d+)$/,
  /^POST \/api\/(keys|keys\/download|keys\/\d+|scan\/check|scan\/zap|kev\/refresh|vulns\/refresh|vulns\/read)$/,
];

const NO_CUSTOMER = '/'; // ?customer=/ = เหตุการณ์ที่ไม่ได้มาจาก key ของลูกค้า (ชื่อลูกค้าห้ามมี / จึงไม่ชนกัน)
const fail = (status, message) => Object.assign(new Error(message), { status });

/** ลูกค้าที่คำขอนี้ดูได้ = ขอบเขตของผู้ใช้ ตัดด้วย ?customer= ที่เลือกไว้บนหน้าเว็บ (null = ทั้งหมด) */
function customersFor(user, url) {
  const want = url.searchParams.get('customer');
  if (!want) return auth.scopeOf(user);
  const name = want === NO_CUSTOMER ? '' : want;
  if (!auth.inScope(user, name)) throw fail(403, 'บัญชีของคุณไม่ได้ดูแลลูกค้ารายนี้');
  return [name];
}

// แอป desktop ที่ผูกกับ 127.0.0.1: รับเฉพาะ Host ของเครื่องนี้ — กัน DNS rebinding (เว็บอื่นแอบอ่านแดชบอร์ดผ่านโดเมนที่ชี้มา 127.0.0.1)
const LOOPBACK = new Set(['127.0.0.1', 'localhost', '::1']);
function hostAllowed(req) {
  if (auth.serverMode() || !LOOPBACK.has(config.dashboard.host)) return true;
  const h = String(req.headers.host || '').toLowerCase().replace(/:\d+$/, '').replace(/^\[|\]$/g, '');
  return LOOPBACK.has(h);
}

function rangeOf(url) {
  const r = RANGES[url.searchParams.get('range')] || RANGES['24h'];
  return { ...r, since: Date.now() - r.ms };
}

/* ---------- ภาพรวม ----------
   SQLite ทำงานแบบรอผล ระหว่างคำนวณ server ตอบใครไม่ได้ และหน้าเว็บทุกหน้าขอใหม่ทุกครั้งที่มีเหตุการณ์
   -> จำผลไว้ตามเวลาที่ใช้คำนวณ (20 เท่า ไม่เกิน 1 นาที): ข้อมูลน้อยแทบไม่จำ ข้อมูลมากก็กินเวลา server ไม่เกินราว 5% */
const overviewCache = new Map();
function cachedOverview(range, customers) {
  const key = JSON.stringify([range.ms, customers && [...customers].sort()]);
  const now = Date.now();
  const hit = overviewCache.get(key);
  if (hit && hit.until > now) return hit.data;
  const t = performance.now();
  const data = { since: range.since, bucket: range.bucket, now, ...store.overview(range.since, range.bucket, customers) };
  overviewCache.set(key, { data, until: now + Math.min(20 * (performance.now() - t), 60_000) });
  if (overviewCache.size > 200) for (const [k, v] of overviewCache) if (v.until <= now) overviewCache.delete(k);
  return data;
}

/* ---------- SSE ---------- */
const clients = new Map(); // res -> { user, checked }
// สิ่งที่ส่งให้ผู้ใช้ซึ่งจำกัดลูกค้า — ชนิดที่ไม่อยู่ในนี้ (block, session, exploit, …) ไม่ส่ง
const SCOPED_STREAM = {
  event: (user, e) => auth.inScope(user, e.customer) && e,
  agent: (user, a) => auth.inScope(user, a.agent?.customer) && a,
  config: () => ({}), // บอกแค่ว่าค่าตั้งเปลี่ยน ให้หน้าเว็บโหลดใหม่
  vulnfeed: (user, v) => v,
  sigfeed: (user, s) => s,
};

/** ออกจากระบบ / หมดอายุ / ถูกระงับ / เปลี่ยนสิทธิ์หรือลูกค้าที่ดูแล -> ตัดการเชื่อมต่อที่เปิดค้างไว้ด้วย (ตรวจซ้ำได้บ่อยสุดวินาทีละครั้ง) */
function streamAlive(res, c) {
  if (c.user.local) return true;
  const now = Date.now();
  if (now - c.checked < 1000) return true;
  c.checked = now;
  if (auth.sessionAlive(c.user.sid)) return true;
  clients.delete(res);
  res.end();
  return false;
}

function broadcast(kind, data) {
  const pack = (d) => `event: ${kind}\ndata: ${JSON.stringify(d)}\n\n`;
  const full = pack(data);
  for (const [res, c] of clients) {
    if (!streamAlive(res, c)) continue;
    if (auth.scopeOf(c.user) === null) {
      res.write(full);
      continue;
    }
    const own = Object.hasOwn(SCOPED_STREAM, kind) && SCOPED_STREAM[kind](c.user, data);
    if (own) res.write(own === data ? full : pack(own));
  }
}
// kev = CVE ของการโจมตีนี้ที่อยู่ในรายการ CISA KEV (ใช้แสดงป้ายในตาราง)
const withKev = (e) => ({ ...e, kev: cvesForRules(e.rules).filter((c) => kevEntry(c)) });
bus.on('event', (e) => broadcast('event', withKev(e)));
bus.on('block', (b) => broadcast('block', b));
bus.on('unblock', (b) => broadcast('unblock', b));
bus.on('config', (c) => broadcast('config', c));
bus.on('agent', ({ kind, agent: { software, ...agent } }) => broadcast('agent', { kind, agent }));
bus.on('session', (st) => broadcast('session', st));
bus.on('vulnfeed', (v) => broadcast('vulnfeed', v));
bus.on('sigfeed', (s) => broadcast('sigfeed', s));
bus.on('exploit', (e) => broadcast('exploit', e));
bus.on('backup', () => broadcast('backup', {}));
setInterval(() => {
  for (const [res, c] of clients) if (streamAlive(res, c)) res.write(': ping\n\n');
}, 25_000).unref();

/* ---------- ingest: รับเหตุการณ์จากแอปอื่น ---------- */
export function ingestOne(item, appName, customer = '') {
  const ip = String(item.ip || 'unknown');
  const app = String(item.source || appName || 'external').replace(/\//g, '-').slice(0, 40);
  const source = `app:${customer ? `${customer}/` : ''}${app}`;
  const base = {
    ip,
    ts: Number(item.ts) || Date.now(),
    method: item.method,
    path: item.path,
    query: item.query,
    ua: item.ua || item.headers?.['user-agent'],
    headers: pickHeaders(item.headers || {}),
    status: item.status ? Number(item.status) : null,
    source,
    action: item.action || 'logged',
  };
  const out = [];

  // แอปรายงานเหตุการณ์มาเองโดยระบุประเภท เช่น login_failed, permission_denied
  if (item.type && item.severity && SEV_RANK[item.severity]) {
    out.push(record({ ...base, type: String(item.type).slice(0, 40), severity: item.severity, evidence: item.message || item.evidence, body: item.body }));
  }
  const found = inspect({ path: item.path, query: item.query, body: item.body, headers: item.headers || {} });
  if (found) out.push(record({ ...base, ...found, body: item.body }));
  if (base.status) for (const b of checkResponse({ ip, method: item.method, path: item.path, status: base.status })) out.push(record({ ...base, ...b }));
  return { ip, blocked: store.isBlocked(ip), events: out.map((e) => ({ id: e.id, type: e.type, severity: e.severity })) };
}

/* ---------- router ---------- */
const pubUser = (u) => u && { username: u.username, role: u.role, roleLabel: auth.ROLES[u.role]?.label || u.role, local: Boolean(u.local), mustChange: Boolean(u.mustChange), twofa: Boolean(u.twofa), must2fa: auth.serverMode() && !u.local && !u.twofa && auth.require2fa(), customers: auth.scopeOf(u) };
const ROLE_INFO = Object.fromEntries(Object.entries(auth.ROLES).map(([k, v]) => [k, { label: v.label, perms: v.perms }]));

async function route(req, res) {
  const url = new URL(req.url, 'http://dashboard.local');
  const p = url.pathname;
  if (!hostAllowed(req)) return json(res, 421, { error: 'host not allowed' });
  res.setHeader('x-content-type-options', 'nosniff');
  res.setHeader('x-frame-options', 'DENY');
  res.setHeader('referrer-policy', 'no-referrer');
  if (dashboardTls() || (auth.serverMode() && config.server.behindProxy)) res.setHeader('strict-transport-security', 'max-age=31536000');

  // ไฟล์ agent สำหรับนำไปวางบน server — .exe (หลัก, แดชบอร์ดต่อท้ายด้วยค่าตั้ง) และ .ps1 (ตัวสคริปต์ล้วน)
  const agentFile = req.method === 'GET' && { '/agent/sentinel-agent.exe': 'sentinel-agent.exe', '/agent/sentinel-agent.ps1': 'sentinel-agent.ps1' }[p];
  if (agentFile) {
    const file = path.join(ROOT, 'agent', agentFile);
    if (!fs.existsSync(file)) return json(res, 404, { error: `ไม่พบ ${agentFile} — รัน npm run build:agent` });
    res.writeHead(200, {
      'content-type': 'application/octet-stream',
      'content-disposition': `attachment; filename="${agentFile}"`,
      'cache-control': 'no-store',
    });
    return fs.createReadStream(file).pipe(res);
  }

  if (req.method === 'GET' && STATIC[p]) {
    const file = path.join(PUBLIC, STATIC[p]);
    res.writeHead(200, { 'content-type': `${MIME[path.extname(file)]}; charset=utf-8`, 'cache-control': 'no-cache', 'content-security-policy': CSP });
    return fs.createReadStream(file).pipe(res);
  }

  // API สำหรับแอปภายนอก ใช้ API key แยกจากแดชบอร์ด
  if (p === '/api/ingest' || p === '/api/check-ip') {
    const k = resolveKey(req.headers['x-api-key'], auth.clientIp(req));
    if (!k) return json(res, 401, { error: 'invalid api key' });
    if (p === '/api/check-ip') {
      const ip = url.searchParams.get('ip') || '';
      return json(res, 200, { ip, blocked: store.isBlocked(ip), score: Math.round(currentScore(ip)) });
    }
    if (req.method !== 'POST') return json(res, 405, { error: 'POST only' });
    const body = await readJson(req);
    const items = Array.isArray(body) ? body.slice(0, 500) : [body];
    return json(res, 200, { ok: true, results: items.map((it) => ingestOne(it, req.headers['x-app-name'], k.customer)) });
  }

  if (!p.startsWith('/api/') && !p.startsWith('/report/')) return json(res, 404, { error: 'not found' });

  // กัน CSRF: คำขอที่แก้ไขข้อมูลต้องมี header นี้ — เว็บอื่นใส่ header เองข้ามโดเมนไม่ได้ (เบราว์เซอร์ต้องขอ preflight ซึ่งเราไม่อนุญาต)
  const write = req.method !== 'GET' && req.method !== 'HEAD';
  if (write && req.headers['x-sentinel-csrf'] !== '1') return json(res, 403, { error: 'คำขอไม่ได้มาจากหน้าแดชบอร์ด (ไม่มี x-sentinel-csrf)' });

  const ip = auth.clientIp(req);
  const server = auth.serverMode();

  /* ---------- เข้าสู่ระบบ (โหมด server) ---------- */
  if (p === '/api/auth' && req.method === 'GET') {
    const u = userOf(req, url);
    return json(res, 200, { serverMode: server, user: pubUser(u), perms: auth.permsOf(u), roles: ROLE_INFO, version: VERSION, tokenRequired: !server && Boolean(config.dashboard.token) });
  }
  if (p === '/api/login' && req.method === 'POST') {
    if (!server) return json(res, 400, { error: 'แอป desktop ไม่มีระบบ login (ใช้ได้เฉพาะโหมด server)' });
    const { username, password, code } = await readJson(req, 8 * 1024);
    try {
      const r = await auth.login(username, password, { ip, ua: req.headers['user-agent'], code });
      auth.audit(r.user, 'login', { ip, detail: r.second });
      return json(res, 200, { user: pubUser(r.user), perms: auth.permsOf(r.user) }, { 'set-cookie': auth.sessionCookie(r.token, r.maxAge) });
    } catch (err) {
      // รหัสผ่านถูกแล้ว รอรหัส 2FA — ขั้นตอนปกติ ไม่ใช่ login พลาด
      if (err.code === 'totp_required') return json(res, 401, { error: err.message, code: err.code });
      auth.audit({ username: String(username || '').slice(0, 64) || '-' }, 'login', { ip, ok: false, detail: err.message });
      // รหัสผ่านถูกแต่รหัส 2FA ผิดหลายครั้ง = รหัสผ่านน่าจะหลุดไปแล้ว
      if (err.code === 'totp_wrong' && err.tries === 3) {
        record({ ip, source: 'sentinel', type: 'login_2fa_fail', severity: 'high', score: 0, ua: req.headers['user-agent'], evidence: `บัญชี ${err.username} ของ Sentinel: รหัสผ่านถูกต้อง แต่ใส่รหัส 2FA ผิด ${err.tries} ครั้ง\nถ้าไม่ใช่เจ้าของบัญชี แปลว่ารหัสผ่านหลุดแล้ว — เปลี่ยนรหัสผ่านทันที` });
      }
      return json(res, err.status || 400, { error: err.message, code: err.code === 'totp_wrong' ? err.code : undefined });
    }
  }
  if (p === '/api/logout' && req.method === 'POST') {
    const u = server ? auth.sessionUser(auth.cookieToken(req)) : null;
    auth.logout(auth.cookieToken(req));
    if (u) auth.audit(u, 'logout', { ip });
    return json(res, 200, { ok: true }, server ? { 'set-cookie': auth.clearCookie() } : {});
  }

  const user = userOf(req, url);
  if (!user) return json(res, 401, { error: server ? 'กรุณาเข้าสู่ระบบ' : 'unauthorized', login: server });
  const A = (action, opts = {}) => auth.audit(user, action, { ip, ...opts });

  if (p === '/api/me' && req.method === 'GET') return json(res, 200, { user: pubUser(user), perms: auth.permsOf(user) });
  if (p === '/api/me/password' && req.method === 'POST') {
    if (user.local) return json(res, 400, { error: 'แอป desktop ไม่มีรหัสผ่านผู้ใช้' });
    const { current, next } = await readJson(req, 8 * 1024);
    try {
      const u = await auth.changePassword(user, current, next, user.sid);
      A('password_change');
      return json(res, 200, { user: pubUser(u), perms: auth.permsOf(u) });
    } catch (err) {
      A('password_change', { ok: false, detail: err.message });
      return json(res, err.status || 400, { error: err.message });
    }
  }
  // รหัสผ่านชั่วคราว (admin สร้างให้ / รีเซ็ต) -> ต้องเปลี่ยนก่อนถึงจะใช้งานอื่นได้
  if (user.mustChange) return json(res, 403, { error: 'ต้องเปลี่ยนรหัสผ่านก่อนใช้งาน', code: 'must_change_password' });

  /* ---------- 2FA ของตัวเอง ---------- */
  if (p.startsWith('/api/me/2fa/') && req.method === 'POST') {
    if (user.local) return json(res, 400, { error: 'แอป desktop ไม่มีระบบ login' });
    const b = await readJson(req, 8 * 1024);
    const what = p.slice('/api/me/2fa/'.length);
    try {
      if (what === 'setup') return json(res, 200, await auth.setup2fa(user, b.password));
      if (what === 'enable') {
        const codes = auth.enable2fa(user, b.code);
        A('2fa_on');
        return json(res, 200, { codes });
      }
      if (what === 'disable') {
        await auth.disable2fa(user, b.password, b.code);
        A('2fa_off');
        return json(res, 200, { ok: true });
      }
    } catch (err) {
      A(what === 'disable' ? '2fa_off' : '2fa_on', { ok: false, detail: err.message });
      return json(res, err.status || 400, { error: err.message });
    }
    return json(res, 404, { error: 'not found' });
  }
  if (!user.local && !user.twofa && auth.require2fa()) return json(res, 403, { error: 'ต้องเปิด 2FA ก่อนใช้งาน', code: 'must_enable_2fa' });

  const need = permFor(req.method, p);
  if (!auth.can(user, need)) {
    if (write) A('denied', { target: `${req.method} ${p}`, ok: false });
    return json(res, 403, { error: `บทบาท ${auth.ROLES[user.role]?.label || user.role} ไม่มีสิทธิ์ทำรายการนี้` });
  }
  const scoped = auth.scopeOf(user) !== null;
  if (scoped && !SCOPED_ROUTES.some((re) => re.test(`${req.method === 'HEAD' ? 'GET' : req.method} ${p}`))) {
    if (write) A('denied', { target: `${req.method} ${p}`, ok: false });
    return json(res, 403, { error: 'บัญชีนี้จำกัดเฉพาะลูกค้าที่ดูแล — รายการนี้เกี่ยวกับทั้งระบบ' });
  }

  if (p === '/api/stream') {
    res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store', connection: 'keep-alive' });
    res.write('retry: 3000\n\n');
    clients.set(res, { user, checked: Date.now() });
    req.on('close', () => clients.delete(res));
    return;
  }

  if (p === '/api/info' && scoped) {
    // ไม่ส่งชื่อไฟล์ log / ปลายทางเว็บ / ช่องทางแจ้งเตือน ซึ่งเป็นข้อมูลของทั้งระบบ
    return json(res, 200, {
      serverMode: server,
      https: dashboardTls() || (server && Boolean(config.server.behindProxy)),
      version: VERSION,
      mode: config.sensor.mode,
      retentionDays: config.storage.retentionDays,
      startedAt: runtime.startedAt,
    });
  }
  if (p === '/api/info') {
    return json(res, 200, {
      serverMode: server,
      https: dashboardTls() || (server && Boolean(config.server.behindProxy)),
      version: VERSION,
      mode: config.sensor.mode,
      blockSeverity: config.sensor.blockSeverity,
      upstream: config.sensor.upstream,
      sensor: `http://${config.sensor.host}:${config.sensor.port}`,
      honeypot: config.honeypot.enabled ? trapList() : [],
      alertChannels: configuredChannels(),
      alertMinSeverity: config.alerts.minSeverity,
      logFiles: (config.logWatch.files || []).map((f) => (typeof f === 'string' ? f : f.path)),
      autoBlock: config.detection.autoBlock && config.sensor.mode === 'block',
      autoBlockScore: config.detection.autoBlockScore,
      autoBlockMinutes: config.detection.autoBlockMinutes,
      retentionDays: config.storage.retentionDays,
      // Node.js ที่รัน Sentinel เอง (แอป desktop มากับ Electron ซึ่งแก้ช่องโหว่แยกจากเลขรุ่น Node — เปลี่ยนเองไม่ได้)
      node: process.versions.electron ? null : evaluateNode(process.versions.node),
      ...runtime,
    });
  }

  // รายชื่อลูกค้าสำหรับตัวเลือกบนหน้าเว็บ — ผู้ใช้ที่จำกัดลูกค้าได้เฉพาะรายที่ดูแล
  if (p === '/api/customers' && req.method === 'GET') {
    const agents = listAgents().filter((a) => a.customer);
    const names = scoped ? auth.scopeOf(user) : new Set([...listKeys().map((k) => k.customer), ...agents.map((a) => a.customer), ...store.eventCustomers(), ...alertCustomers()]);
    const customers = [...names]
      .sort((a, b) => a.localeCompare(b, 'th'))
      .map((name) => {
        const own = agents.filter((a) => a.customer === name);
        return { name, agents: own.length, online: own.filter((a) => a.online).length };
      });
    return json(res, 200, { customers });
  }

  if (p === '/api/overview') {
    const r = rangeOf(url);
    const customers = customersFor(user, url);
    const o = cachedOverview(r, customers);
    // รายการบล็อกเป็นของทั้งระบบ ไม่ได้แยกตามลูกค้า
    const all = customers === null ? { activeBlocks: store.listBlocks().length, blockedRequests: runtime.blockedRequests } : {};
    return json(res, 200, { range: url.searchParams.get('range') || '24h', ...all, ...o });
  }

  if (p === '/api/events' && req.method === 'GET') {
    const r = rangeOf(url);
    const s = url.searchParams;
    const list = store.listEvents({ since: r.since, severity: s.get('severity'), type: s.get('type'), ip: s.get('ip'), q: s.get('q'), customers: customersFor(user, url), limit: s.get('limit') || 100, offset: s.get('offset') || 0 });
    return json(res, 200, { ...list, rows: list.rows.map(withKev) });
  }

  const m = /^\/api\/events\/(\d+)$/.exec(p);
  if (m) {
    const e = store.getEvent(Number(m[1]));
    if (!e || !auth.inScope(user, e.customer)) return json(res, 404, { error: 'not found' });
    // คะแนน/สถานะบล็อกของ IP รวมจากทุกลูกค้า — ไม่ส่งให้ผู้ใช้ที่จำกัดลูกค้า
    const ipInfo = scoped ? {} : { blocked: store.isBlocked(e.ip), ipScore: Math.round(currentScore(e.ip)) };
    return json(res, 200, { event: e, mitre: mitreFor(e), defense: defenseFor(e.type), cves: cveReport(cvesForRules(e.rules)), kevLoaded: kevLoaded(), ...ipInfo });
  }

  if (p === '/api/export.csv') {
    const r = rangeOf(url);
    const rows = store.eventsCsv(r.since, customersFor(user, url));
    const cols = ['id', 'ts', 'ip', 'method', 'path', 'query', 'type', 'severity', 'score', 'action', 'status', 'customer', 'source', 'ua', 'evidence', 'mitre'];
    for (const r0 of rows) r0.mitre = mitreFor({ type: r0.type, rules: typeof r0.rules === 'string' ? JSON.parse(r0.rules || '[]') : r0.rules }).map((t) => t.id).join(' ');
    const cell = (v) => {
      let s = v == null ? '' : String(v);
      if (/^[=+\-@]/.test(s)) s = "'" + s; // กัน CSV/formula injection ตอนเปิดใน Excel
      return `"${s.replace(/"/g, '""')}"`;
    };
    const csv = '﻿' + [cols.join(','), ...rows.map((r0) => cols.map((c) => cell(c === 'ts' ? new Date(r0.ts).toISOString() : r0[c])).join(','))].join('\r\n');
    res.writeHead(200, { 'content-type': 'text/csv; charset=utf-8', 'content-disposition': 'attachment; filename="sentinel-events.csv"' });
    return res.end(csv);
  }

  if (p === '/api/blocks' && req.method === 'GET') return json(res, 200, store.listBlocks());
  if (p === '/api/blocks' && req.method === 'POST') {
    const b = await readJson(req);
    const bip = String(b.ip || '').trim();
    if (!/^[0-9a-fA-F:.]{3,45}$/.test(bip)) return json(res, 400, { error: 'IP ไม่ถูกต้อง' });
    const by = user.local ? '' : ` (โดย ${user.username})`;
    const block = store.addBlock(bip, String(b.reason || 'บล็อกด้วยตนเองจากแดชบอร์ด').slice(0, 200) + by, Number(b.minutes) || null, false);
    A('block', { target: bip, detail: b.minutes ? `${Number(b.minutes)} นาที` : 'ถาวร' });
    bus.emit('block', block);
    return json(res, 200, block);
  }
  const bm = /^\/api\/blocks\/(.+)$/.exec(p);
  if (bm && req.method === 'DELETE') {
    const bip = decodeURIComponent(bm[1]);
    const ok = store.removeBlock(bip);
    A('unblock', { target: bip });
    bus.emit('unblock', { ip: bip });
    return json(res, 200, { ok });
  }

  // key กลางส่งให้เฉพาะคนที่มีสิทธิ์จัดการ agent (ใช้สร้างคำสั่งติดตั้ง)
  const collectorView = () => ({
    ...collectorStatus(),
    sharedKey: sharedKeyEnabled(),
    apiKey: !scoped && auth.can(user, 'agents') && sharedKeyEnabled() ? config.ingest.apiKey : '',
    agents: listAgents()
      .filter((a) => auth.inScope(user, a.customer))
      .map(({ software, ...a }) => ({ ...a, software: software && { off: software.off, at: software.at, items: config.inventory?.enabled === false ? [] : evaluate(software) } })),
  });
  if (p === '/api/collector' && req.method === 'GET') return json(res, 200, collectorView());
  if (p === '/api/collector' && req.method === 'POST') {
    const { enabled } = await readJson(req);
    await setCollectorEnabled(Boolean(enabled));
    A('collector', { detail: enabled ? 'เปิดรับข้อมูล' : 'ปิดรับข้อมูล' });
    return json(res, 200, collectorView());
  }
  const am = /^\/api\/agents\/(.+)$/.exec(p);
  if (am && req.method === 'DELETE') {
    const name = decodeURIComponent(am[1]);
    const a = listAgents().find((x) => x.name === name);
    if (!a || !auth.inScope(user, a.customer)) return json(res, 404, { error: 'ไม่พบ agent นี้' });
    A('agent_remove', { target: name });
    return json(res, 200, { ok: removeAgent(name) });
  }

  /* ---------- API key ของลูกค้า ---------- */
  if (p === '/api/keys' && req.method === 'GET') return json(res, 200, { sharedKey: sharedKeyEnabled(), keys: listKeys().filter((k) => auth.inScope(user, k.customer)) });
  if (p === '/api/keys' && req.method === 'POST') {
    const { customer, label } = await readJson(req, 8 * 1024);
    if (!auth.inScope(user, cleanCustomer(customer))) return json(res, 403, { error: 'บัญชีของคุณไม่ได้ดูแลลูกค้ารายนี้ — ให้ admin เพิ่มให้ก่อน' });
    const k = createKey(customer, label, user.username);
    A('key_create', { target: k.customer, detail: `${k.prefix}… ${k.label}`.trim() });
    return json(res, 200, k); // key เต็มแสดงครั้งเดียว — ระบบเก็บแค่ hash
  }
  // ไฟล์ agent ที่ฝัง key ถูกสร้างในเบราว์เซอร์ (server ไม่มี key เต็ม) — ตรงนี้แค่บันทึกว่าใครดาวน์โหลดของลูกค้าไหน
  if (p === '/api/keys/download' && req.method === 'POST') {
    const { customer } = await readJson(req, 4096);
    if (!auth.inScope(user, customer)) return json(res, 403, { error: 'บัญชีของคุณไม่ได้ดูแลลูกค้ารายนี้' });
    A('agent_download', { target: String(customer || '').slice(0, 40) || 'key กลาง', detail: 'ดาวน์โหลด agent ที่ฝัง API key' });
    return json(res, 200, { ok: true });
  }
  if (p === '/api/keys/shared' && req.method === 'POST') {
    const { enabled } = await readJson(req, 4096);
    updateConfig(['ingest', 'sharedKey'], Boolean(enabled));
    A('shared_key', { detail: enabled ? 'เปิดใช้ key กลาง' : 'ปิด key กลาง (รับเฉพาะ key ของลูกค้า)' });
    bus.emit('config', { keys: true });
    return json(res, 200, { sharedKey: sharedKeyEnabled() });
  }
  if (p === '/api/keys/shared/rotate' && req.method === 'POST') {
    updateConfig(['ingest', 'apiKey'], crypto.randomBytes(24).toString('base64url'));
    A('shared_key_rotate', { detail: 'สร้าง key กลางใหม่ — agent ที่ใช้ key เดิมจะส่งข้อมูลไม่ได้จนกว่าจะติดตั้งด้วย key ใหม่' });
    bus.emit('config', { keys: true });
    return json(res, 200, collectorView());
  }
  const km = /^\/api\/keys\/(\d+)$/.exec(p);
  if (km && !auth.inScope(user, getKey(Number(km[1]))?.customer)) return json(res, 404, { error: 'ไม่พบ key' });
  if (km && req.method === 'POST') {
    const { disabled } = await readJson(req, 4096);
    const k = setKeyDisabled(Number(km[1]), Boolean(disabled));
    if (!k) return json(res, 404, { error: 'ไม่พบ key' });
    A(disabled ? 'key_disable' : 'key_enable', { target: k.customer, detail: `${k.prefix}…` });
    return json(res, 200, k);
  }
  if (km && req.method === 'DELETE') {
    const k = deleteKey(Number(km[1]));
    if (!k) return json(res, 404, { error: 'ไม่พบ key' });
    A('key_delete', { target: k.customer, detail: `${k.prefix}…` });
    return json(res, 200, { ok: true });
  }

  /* ---------- ผู้ใช้ + audit log (โหมด server) ---------- */
  if (p === '/api/audit' && req.method === 'GET') {
    const sp = url.searchParams;
    return json(res, 200, auth.listAudit({ limit: sp.get('limit') || 100, offset: sp.get('offset') || 0, user: sp.get('user') || '', action: sp.get('action') || '' }));
  }
  if (p.startsWith('/api/users')) {
    if (!server) return json(res, 400, { error: 'จัดการผู้ใช้ได้เฉพาะโหมด server (เวอร์ชัน Web)' });
    if (p === '/api/users' && req.method === 'GET') return json(res, 200, { users: auth.listUsers(), roles: ROLE_INFO, require2fa: auth.require2fa() });
    try {
      if (p === '/api/users' && req.method === 'POST') {
        const { username, role, customers } = await readJson(req, 64 * 1024);
        const r = await auth.createUser(username, role, customers);
        A('user_create', { target: r.user.username, detail: `บทบาท ${auth.ROLES[role].label}${r.user.customers ? `, ลูกค้า: ${r.user.customers.join(', ')}` : ''}` });
        return json(res, 200, r); // รหัสผ่านชั่วคราว แสดงครั้งเดียว
      }
      if (p === '/api/users/require-2fa' && req.method === 'POST') {
        const { enabled } = await readJson(req, 4096);
        const on = auth.setRequire2fa(Boolean(enabled), user);
        A('2fa_require', { detail: on ? 'บังคับทุกคน' : 'ไม่บังคับ' });
        return json(res, 200, { require2fa: on });
      }
      const um = /^\/api\/users\/(\d+)(\/reset|\/2fa-off)?$/.exec(p);
      if (um && um[2] === '/2fa-off' && req.method === 'POST') {
        const u = auth.reset2fa(Number(um[1]), user);
        A('2fa_reset', { target: u.username });
        return json(res, 200, u);
      }
      if (um && um[2] && req.method === 'POST') {
        const r = await auth.resetPassword(Number(um[1]));
        A('user_reset', { target: r.user.username });
        return json(res, 200, r);
      }
      if (um && req.method === 'POST') {
        const b = await readJson(req, 64 * 1024);
        const u = auth.updateUser(Number(um[1]), { role: b.role, disabled: b.disabled, customers: b.customers }, user);
        A('user_update', { target: u.username, detail: [b.role !== undefined && `บทบาท ${auth.ROLES[u.role].label}`, b.disabled !== undefined && (u.disabled ? 'ระงับบัญชี' : 'เปิดใช้บัญชี'), b.customers !== undefined && `ลูกค้า: ${u.customers ? u.customers.join(', ') : 'ทุกลูกค้า'}`].filter(Boolean).join(', ') });
        return json(res, 200, u);
      }
      if (um && req.method === 'DELETE') {
        const u = auth.deleteUser(Number(um[1]), user);
        A('user_delete', { target: u.username });
        return json(res, 200, { ok: true });
      }
    } catch (err) {
      return json(res, err.status || 400, { error: err.message });
    }
    return json(res, 404, { error: 'not found' });
  }

  if (p === '/api/mode' && req.method === 'POST') {
    const { mode } = await readJson(req);
    if (mode !== 'block' && mode !== 'monitor') return json(res, 400, { error: 'mode ต้องเป็น block หรือ monitor' });
    updateConfig(['sensor', 'mode'], mode);
    A('mode', { detail: mode === 'block' ? 'บล็อกอัตโนมัติ' : 'เฝ้าดูอย่างเดียว' });
    bus.emit('config', { mode });
    return json(res, 200, { mode });
  }

  /* ---------- ตรวจความปลอดภัยเว็บ ---------- */
  // ผลตรวจผูกกับ URL ไม่ได้ผูกกับลูกค้า -> ผู้ใช้ที่จำกัดลูกค้าเห็นเฉพาะผลที่ตัวเองตรวจ
  const scanBy = { by: user.username, ownOnly: scoped };
  const scanOf = (id) => {
    const s = getScan(Number(id));
    return s && (!scoped || s.created_by === user.username) ? s : null;
  };
  if (p === '/api/scan/check' && req.method === 'POST') {
    const { url: target } = await readJson(req);
    A('scan_check', { target: String(target || '').slice(0, 300) });
    try {
      return json(res, 200, saveScan(await checkSite(target), scanBy));
    } catch (e) {
      return json(res, 400, { error: `เปิดหน้าเว็บไม่ได้: ${e.code === 'ECONNREFUSED' ? 'ไม่มีเว็บเปิดอยู่ที่ URL นี้ (ลืมรัน npm run dev หรือเปล่า?)' : e.message}` });
    }
  }
  if (p === '/api/scan/zap' && req.method === 'POST') {
    const { content } = await readJson(req, 30 * 1024 * 1024);
    A('scan_zap');
    try {
      return json(res, 200, saveScan(parseZapReport(content), scanBy));
    } catch (e) {
      return json(res, 400, { error: e.message });
    }
  }
  // รายงานพร้อมพิมพ์ / บันทึก PDF
  const rm = /^\/report\/scan\/(\d+)$/.exec(p);
  if (rm && req.method === 'GET') {
    const s = scanOf(rm[1]);
    if (!s) return json(res, 404, { error: 'not found' });
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'" });
    return res.end(renderScanReport(s));
  }
  if (p === '/api/session' && req.method === 'GET') return json(res, 200, sessionStatus());
  if (p === '/api/session/start' && req.method === 'POST') {
    const { url: target } = await readJson(req);
    A('session_start', { target: String(target || '').slice(0, 300) });
    try {
      return json(res, 200, await startSession(target));
    } catch (e) {
      return json(res, 400, { error: `เริ่มเฝ้าไม่ได้: ${e.message}` });
    }
  }
  if (p === '/api/session/stop' && req.method === 'POST') {
    A('session_stop');
    return json(res, 200, (await stopSession()) || { active: false });
  }
  if (p === '/api/scans' && req.method === 'GET') return json(res, 200, { rows: listScans({ by: scoped ? user.username : null }), kb: KB });
  const sm = /^\/api\/scans\/(\d+)$/.exec(p);
  if (sm && req.method === 'GET') {
    const s = scanOf(sm[1]);
    return s ? json(res, 200, s) : json(res, 404, { error: 'not found' });
  }
  if (sm && req.method === 'DELETE') {
    if (!scanOf(sm[1])) return json(res, 404, { error: 'not found' });
    A('scan_delete', { target: sm[1] });
    return json(res, 200, { ok: deleteScan(Number(sm[1])) });
  }

  if (p === '/api/whatsnew' && req.method === 'GET') return json(res, 200, whatsNew((perm) => auth.can(user, perm), server));
  if (p === '/api/defense') return json(res, 200, DEFENSE);
  if (p === '/api/kev' && req.method === 'GET') return json(res, 200, kevStatus());
  if (p === '/api/kev/refresh' && req.method === 'POST') return json(res, 200, await refreshKev({ force: true }));
  if (p === '/api/vulns' && req.method === 'GET') {
    const sp = url.searchParams;
    const view = ['mine', 'exploited', 'notable', 'all'].includes(sp.get('view')) ? sp.get('view') : 'mine';
    return json(res, 200, listVulns({ view, q: sp.get('q') || '', limit: Math.min(Number(sp.get('limit')) || 200, 1000), offset: Math.max(0, Number(sp.get('offset')) || 0), sort: sp.get('sort') === 'latest' ? 'latest' : 'risk' }));
  }
  if (p === '/api/vulns/refresh' && req.method === 'POST') {
    refreshVulnFeed({ force: true }); // NVD ใช้เวลาหลายวินาที — ผลส่งมาทาง SSE (vulnfeed)
    return json(res, 200, vulnStatus());
  }
  if (p === '/api/vulns/read' && req.method === 'POST') return json(res, 200, markVulnsRead());
  if (p === '/api/vulns/watch' && req.method === 'POST') {
    const { words } = await readJson(req);
    if (!Array.isArray(words)) return json(res, 400, { error: 'words ต้องเป็นรายการ' });
    const clean = [...new Set(words.map((w) => String(w).trim().slice(0, 60)).filter(Boolean))].slice(0, 50);
    updateConfig(['vulnFeed', 'watch'], clean);
    A('vuln_watch', { detail: clean.join(', ') });
    return json(res, 200, { ok: true, watch: clean });
  }
  if (p === '/api/exploit' && req.method === 'GET') {
    // ปิดการยิงทดสอบอยู่ -> ไม่ต้องหา nuclei: บน Windows การลองเปิดไฟล์ที่ไม่มีอยู่อาจทำให้ทั้งระบบหยุดตอบหลายวินาที
    if (exploitStatus().enabled) await detectNuclei();
    return json(res, 200, exploitStatus());
  }
  if (p === '/api/exploit/run' && req.method === 'POST') {
    const { target, confirm, cves } = await readJson(req);
    try {
      const scan = await runExploitScan(target, { confirm: confirm === true, by: user.local ? 'dashboard' : user.username, cves: Array.isArray(cves) ? cves : [] });
      A('exploit_run', { target: String(target || '').slice(0, 300), detail: Array.isArray(cves) && cves.length ? cves.slice(0, 20).join(' ') : '' });
      return json(res, 200, scan);
    } catch (e) {
      A('exploit_run', { target: String(target || '').slice(0, 300), ok: false, detail: e.message });
      return json(res, 400, { error: e.message });
    }
  }
  if (p === '/api/exploit/stop' && req.method === 'POST') {
    A('exploit_stop');
    return json(res, 200, { stopped: stopExploitScan() });
  }
  if (p === '/api/test-alert' && req.method === 'POST') {
    const b = await readJson(req).catch(() => ({}));
    const channel = typeof b.channel === 'string' ? b.channel : undefined;
    const customer = typeof b.customer === 'string' ? b.customer : '';
    A('alert_test', { target: channel || 'ทุกช่องทาง', detail: customer && `ลูกค้า ${customer}` });
    return json(res, 200, await testAlert(channel, customer));
  }
  /* ---------- สำรองข้อมูล ---------- */
  if (p === '/api/backup' && req.method === 'GET') return json(res, 200, { ...backupStatus(), files: listBackups().slice(0, 10) });
  if (p === '/api/backup/run' && req.method === 'POST') {
    try {
      const st = await runBackup();
      A('backup_run', { detail: st.last?.file });
      return json(res, 200, { ...st, files: listBackups().slice(0, 10) });
    } catch (err) {
      A('backup_run', { ok: false, detail: err.message });
      return json(res, 500, { error: err.message });
    }
  }

  if (p === '/api/alerts' && req.method === 'GET') return json(res, 200, alertSettings());
  if (p === '/api/alerts' && req.method === 'POST') {
    // บังคับ JSON: เว็บอื่นส่งฟอร์มข้ามโดเมนมาแก้ปลายทางแจ้งเตือนไม่ได้ (เบราว์เซอร์ต้องขอ preflight ก่อน ซึ่งเราไม่อนุญาต)
    if (!String(req.headers['content-type'] || '').startsWith('application/json')) return json(res, 415, { error: 'ต้องส่งเป็น JSON' });
    try {
      const body = await readJson(req);
      const st = saveAlertSettings(body);
      // บันทึกแค่ว่าแก้ช่องทางไหน — ไม่บันทึกค่า (มี secret)
      A('alerts_save', { target: typeof body.customer === 'string' ? body.customer : '', detail: [...Object.keys(body.channels || {}), ...(body.clear || []).map((c) => `ลบ ${c}`), (body.minSeverity || body.agentSilentMin !== undefined) && 'ค่ารวม', body.only !== undefined && (body.only ? 'ส่งเฉพาะช่องทางของลูกค้า' : 'ส่งช่องทางกลางด้วย'), body.remove && 'ลบช่องทางของลูกค้าทั้งหมด'].filter(Boolean).join(', ') });
      bus.emit('config', { alerts: true });
      return json(res, 200, st);
    } catch (err) {
      return json(res, 400, { error: err.message });
    }
  }

  return json(res, 404, { error: 'not found' });
}

export function startDashboard() {
  const server = createWebServer(
    (req, res) => {
      route(req, res).catch((err) => {
        console.error('[dashboard] error:', err.message);
        if (!res.headersSent) json(res, err.status || 400, { error: err.message });
      });
    },
    { dashboard: true },
  );
  server.listen(config.dashboard.port, config.dashboard.host);
  return server;
}
