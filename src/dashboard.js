// แดชบอร์ด + API: ดูประวัติ, สถิติ, จัดการบล็อก, รับเหตุการณ์จากแอปอื่น (ingest), สตรีมสด (SSE)
import http from 'node:http';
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
import { configuredChannels, testAlert, alertSettings, saveAlertSettings } from './alerts.js';
import { trapList } from './honeypot.js';
import { collectorStatus, setCollectorEnabled } from './collector.js';
import { listAgents, removeAgent } from './agents.js';
import { checkSite, parseZapReport, saveScan, listScans, getScan, deleteScan, KB } from './scans.js';
import { startSession, stopSession, sessionStatus } from './session.js';
import { renderScanReport } from './report.js';
import { listVulns, markVulnsRead, refreshVulnFeed, vulnStatus } from './vulnfeed.js';
import { exploitStatus, runExploitScan, stopExploitScan, detectNuclei } from './exploit.js';

const PUBLIC = path.join(ROOT, 'public');
const STATIC = { '/': 'index.html', '/app.js': 'app.js', '/style.css': 'style.css' };
const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css' };

const RANGES = {
  '1h': { ms: 3600_000, bucket: 5 * 60_000 },
  '24h': { ms: 24 * 3600_000, bucket: 3600_000 },
  '7d': { ms: 7 * 24 * 3600_000, bucket: 6 * 3600_000 },
  '30d': { ms: 30 * 24 * 3600_000, bucket: 24 * 3600_000 },
};

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

function json(res, status, data) {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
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

function authorized(req, url) {
  const token = config.dashboard.token;
  if (!token) return true;
  return safeEqual(req.headers['x-sentinel-token'] || url.searchParams.get('token') || '', token);
}

function rangeOf(url) {
  const r = RANGES[url.searchParams.get('range')] || RANGES['24h'];
  return { ...r, since: Date.now() - r.ms };
}

/* ---------- SSE ---------- */
const clients = new Set();
function broadcast(kind, data) {
  const msg = `event: ${kind}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const res of clients) res.write(msg);
}
// kev = CVE ของการโจมตีนี้ที่อยู่ในรายการ CISA KEV (ใช้แสดงป้ายในตาราง)
const withKev = (e) => ({ ...e, kev: cvesForRules(e.rules).filter((c) => kevEntry(c)) });
bus.on('event', (e) => broadcast('event', withKev(e)));
bus.on('block', (b) => broadcast('block', b));
bus.on('unblock', (b) => broadcast('unblock', b));
bus.on('config', (c) => broadcast('config', c));
bus.on('agent', (a) => broadcast('agent', a));
bus.on('session', (st) => broadcast('session', st));
bus.on('vulnfeed', (v) => broadcast('vulnfeed', v));
bus.on('sigfeed', (s) => broadcast('sigfeed', s));
bus.on('exploit', (e) => broadcast('exploit', e));
setInterval(() => {
  for (const res of clients) res.write(': ping\n\n');
}, 25_000).unref();

/* ---------- ingest: รับเหตุการณ์จากแอปอื่น ---------- */
export function ingestOne(item, appName) {
  const ip = String(item.ip || 'unknown');
  const source = `app:${String(item.source || appName || 'external').slice(0, 40)}`;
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
async function route(req, res) {
  const url = new URL(req.url, 'http://dashboard.local');
  const p = url.pathname;

  // ไฟล์ agent สำหรับนำไปวางบน server
  if (req.method === 'GET' && p === '/agent/sentinel-agent.ps1') {
    res.writeHead(200, {
      'content-type': 'application/octet-stream',
      'content-disposition': 'attachment; filename="sentinel-agent.ps1"',
      'cache-control': 'no-store',
    });
    return fs.createReadStream(path.join(ROOT, 'agent', 'sentinel-agent.ps1')).pipe(res);
  }

  if (req.method === 'GET' && STATIC[p]) {
    const file = path.join(PUBLIC, STATIC[p]);
    res.writeHead(200, { 'content-type': `${MIME[path.extname(file)]}; charset=utf-8`, 'cache-control': 'no-cache' });
    return fs.createReadStream(file).pipe(res);
  }

  // API สำหรับแอปภายนอก ใช้ API key แยกจากแดชบอร์ด
  if (p === '/api/ingest' || p === '/api/check-ip') {
    const key = req.headers['x-api-key'] || '';
    if (!config.ingest.apiKey || !safeEqual(key, config.ingest.apiKey)) return json(res, 401, { error: 'invalid api key' });
    if (p === '/api/check-ip') {
      const ip = url.searchParams.get('ip') || '';
      return json(res, 200, { ip, blocked: store.isBlocked(ip), score: Math.round(currentScore(ip)) });
    }
    if (req.method !== 'POST') return json(res, 405, { error: 'POST only' });
    const body = await readJson(req);
    const items = Array.isArray(body) ? body.slice(0, 500) : [body];
    return json(res, 200, { ok: true, results: items.map((it) => ingestOne(it, req.headers['x-app-name'])) });
  }

  if (!p.startsWith('/api/') && !p.startsWith('/report/')) return json(res, 404, { error: 'not found' });
  if (!authorized(req, url)) return json(res, 401, { error: 'unauthorized' });

  if (p === '/api/stream') {
    res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store', connection: 'keep-alive' });
    res.write('retry: 3000\n\n');
    clients.add(res);
    req.on('close', () => clients.delete(res));
    return;
  }

  if (p === '/api/info') {
    return json(res, 200, {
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
      ...runtime,
    });
  }

  if (p === '/api/overview') {
    const r = rangeOf(url);
    const o = store.overview(r.since, r.bucket);
    return json(res, 200, { range: url.searchParams.get('range') || '24h', since: r.since, bucket: r.bucket, now: Date.now(), activeBlocks: store.listBlocks().length, blockedRequests: runtime.blockedRequests, ...o });
  }

  if (p === '/api/events' && req.method === 'GET') {
    const r = rangeOf(url);
    const s = url.searchParams;
    const list = store.listEvents({ since: r.since, severity: s.get('severity'), type: s.get('type'), ip: s.get('ip'), q: s.get('q'), limit: s.get('limit') || 100, offset: s.get('offset') || 0 });
    return json(res, 200, { ...list, rows: list.rows.map(withKev) });
  }

  const m = /^\/api\/events\/(\d+)$/.exec(p);
  if (m) {
    const e = store.getEvent(Number(m[1]));
    if (!e) return json(res, 404, { error: 'not found' });
    return json(res, 200, { event: e, mitre: mitreFor(e), defense: defenseFor(e.type), cves: cveReport(cvesForRules(e.rules)), kevLoaded: kevLoaded(), blocked: store.isBlocked(e.ip), ipScore: Math.round(currentScore(e.ip)) });
  }

  if (p === '/api/export.csv') {
    const r = rangeOf(url);
    const rows = store.eventsCsv(r.since);
    const cols = ['id', 'ts', 'ip', 'method', 'path', 'query', 'type', 'severity', 'score', 'action', 'status', 'source', 'ua', 'evidence', 'mitre'];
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
    const ip = String(b.ip || '').trim();
    if (!/^[0-9a-fA-F:.]{3,45}$/.test(ip)) return json(res, 400, { error: 'IP ไม่ถูกต้อง' });
    const block = store.addBlock(ip, b.reason || 'บล็อกด้วยตนเองจากแดชบอร์ด', Number(b.minutes) || null, false);
    bus.emit('block', block);
    return json(res, 200, block);
  }
  const bm = /^\/api\/blocks\/(.+)$/.exec(p);
  if (bm && req.method === 'DELETE') {
    const ip = decodeURIComponent(bm[1]);
    const ok = store.removeBlock(ip);
    bus.emit('unblock', { ip });
    return json(res, 200, { ok });
  }

  if (p === '/api/collector' && req.method === 'GET') {
    return json(res, 200, { ...collectorStatus(), apiKey: config.ingest.apiKey, agents: listAgents() });
  }
  if (p === '/api/collector' && req.method === 'POST') {
    const { enabled } = await readJson(req);
    const st = await setCollectorEnabled(Boolean(enabled));
    return json(res, 200, { ...st, apiKey: config.ingest.apiKey, agents: listAgents() });
  }
  const am = /^\/api\/agents\/(.+)$/.exec(p);
  if (am && req.method === 'DELETE') {
    return json(res, 200, { ok: removeAgent(decodeURIComponent(am[1])) });
  }

  if (p === '/api/mode' && req.method === 'POST') {
    const { mode } = await readJson(req);
    if (mode !== 'block' && mode !== 'monitor') return json(res, 400, { error: 'mode ต้องเป็น block หรือ monitor' });
    updateConfig(['sensor', 'mode'], mode);
    bus.emit('config', { mode });
    return json(res, 200, { mode });
  }

  /* ---------- ตรวจความปลอดภัยเว็บ ---------- */
  if (p === '/api/scan/check' && req.method === 'POST') {
    const { url: target } = await readJson(req);
    try {
      return json(res, 200, saveScan(await checkSite(target)));
    } catch (e) {
      return json(res, 400, { error: `เปิดหน้าเว็บไม่ได้: ${e.code === 'ECONNREFUSED' ? 'ไม่มีเว็บเปิดอยู่ที่ URL นี้ (ลืมรัน npm run dev หรือเปล่า?)' : e.message}` });
    }
  }
  if (p === '/api/scan/zap' && req.method === 'POST') {
    const { content } = await readJson(req, 30 * 1024 * 1024);
    try {
      return json(res, 200, saveScan(parseZapReport(content)));
    } catch (e) {
      return json(res, 400, { error: e.message });
    }
  }
  // รายงานพร้อมพิมพ์ / บันทึก PDF
  const rm = /^\/report\/scan\/(\d+)$/.exec(p);
  if (rm && req.method === 'GET') {
    const s = getScan(Number(rm[1]));
    if (!s) return json(res, 404, { error: 'not found' });
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'" });
    return res.end(renderScanReport(s));
  }
  if (p === '/api/session' && req.method === 'GET') return json(res, 200, sessionStatus());
  if (p === '/api/session/start' && req.method === 'POST') {
    const { url: target } = await readJson(req);
    try {
      return json(res, 200, await startSession(target));
    } catch (e) {
      return json(res, 400, { error: `เริ่มเฝ้าไม่ได้: ${e.message}` });
    }
  }
  if (p === '/api/session/stop' && req.method === 'POST') return json(res, 200, (await stopSession()) || { active: false });
  if (p === '/api/scans' && req.method === 'GET') return json(res, 200, { rows: listScans(), kb: KB });
  const sm = /^\/api\/scans\/(\d+)$/.exec(p);
  if (sm && req.method === 'GET') {
    const s = getScan(Number(sm[1]));
    return s ? json(res, 200, s) : json(res, 404, { error: 'not found' });
  }
  if (sm && req.method === 'DELETE') return json(res, 200, { ok: deleteScan(Number(sm[1])) });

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
    return json(res, 200, { ok: true, watch: clean });
  }
  if (p === '/api/exploit' && req.method === 'GET') {
    await detectNuclei();
    return json(res, 200, exploitStatus());
  }
  if (p === '/api/exploit/run' && req.method === 'POST') {
    const { target, confirm, cves } = await readJson(req);
    try {
      const scan = await runExploitScan(target, { confirm: confirm === true, by: 'dashboard', cves: Array.isArray(cves) ? cves : [] });
      return json(res, 200, scan);
    } catch (e) {
      return json(res, 400, { error: e.message });
    }
  }
  if (p === '/api/exploit/stop' && req.method === 'POST') return json(res, 200, { stopped: stopExploitScan() });
  if (p === '/api/test-alert' && req.method === 'POST') {
    const { channel } = await readJson(req).catch(() => ({}));
    return json(res, 200, await testAlert(typeof channel === 'string' ? channel : undefined));
  }
  if (p === '/api/alerts' && req.method === 'GET') return json(res, 200, alertSettings());
  if (p === '/api/alerts' && req.method === 'POST') {
    // บังคับ JSON: เว็บอื่นส่งฟอร์มข้ามโดเมนมาแก้ปลายทางแจ้งเตือนไม่ได้ (เบราว์เซอร์ต้องขอ preflight ก่อน ซึ่งเราไม่อนุญาต)
    if (!String(req.headers['content-type'] || '').startsWith('application/json')) return json(res, 415, { error: 'ต้องส่งเป็น JSON' });
    try {
      const st = saveAlertSettings(await readJson(req));
      bus.emit('config', { alerts: true });
      return json(res, 200, st);
    } catch (err) {
      return json(res, 400, { error: err.message });
    }
  }

  return json(res, 404, { error: 'not found' });
}

export function startDashboard() {
  const server = http.createServer((req, res) => {
    route(req, res).catch((err) => {
      console.error('[dashboard] error:', err.message);
      if (!res.headersSent) json(res, 400, { error: err.message });
    });
  });
  server.listen(config.dashboard.port, config.dashboard.host);
  return server;
}
