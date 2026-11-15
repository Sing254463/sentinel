// เฝ้าขณะใช้งาน: เปิดตัวดักจับอีกตัว (โหมดเฝ้าดูอย่างเดียว) ไว้หน้าเว็บที่ผู้ใช้เลือก
// ผู้ใช้เปิดเว็บผ่านตัวนี้แล้วใช้งานตามปกติ -> ตรวจ header ทุกหน้า, จับการโจมตีในทุกคำขอ,
// และดูว่าเว็บตอบอย่างไร (เช่น พัง 500 หลังกรอกข้อมูลแปลกๆ = สัญญาณของช่องโหว่)
import { startSensor } from './sensor.js';
import { headerFindings, finalize, saveScan, attachCves, KB } from './scans.js';
import { cvesForRules } from './detector.js';
import { DEFENSE } from './defense.js';
import { bus } from './bus.js';

const PORTS = [8090, 8091, 8092, 8093, 8094, 8095, 8096, 8097, 8098, 8099];
const SEV = { critical: 'high', high: 'high', medium: 'medium', low: 'low' };
let s = null;
let emitTimer = null;

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('listening', resolve);
    server.once('error', reject);
  });
}

function kindOf(headers) {
  const ct = String(headers['content-type'] || '');
  if (ct.includes('text/html')) return 'page';
  if (ct.includes('json')) return 'api';
  return 'asset';
}

function emitSoon() {
  if (emitTimer) return;
  emitTimer = setTimeout(() => {
    emitTimer = null;
    bus.emit('session', sessionStatus());
  }, 700);
}

function onResponse({ method, url, status, headers }) {
  if (!s) return;
  s.requests++;
  const path = url.split('?')[0];
  const kind = kindOf(headers);
  if (kind !== 'asset' || status >= 400) {
    const key = `${method} ${path}`;
    const p = s.pages.get(key) || { method, path, kind, count: 0 };
    p.count++;
    p.status = status;
    p.ts = Date.now();
    s.pages.delete(key); // ให้หน้าที่เพิ่งเปิดอยู่ท้ายสุด
    s.pages.set(key, p);
  }
  const found = headerFindings(headers, { isHttps: s.isHttps, document: kind === 'page' }).filter((f) => f.severity !== 'pass');
  if (status >= 500) found.push({ id: 'server-error', severity: 'medium', title: KB['server-error'].title, detail: `HTTP ${status}` });
  for (const f of found) {
    const k = `${f.id}|${f.title}|${f.evidence || ''}`;
    const it = s.issues.get(k) || { ...f, where: new Set() };
    it.where.add(`${method} ${path}${status >= 500 ? ` → ${status}` : ''}`);
    s.issues.set(k, it);
  }
  emitSoon();
}

bus.on('event', (e) => {
  if (!s || e.source !== 'session') return;
  s.attacks.push({ id: e.id, type: e.type, severity: e.severity, method: e.method, path: e.path, status: e.status, ts: e.ts, rules: (e.rules || []).map((r) => r.rule) });
  emitSoon();
});

export function sessionStatus() {
  if (!s) return { active: false };
  const issues = [...s.issues.values()];
  return {
    active: true,
    target: s.target,
    url: s.url,
    startedAt: s.startedAt,
    requests: s.requests,
    pageCount: [...s.pages.values()].filter((p) => p.kind === 'page').length,
    attacks: s.attacks.length,
    attackList: s.attacks.slice(-10).reverse(),
    issues: issues.map((f) => ({ id: f.id, severity: f.severity, title: f.title, count: f.where.size })).sort((a, b) => 'hml'.indexOf(a.severity[0]) - 'hml'.indexOf(b.severity[0])),
    recent: [...s.pages.values()].slice(-12).reverse(),
  };
}

async function reachable(origin) {
  try {
    await fetch(origin, { redirect: 'manual', signal: AbortSignal.timeout(6000) });
  } catch (err) {
    const code = err.cause?.code || err.code || '';
    if (code === 'ECONNREFUSED') throw new Error('ไม่มีเว็บเปิดอยู่ที่ URL นี้ (ลืมรัน npm run dev หรือเปล่า?)');
    if (code === 'ENOTFOUND') throw new Error('หาเว็บนี้ไม่เจอ (ชื่อเว็บผิด หรือไม่ได้ต่อเครือข่ายนั้น)');
    if (err.name === 'TimeoutError') throw new Error('เว็บไม่ตอบภายใน 6 วินาที');
    // ปัญหาใบรับรองฯลฯ ไม่ถือว่าเปิดไม่ได้ -> ให้ตัวดักจับลองเอง
  }
}

export async function startSession(input) {
  if (s) await stopSession();
  let raw = String(input || '').trim();
  if (!/^https?:\/\//i.test(raw)) raw = 'http://' + raw;
  let u;
  try {
    u = new URL(raw);
  } catch {
    throw new Error('URL ไม่ถูกต้อง');
  }
  if (!/^https?:$/.test(u.protocol)) throw new Error('รองรับเฉพาะ http และ https');
  await reachable(u.origin);

  let server = null;
  let port = 0;
  for (const p of PORTS) {
    const publicOrigin = `http://127.0.0.1:${p}`;
    const srv = startSensor({ port: p, host: '127.0.0.1', upstream: u.origin, mode: 'monitor', source: 'session', honeypot: false, flood: false, publicOrigin, onResponse });
    try {
      await listen(srv);
      server = srv;
      port = p;
      break;
    } catch (err) {
      srv.close();
      if (err.code !== 'EADDRINUSE') throw err;
    }
  }
  if (!server) throw new Error(`พอร์ต ${PORTS[0]}–${PORTS.at(-1)} ถูกใช้หมด`);

  s = {
    server,
    target: u.origin + (u.pathname === '/' ? '' : u.pathname),
    url: `http://127.0.0.1:${port}${u.pathname}${u.search}`,
    isHttps: u.protocol === 'https:',
    startedAt: Date.now(),
    requests: 0,
    pages: new Map(),
    issues: new Map(),
    attacks: [],
  };
  bus.emit('session', sessionStatus());
  return sessionStatus();
}

export async function stopSession() {
  if (!s) return null;
  const cur = s;
  s = null;
  clearTimeout(emitTimer);
  emitTimer = null;
  cur.server.close();
  cur.server.closeAllConnections?.();

  const findings = [...cur.issues.values()].map(({ where, ...f }) => ({
    ...f,
    urls: [...where].slice(0, 20),
    count: where.size,
    detail: `พบใน ${where.size} หน้า/คำขอ`,
  }));

  // การโจมตีที่ตรวจพบระหว่างใช้งาน (เช่น ผู้ใช้ลองกรอกข้อมูลแปลกๆ) -> ดูว่าเว็บรับมืออย่างไร
  const byType = new Map();
  for (const a of cur.attacks) {
    const g = byType.get(a.type) || { list: [], crashed: [] };
    g.list.push(a);
    if (a.status >= 500) g.crashed.push(a);
    byType.set(a.type, g);
  }
  for (const [type, g] of byType) {
    const d = DEFENSE[type];
    const label = d?.label || type;
    const worst = g.list.reduce((m, a) => (['low', 'medium', 'high', 'critical'].indexOf(a.severity) > ['low', 'medium', 'high', 'critical'].indexOf(m) ? a.severity : m), 'low');
    const cves = cvesForRules(g.list.flatMap((a) => a.rules || []));
    findings.push(attachCves(
      g.crashed.length
        ? {
            id: type,
            attack: type,
            severity: 'high',
            title: `${label}: เว็บพัง (5xx) หลังได้รับข้อมูลแบบนี้`,
            detail: `${g.crashed.length} จาก ${g.list.length} ครั้ง — มีโอกาสเป็นช่องโหว่จริง ควรตรวจโค้ดหน้านี้`,
            why: d?.what || '',
            defend: d?.defend || null,
            refs: d?.refs || null,
            urls: [...new Set(g.crashed.map((a) => `${a.method} ${a.path} → ${a.status}`))].slice(0, 20),
            count: g.crashed.length,
          }
        : {
            id: type,
            attack: type,
            severity: 'info',
            title: `ตรวจพบ ${label} ${g.list.length} ครั้ง — เว็บไม่พัง`,
            detail: `ระดับสูงสุด: ${{ critical: 'วิกฤต', high: 'สูง', medium: 'กลาง', low: 'ต่ำ' }[worst]} · ดูรายละเอียดในประวัติการโจมตี`,
            why: 'Sentinel จับได้ว่ามีข้อมูลรูปแบบการโจมตีเข้ามา และเว็บไม่ได้ตอบ error — ยังไม่ได้แปลว่าปลอดภัย 100% ควรดูว่าข้อมูลนั้นแสดงผล/ถูกใช้อย่างไร',
            defend: d?.defend || null,
            refs: d?.refs || null,
            urls: [...new Set(g.list.map((a) => `${a.method} ${a.path} → ${a.status ?? '-'}`))].slice(0, 20),
            count: g.list.length,
          },
      cves,
    ));
  }

  const pages = [...cur.pages.values()];
  const result = finalize('session', cur.target, findings, {
    via: cur.url,
    startedAt: cur.startedAt,
    durationMs: Date.now() - cur.startedAt,
    requests: cur.requests,
    attacks: cur.attacks.length,
    pages: pages.slice(-200).map(({ method, path, kind, count, status }) => ({ method, path, kind, count, status })),
  });
  const saved = saveScan(result);
  bus.emit('session', { active: false, savedId: saved.id });
  return saved;
}
