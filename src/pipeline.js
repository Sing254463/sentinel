// จุดรวม: ทุกเหตุการณ์ผ่านที่นี่ -> บันทึก -> กระจายไปแดชบอร์ด -> แจ้งเตือน -> คิดคะแนน/บล็อกอัตโนมัติ
import { config } from './config.js';
import { bus } from './bus.js';
import * as store from './db.js';
import { SEV_SCORE } from './detector.js';
import { alertEvent, alertBlock } from './alerts.js';
import { labelOf } from './defense.js';

const SENSITIVE_KEYS = /(pass(?:word|wd)?|pwd|token|secret|api[_-]?key|authorization|credit|card|cvv)(["']?\s*[:=]\s*["']?)([^&"',}\s]+)/gi;

export function redact(s, max = 2000) {
  if (!s) return null;
  return String(s).replace(SENSITIVE_KEYS, '$1$2[redacted]').slice(0, max);
}

const KEEP_HEADERS = ['host', 'user-agent', 'referer', 'origin', 'content-type', 'content-length', 'accept-language', 'x-forwarded-for', 'cookie', 'authorization'];
export function pickHeaders(h = {}) {
  const out = {};
  for (const k of KEEP_HEADERS) {
    if (h[k] == null) continue;
    let v = Array.isArray(h[k]) ? h[k].join(', ') : String(h[k]);
    if (k === 'authorization') v = v.split(' ')[0] + ' [redacted]';
    out[k] = v.slice(0, 500);
  }
  return out;
}

/* ---------- คะแนนความเสี่ยงต่อ IP (ลดลงครึ่งหนึ่งทุก 10 นาที) ---------- */
const HALF_LIFE = 10 * 60_000;
const ipScore = new Map(); // ip -> { score, ts }

function addScore(ip, add, now) {
  const cur = ipScore.get(ip);
  const decayed = cur ? cur.score * Math.pow(0.5, (now - cur.ts) / HALF_LIFE) : 0;
  const score = decayed + add;
  ipScore.set(ip, { score, ts: now });
  return score;
}

setInterval(() => {
  const now = Date.now();
  for (const [ip, s] of ipScore) if (now - s.ts > 6 * HALF_LIFE) ipScore.delete(ip);
}, 60_000).unref();

export function isWhitelisted(ip) {
  return (config.detection.whitelist || []).includes(ip);
}

/**
 * บันทึกเหตุการณ์หนึ่งรายการ
 */
export function record(ev) {
  const e = {
    ts: ev.ts ?? Date.now(),
    ip: ev.ip || 'unknown',
    method: ev.method,
    host: ev.host,
    path: ev.path?.slice(0, 1000),
    query: ev.query?.slice(0, 2000),
    ua: ev.ua?.slice(0, 500),
    type: ev.type,
    severity: ev.severity,
    score: ev.score ?? SEV_SCORE[ev.severity] ?? 0,
    rules: ev.rules ?? [],
    evidence: ev.evidence ?? null,
    body: redact(ev.body),
    headers: ev.headers ?? {},
    action: ev.action ?? 'logged',
    status: ev.status ?? null,
    source: ev.source ?? 'sensor',
  };
  e.customer = store.customerOf(e.source); // '' = ไม่ได้มาจาก API key ของลูกค้า
  e.id = store.insertEvent(e);
  bus.emit('event', e);
  if (e.source !== 'session') alertEvent(e); // ตอนผู้ใช้ทดสอบเว็บตัวเอง ไม่ต้องส่ง LINE/Discord

  const score = addScore(e.ip, e.score, Date.now());
  const d = config.detection;
  // บล็อกอัตโนมัติมีผลเฉพาะทราฟฟิกที่ผ่านตัวดักจับ (sensor) หรือแอปที่ถามสถานะบล็อกผ่าน API
  // เหตุการณ์จาก log/agent บล็อกไม่ได้จริง จึงไม่สร้างรายการบล็อกให้เข้าใจผิด
  const canBlock = e.source === 'sensor' || String(e.source).startsWith('app:');
  if (canBlock && d.autoBlock && config.sensor.mode === 'block' && score >= d.autoBlockScore && !isWhitelisted(e.ip) && !store.isBlocked(e.ip)) {
    const block = store.addBlock(e.ip, `คะแนนความเสี่ยง ${Math.round(score)} (ล่าสุด: ${labelOf(e.type)})`, d.autoBlockMinutes, true);
    bus.emit('block', block);
    alertBlock(block);
    console.log(`[block] บล็อก ${e.ip} อัตโนมัติ ${d.autoBlockMinutes} นาที`);
  }
  return e;
}

export function currentScore(ip) {
  const cur = ipScore.get(ip);
  if (!cur) return 0;
  return cur.score * Math.pow(0.5, (Date.now() - cur.ts) / HALF_LIFE);
}
