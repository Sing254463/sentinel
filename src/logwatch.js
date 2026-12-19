// อ่าน access log ของเว็บเซิร์ฟเวอร์ที่มีอยู่แล้ว แล้ววิเคราะห์แบบเรียลไทม์ — ไม่แตะเส้นทางของทราฟฟิกเลย
// รองรับ:
//   - IIS (W3C Extended Log Format) — ชี้ไปที่โฟลเดอร์ W3SVC* ได้เลย ระบบจะตามไฟล์ใหม่รายวันให้เอง
//   - Nginx / Apache (combined log format)
import fs from 'node:fs';
import path from 'node:path';
import { config } from './config.js';
import * as store from './db.js';
import { inspect } from './detector.js';
import { checkResponse } from './behavior.js';
import { record } from './pipeline.js';
import { onWebRequest } from './hostwatch.js';

/* ---------- Nginx / Apache combined ---------- */
// 1.2.3.4 - - [10/Oct/2026:13:55:36 +0700] "GET /path?x=1 HTTP/1.1" 200 2326 "referer" "user-agent"
const COMBINED = /^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)(?: [^"]*)?" (\d{3}) \S+(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?/;
const MONTHS = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };

function parseClfDate(s) {
  const m = /^(\d{2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$/.exec(s);
  if (!m) return Date.now();
  const utc = Date.UTC(+m[3], MONTHS[m[2]] ?? 0, +m[1], +m[4], +m[5], +m[6]);
  const off = (+m[8] * 60 + +m[9]) * 60_000 * (m[7] === '+' ? 1 : -1);
  return utc - off;
}

export function parseCombined(line) {
  const m = COMBINED.exec(line);
  if (!m) return null;
  const [, ip, date, method, target, status, referer, ua] = m;
  const q = target.indexOf('?');
  return {
    ip,
    ts: parseClfDate(date),
    method,
    path: q === -1 ? target : target.slice(0, q),
    query: q === -1 ? '' : target.slice(q + 1),
    status: +status,
    referer: referer && referer !== '-' ? referer : '',
    ua: ua && ua !== '-' ? ua : '',
  };
}

/* ---------- IIS W3C Extended ---------- */
// #Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status ...
// เวลาใน log ของ IIS เป็น UTC เสมอ · ช่องว่างในค่าถูกแทนด้วย + · ค่าว่างคือ -
export function parseW3cFields(line) {
  return line.replace(/^#Fields:\s*/, '').trim().split(/\s+/);
}

export function parseW3c(line, fields) {
  if (!fields || line.startsWith('#')) return null;
  const parts = line.split(' ');
  if (parts.length < fields.length) return null;
  const get = (name) => {
    const i = fields.indexOf(name);
    const v = i === -1 ? undefined : parts[i];
    return v === undefined || v === '-' ? '' : v;
  };
  const date = get('date');
  const time = get('time');
  const ts = date && time ? Date.parse(`${date}T${time}Z`) : Date.now();
  // ถ้ามี proxy/load balancer อยู่หน้า IIS และเปิด log ฟิลด์ X-Forwarded-For ไว้ ให้ใช้ IP จริงจากตรงนั้น
  const xff = get('X-Forwarded-For') || get('x-forwarded-for');
  const ip = (config.sensor.trustProxy && xff ? xff.split(',')[0] : get('c-ip')) || 'unknown';
  return {
    ip: ip.trim(),
    ts: Number.isNaN(ts) ? Date.now() : ts,
    method: get('cs-method'),
    path: get('cs-uri-stem'),
    query: get('cs-uri-query'),
    status: Number(get('sc-status')) || 0,
    referer: get('cs(Referer)').replace(/\+/g, ' '),
    ua: get('cs(User-Agent)').replace(/\+/g, ' '),
    host: get('cs-host'),
  };
}

/* ---------- วิเคราะห์หนึ่งบรรทัด ---------- */
function handleRecord(r, source) {
  store.bumpTraffic(r.ts, store.customerOf(source));
  const headers = { 'user-agent': r.ua, referer: r.referer };
  if (r.host) headers.host = r.host;
  const base = { ip: r.ip, ts: r.ts, method: r.method, host: r.host || undefined, path: r.path, query: r.query, ua: r.ua, headers, status: r.status, source, action: 'logged' };
  const found = inspect({ path: r.path, query: r.query, headers });
  if (found) record({ ...base, ...found });
  for (const b of checkResponse(r, r.ts)) record({ ...base, ...b });
  onWebRequest(r, source); // มีคนเรียกไฟล์ที่สงสัยว่าเป็น web shell ไหม
}

/**
 * วิเคราะห์ log ที่ส่งมาจากที่อื่น (เช่น agent บน server)
 * @param {string[]} lines บรรทัดข้อมูล
 * @param {{format?: 'w3c'|'combined', fields?: string, source: string}} opts
 * @returns {number} จำนวนบรรทัดที่อ่านได้
 */
export function ingestLines(lines, { format = 'w3c', fields, source }) {
  const f = fields ? parseW3cFields(String(fields)) : null;
  let ok = 0;
  for (const line of lines) {
    if (typeof line !== 'string' || !line || line.startsWith('#')) continue;
    const r = format === 'combined' ? parseCombined(line) : parseW3c(line, f);
    if (r) {
      handleRecord(r, source);
      ok++;
    }
  }
  return ok;
}

/* ---------- ตามไฟล์ ---------- */
function newestLog(dir) {
  let best = null;
  for (const name of fs.readdirSync(dir)) {
    if (!/\.log$/i.test(name)) continue;
    const full = path.join(dir, name);
    const st = fs.statSync(full);
    if (st.isFile() && (!best || st.mtimeMs > best.mtimeMs)) best = { full, mtimeMs: st.mtimeMs };
  }
  return best?.full || null;
}

// หา #Fields: ล่าสุดก่อนตำแหน่ง pos (ใช้เมื่อเริ่มอ่านกลางไฟล์ของ IIS)
function lastFieldsBefore(file, pos) {
  const CHUNK = 1024 * 1024;
  let fields = null;
  const fd = fs.openSync(file, 'r');
  try {
    let carry = '';
    for (let off = 0; off < pos; off += CHUNK) {
      const len = Math.min(CHUNK, pos - off);
      const buf = Buffer.alloc(len);
      fs.readSync(fd, buf, 0, len, off);
      const lines = (carry + buf.toString('utf8')).split(/\r?\n/);
      carry = lines.pop();
      for (const l of lines) if (l.startsWith('#Fields:')) fields = parseW3cFields(l);
    }
  } finally {
    fs.closeSync(fd);
  }
  return fields;
}

function watch(spec) {
  const opts = typeof spec === 'string' ? { path: spec } : spec;
  const target = opts.path;
  const fromStart = Boolean(opts.fromStart);
  let format = opts.format || 'auto'; // auto | w3c | combined
  const isDir = (() => {
    try {
      return fs.statSync(target).isDirectory();
    } catch {
      return false;
    }
  })();
  const source = `log:${opts.name || path.basename(target)}`;

  let file = null;
  let pos = 0;
  let partial = '';
  let fields = null;
  let busy = false;

  const open = (f, startAtEnd) => {
    file = f;
    partial = '';
    fields = null;
    let size = 0;
    try {
      size = fs.statSync(f).size;
    } catch {}
    pos = startAtEnd ? size : 0;
    if (pos > 0 && format !== 'combined') fields = lastFieldsBefore(f, pos);
    if (fields && format === 'auto') format = 'w3c';
    console.log(`[logwatch] อ่านไฟล์ ${f}${startAtEnd ? ' (เฉพาะบรรทัดใหม่)' : ''}`);
  };

  const handleLine = (line) => {
    if (line.startsWith('#')) {
      if (line.startsWith('#Fields:')) {
        fields = parseW3cFields(line);
        if (format === 'auto') format = 'w3c';
      } else if (format === 'auto' && /^#Software: Microsoft Internet Information Services/i.test(line)) {
        format = 'w3c';
      }
      return;
    }
    let r = null;
    if (format === 'w3c') r = parseW3c(line, fields);
    else if (format === 'combined') r = parseCombined(line);
    else {
      r = parseCombined(line);
      if (r) format = 'combined';
    }
    if (r) handleRecord(r, source);
  };

  const tick = () => {
    if (busy) return;
    // โฟลเดอร์ log ของ IIS: ขึ้นไฟล์ใหม่ทุกวัน -> ย้ายไปอ่านไฟล์ล่าสุด
    if (isDir) {
      let latest;
      try {
        latest = newestLog(target);
      } catch {
        return;
      }
      if (!latest) return;
      if (latest !== file) open(latest, file === null && !fromStart);
    } else if (file === null) {
      if (!fs.existsSync(target)) return;
      open(target, !fromStart);
    }

    let size;
    try {
      size = fs.statSync(file).size;
    } catch {
      return;
    }
    if (size < pos) open(file, false); // ไฟล์ถูกตัด/rotate
    if (size === pos) return;
    busy = true;
    const stream = fs.createReadStream(file, { start: pos, end: size - 1, encoding: 'utf8' });
    stream.on('data', (chunk) => {
      const lines = (partial + chunk).split(/\r?\n/);
      partial = lines.pop();
      for (const l of lines) if (l) handleLine(l);
    });
    stream.on('end', () => {
      pos = size;
      busy = false;
    });
    stream.on('error', () => (busy = false));
  };

  if (!isDir && !fs.existsSync(target)) console.warn(`[logwatch] ยังไม่พบ ${target} — จะรอจนกว่าจะมีไฟล์`);
  tick();
  setInterval(tick, 2000).unref();
}

export function startLogWatch() {
  for (const spec of config.logWatch.files || []) watch(spec);
}
