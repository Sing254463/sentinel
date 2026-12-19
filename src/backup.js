// สำรองฐานข้อมูล + config.json อัตโนมัติ
// ทำใน worker thread (ฐานข้อมูลใหญ่ใช้เวลาหลายวินาที ถ้าทำในเธรดหลัก Sentinel จะหยุดรับข้อมูลระหว่างนั้น)
// ขั้นตอน: VACUUM INTO (สำเนาที่สมบูรณ์แม้กำลังเขียนอยู่) -> เปิดสำเนาตรวจความถูกต้อง -> บีบอัด -> ค่อยเปลี่ยนเป็นชื่อจริง
import fs from 'node:fs';
import path from 'node:path';
import { Worker } from 'node:worker_threads';
import { CONFIG_FILE, HOME, config } from './config.js';
import { dbPath, getMeta, setMeta } from './db.js';
import { bus } from './bus.js';
import { record } from './pipeline.js';
import { VERSION } from './whatsnew.js';

const HOUR = 3600_000;
const NAME_RE = /^sentinel-(\d{8}-\d{6})\.(?:db\.gz|config\.json)$/;
const clamp = (v, lo, hi, def) => (Number.isFinite(Number(v)) && v !== '' && v != null ? Math.min(Math.max(Math.round(Number(v)), lo), hi) : def);

const settings = () => ({
  enabled: config.backup.enabled !== false,
  dir: path.resolve(HOME, String(config.backup.dir || 'data/backups')),
  everyHours: clamp(config.backup.everyHours, 1, 24 * 7, 24),
  keep: clamp(config.backup.keep, 1, 365, 7),
});

const WORKER = `
const { workerData: w, parentPort } = require('node:worker_threads');
const { DatabaseSync } = require('node:sqlite');
const { pipeline } = require('node:stream/promises');
const fs = require('node:fs'), zlib = require('node:zlib');
(async () => {
  const src = new DatabaseSync(w.db, { readOnly: true });
  try { src.exec('PRAGMA busy_timeout = 10000'); src.prepare('VACUUM INTO ?').run(w.tmp); } finally { src.close(); }
  const copy = new DatabaseSync(w.tmp, { readOnly: true });
  let events;
  try {
    const r = copy.prepare('PRAGMA quick_check').get();
    if (Object.values(r)[0] !== 'ok') throw new Error('สำเนาฐานข้อมูลไม่สมบูรณ์: ' + Object.values(r)[0]);
    events = copy.prepare('SELECT COUNT(*) AS n FROM events').get().n;
  } finally { copy.close(); }
  await pipeline(fs.createReadStream(w.tmp), zlib.createGzip({ level: 6 }), fs.createWriteStream(w.out, { mode: 0o600, flush: true }));
  parentPort.postMessage({ events });
})().catch((e) => { throw e; });
`;

const runWorker = (data) =>
  new Promise((resolve, reject) => {
    let result;
    const w = new Worker(WORKER, { eval: true, workerData: data });
    w.once('message', (m) => (result = m));
    w.once('error', reject);
    w.once('exit', () => (result ? resolve(result) : reject(new Error('สำรองไม่สำเร็จ'))));
  });

const stampOf = (d) => {
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
};

/** ชุดสำรองที่มีอยู่ ใหม่สุดก่อน — นับเฉพาะชุดที่มีไฟล์ฐานข้อมูล */
export function listBackups() {
  const { dir } = settings();
  let names;
  try {
    names = fs.readdirSync(dir);
  } catch {
    return [];
  }
  return names
    .filter((n) => n.endsWith('.db.gz') && NAME_RE.test(n))
    .sort()
    .reverse()
    .flatMap((n) => {
      try {
        const st = fs.statSync(path.join(dir, n));
        return [{ file: n, size: st.size, ts: st.mtimeMs }];
      } catch {
        return []; // ถูกลบไประหว่างอ่าน
      }
    });
}

function prune(dir, keep) {
  for (const b of listBackups().slice(keep)) {
    const stamp = NAME_RE.exec(b.file)[1];
    for (const f of [`sentinel-${stamp}.db.gz`, `sentinel-${stamp}.config.json`]) fs.rmSync(path.join(dir, f), { force: true });
  }
}

const readState = () => {
  try {
    return JSON.parse(getMeta('backup') || '{}');
  } catch {
    return {};
  }
};
const saveState = (patch) => setMeta('backup', JSON.stringify({ ...readState(), ...patch }));

const REASON = { ENOENT: 'ไม่พบโฟลเดอร์หรือไดรฟ์ปลายทาง', EACCES: 'ไม่มีสิทธิ์เขียนในโฟลเดอร์ปลายทาง', EPERM: 'ไม่มีสิทธิ์เขียนในโฟลเดอร์ปลายทาง', ENOSPC: 'พื้นที่ดิสก์เต็ม' };

let running = null;
/** สำรองทันที — ระหว่างทำอยู่ เรียกซ้ำจะรอผลของรอบเดิม */
export function runBackup() {
  running ??= doBackup().finally(() => {
    running = null;
    bus.emit('backup', backupStatus());
  });
  return running;
}

async function doBackup() {
  const { dir, keep } = settings();
  const started = Date.now();
  saveState({ tried: started });
  const base = path.join(dir, `sentinel-${stampOf(new Date(started))}`);
  // สำเนาก่อนบีบอัดใหญ่เท่าฐานข้อมูลจริง — วางไว้ข้างฐานข้อมูล ไม่ส่งผ่านเครือข่ายถ้าปลายทางเป็นเครื่องอื่น
  const tmp = `${dbPath}.backup-tmp`;
  const part = `${base}.part`;
  try {
    fs.mkdirSync(dir, { recursive: true });
    fs.rmSync(tmp, { force: true });
    const size = fs.statSync(dbPath).size;
    const free = (d) => {
      const s = fs.statfsSync(d);
      return s.bavail * s.bsize;
    };
    if (free(path.dirname(dbPath)) < size * 1.2 + 200 * 1024 * 1024) throw new Error(`พื้นที่ดิสก์ไม่พอ (ฐานข้อมูล ${Math.ceil(size / 1048576)} MB)`);
    const { events } = await runWorker({ db: dbPath, tmp, out: part });
    if (fs.existsSync(CONFIG_FILE)) fs.writeFileSync(`${base}.config.json`, fs.readFileSync(CONFIG_FILE), { mode: 0o600 });
    fs.renameSync(part, `${base}.db.gz`); // มีชื่อจริง = สมบูรณ์แล้วเท่านั้น
    const file = path.basename(`${base}.db.gz`);
    saveState({ ok: Date.now(), file, size: fs.statSync(`${base}.db.gz`).size, events, ms: Date.now() - started, version: VERSION, error: '', alerted: 0 });
    prune(dir, keep);
    console.log(`[backup] สำรองแล้ว: ${path.join(dir, file)}`);
    return backupStatus();
  } catch (err) {
    const message = REASON[err.code] ? `${REASON[err.code]} (${err.code})` : err.message;
    saveState({ error: message });
    console.error(`[backup] สำรองไม่สำเร็จ: ${message}`);
    throw new Error(message);
  } finally {
    for (const f of [tmp, `${tmp}-journal`, part]) {
      try {
        fs.rmSync(f, { force: true });
      } catch {}
    }
  }
}

export function backupStatus() {
  const s = settings();
  const st = readState();
  const files = listBackups();
  return {
    ...s,
    running: Boolean(running),
    last: st.ok ? { ts: st.ok, file: st.file, size: st.size, events: st.events, ms: st.ms } : files[0] ? { ts: files[0].ts, file: files[0].file, size: files[0].size } : null, // เพิ่งกู้คืน: ฐานข้อมูลยังไม่รู้จักชุดที่ใช้กู้
    error: st.error || '',
    sameDisk: path.parse(s.dir).root.toLowerCase() === path.parse(dbPath).root.toLowerCase(),
    count: files.length,
  };
}

async function tick() {
  const s = settings();
  if (!s.enabled || running) return;
  const st = readState();
  const now = Date.now();
  if (now - (st.ok || 0) < s.everyHours * HOUR) return;
  if (st.error && now - (st.tried || 0) < HOUR) return; // พลาดรอบก่อน -> ลองใหม่ชั่วโมงละครั้ง
  try {
    await runBackup();
  } catch (err) {
    if (now - (st.alerted || 0) < 24 * HOUR) return; // ยังพลาดอยู่ -> เตือนวันละครั้ง
    saveState({ alerted: now });
    record({
      ip: '-',
      source: 'sentinel',
      type: 'backup_failed',
      severity: 'high',
      score: 0,
      evidence: `สำรองข้อมูลของ Sentinel ไม่สำเร็จ: ${err.message}\nโฟลเดอร์ปลายทาง: ${s.dir}\nสำรองสำเร็จล่าสุด: ${st.ok ? new Date(st.ok).toLocaleString('th-TH') : 'ยังไม่เคย'}`,
    });
  }
}

export function startBackup() {
  setTimeout(tick, 2 * 60_000).unref(); // ไม่แย่งเครื่องตอนเพิ่งเปิดโปรแกรม
  setInterval(tick, 10 * 60_000).unref();
}
