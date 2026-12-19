import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { HOME, config } from './config.js';

export const dbPath = path.resolve(HOME, config.storage.dbPath);
fs.mkdirSync(path.dirname(dbPath), { recursive: true });

export const db = new DatabaseSync(dbPath);

db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA synchronous = NORMAL;
  PRAGMA busy_timeout = 3000;

  CREATE TABLE IF NOT EXISTS events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        INTEGER NOT NULL,
    ip        TEXT    NOT NULL,
    method    TEXT,
    host      TEXT,
    path      TEXT,
    query     TEXT,
    ua        TEXT,
    type      TEXT    NOT NULL,
    severity  TEXT    NOT NULL,
    score     INTEGER NOT NULL DEFAULT 0,
    rules     TEXT,
    evidence  TEXT,
    body      TEXT,
    headers   TEXT,
    action    TEXT,
    status    INTEGER,
    source    TEXT,
    customer  TEXT    NOT NULL DEFAULT ''
  );
  CREATE INDEX IF NOT EXISTS idx_events_ts   ON events(ts);
  CREATE INDEX IF NOT EXISTS idx_events_ip   ON events(ip);
  CREATE INDEX IF NOT EXISTS idx_events_type ON events(type);

  CREATE TABLE IF NOT EXISTS blocks (
    ip      TEXT PRIMARY KEY,
    reason  TEXT,
    created INTEGER NOT NULL,
    expires INTEGER,
    auto    INTEGER NOT NULL DEFAULT 0
  );

  CREATE TABLE IF NOT EXISTS traffic (
    hour  INTEGER PRIMARY KEY,
    total INTEGER NOT NULL DEFAULT 0
  );

  -- จำนวนคำขอแยกต่อลูกค้า (เก็บตั้งแต่ v0.6.0) — ตาราง traffic ด้านบนยังเป็นยอดรวมทุกแหล่ง
  CREATE TABLE IF NOT EXISTS traffic_customer (
    customer TEXT    NOT NULL,
    hour     INTEGER NOT NULL,
    total    INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (customer, hour)
  ) WITHOUT ROWID;

  CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
  );
`);

const HOUR = 3600_000;

/* ---------- ปรับฐานข้อมูลของรุ่นเก่า ---------- */
const hasTable = (t) => Boolean(db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(t));
const hasColumn = (t, c) => db.prepare(`SELECT 1 FROM pragma_table_info('${t}') WHERE name = ?`).get(c) !== undefined;

/** เพิ่มคอลัมน์ถ้ายังไม่มี (ฐานข้อมูลจากรุ่นก่อน) — after() ทำในธุรกรรมเดียวกัน: พลาดกลางทาง = ย้อนกลับทั้งหมด เปิดใหม่แล้วทำอีกครั้ง */
export function addColumn(table, column, definition, after) {
  if (hasColumn(table, column)) return false;
  db.exec('BEGIN IMMEDIATE');
  try {
    const add = !hasColumn(table, column); // อีก process (เช่น npm run user) อาจเพิ่มไปแล้วระหว่างรอ
    if (add) {
      db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
      after?.();
    }
    db.exec('COMMIT');
    return add;
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

/* ---------- ลูกค้าของเหตุการณ์ ----------
   มาจาก API key ที่ใช้ส่ง (apikeys.js) — source เป็น "agent:<ลูกค้า>/<เครื่อง>" หรือ "app:<ลูกค้า>/<แอป>"
   ชื่อเครื่อง/แอปที่ส่งมาเองถูกแทน / ด้วย - แล้ว และชื่อลูกค้าห้ามมี / จึงแยกได้ไม่กำกวม
   '' = ไม่ได้มาจาก key ของลูกค้า (key กลาง, ตัวดักจับ, ไฟล์ log บนเครื่องนี้) */
export function customerOf(source) {
  const m = /^(?:agent|app):([^/]+)\//.exec(String(source || ''));
  return m ? m[1] : '';
}

// v0.6.0: เติมลูกค้าให้ประวัติเดิม — เฉพาะชื่อที่เคยเป็นลูกค้าจริง (รุ่นก่อน v0.5.0 ชื่อเครื่องมี / ได้ จึงเชื่อ source อย่างเดียวไม่ได้)
addColumn('events', 'customer', "TEXT NOT NULL DEFAULT ''", () => {
  const known = new Set();
  if (hasTable('api_keys')) for (const r of db.prepare('SELECT DISTINCT customer FROM api_keys').all()) known.add(r.customer);
  if (hasTable('audit')) for (const r of db.prepare("SELECT DISTINCT target FROM audit WHERE action = 'key_create'").all()) known.add(r.target);
  // ฐานข้อมูลนี้มาจากรุ่นก่อน v0.6.0 ซึ่งยังไม่จดเลขรุ่นไว้ (ใช้ใน whatsnew.js)
  db.exec("INSERT OR IGNORE INTO meta(key, value) VALUES('app_version', 'before-0.6.0')");
  const set = db.prepare('UPDATE events SET customer = ? WHERE source = ?');
  for (const { source } of db.prepare('SELECT DISTINCT source FROM events').all()) {
    const c = customerOf(source);
    if (c && known.has(c)) set.run(c, source);
  }
});
// ดัชนีที่มีทุกคอลัมน์ที่หน้าภาพรวมใช้ -> นับจากดัชนีได้เลยไม่ต้องเปิดอ่านทีละแถว (500,000 เหตุการณ์: 12 วินาที -> ราว 1 วินาที)
db.exec(`
  CREATE INDEX IF NOT EXISTS idx_events_overview ON events(ts, type, severity, ip, score, action);
  CREATE INDEX IF NOT EXISTS idx_events_customer ON events(customer, ts, type, severity, ip, score, action);
`);

/**
 * เงื่อนไข SQL ของขอบเขตลูกค้า
 * @param {string[] | null | undefined} customers null = ทุกลูกค้า · [] = ไม่เห็นอะไรเลย · '' ในรายการ = เหตุการณ์ที่ไม่ได้มาจาก key ของลูกค้า
 */
function scopeSql(customers) {
  if (customers == null) return { sql: '', params: [] };
  return { sql: ` AND customer IN (${customers.map(() => '?').join(',')})`, params: customers };
}

/* ---------- meta ---------- */
const metaGet = db.prepare('SELECT value FROM meta WHERE key = ?');
const metaSet = db.prepare('INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
export function getMeta(key) {
  return metaGet.get(key)?.value ?? null;
}
export function setMeta(key, value) {
  metaSet.run(key, String(value));
}

/* ---------- traffic ---------- */
const trafficBump = db.prepare('INSERT INTO traffic(hour, total) VALUES(?, 1) ON CONFLICT(hour) DO UPDATE SET total = total + 1');
const trafficCustBump = db.prepare('INSERT INTO traffic_customer(customer, hour, total) VALUES(?, ?, 1) ON CONFLICT(customer, hour) DO UPDATE SET total = total + 1');
export function bumpTraffic(ts = Date.now(), customer = '') {
  const hour = Math.floor(ts / HOUR);
  trafficBump.run(hour);
  if (customer) trafficCustBump.run(customer, hour);
}

/* ---------- events ---------- */
const insertStmt = db.prepare(`
  INSERT INTO events (ts, ip, method, host, path, query, ua, type, severity, score, rules, evidence, body, headers, action, status, source, customer)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`);

export function insertEvent(e) {
  const r = insertStmt.run(
    e.ts,
    e.ip,
    e.method ?? null,
    e.host ?? null,
    e.path ?? null,
    e.query ?? null,
    e.ua ?? null,
    e.type,
    e.severity,
    e.score ?? 0,
    JSON.stringify(e.rules ?? []),
    e.evidence ?? null,
    e.body ?? null,
    JSON.stringify(e.headers ?? {}),
    e.action ?? null,
    e.status ?? null,
    e.source ?? null,
    e.customer ?? customerOf(e.source),
  );
  return Number(r.lastInsertRowid);
}

function hydrate(row) {
  if (!row) return null;
  return {
    ...row,
    rules: safeJson(row.rules, []),
    headers: safeJson(row.headers, {}),
  };
}
function safeJson(s, fallback) {
  try {
    return s ? JSON.parse(s) : fallback;
  } catch {
    return fallback;
  }
}

const getStmt = db.prepare('SELECT * FROM events WHERE id = ?');
export function getEvent(id) {
  return hydrate(getStmt.get(id));
}

export function listEvents({ since = 0, severity, type, ip, q, customers = null, limit = 100, offset = 0 } = {}) {
  const scope = scopeSql(customers);
  const where = [`ts >= ?${scope.sql}`];
  const params = [since, ...scope.params];
  if (severity) {
    const list = String(severity).split(',').filter(Boolean);
    where.push(`severity IN (${list.map(() => '?').join(',')})`);
    params.push(...list);
  }
  if (type) {
    where.push('type = ?');
    params.push(type);
  }
  if (ip) {
    where.push('ip = ?');
    params.push(ip);
  }
  if (q) {
    where.push('(ip LIKE ? OR path LIKE ? OR query LIKE ? OR ua LIKE ? OR evidence LIKE ?)');
    const like = `%${q}%`;
    params.push(like, like, like, like, like);
  }
  const w = where.join(' AND ');
  const total = db.prepare(`SELECT COUNT(*) AS n FROM events WHERE ${w}`).get(...params).n;
  const rows = db
    .prepare(`SELECT * FROM events WHERE ${w} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`)
    .all(...params, Math.min(Number(limit) || 100, 1000), Number(offset) || 0)
    .map(hydrate);
  return { total, rows };
}

/** ลูกค้าที่มีเหตุการณ์อยู่ในประวัติ */
export function eventCustomers() {
  return db.prepare("SELECT DISTINCT customer FROM events WHERE customer > ''").all().map((r) => r.customer);
}

export function overview(since, bucketMs, customers = null) {
  const scope = scopeSql(customers);
  // ระบุดัชนีเอง: ตัวเลือกอัตโนมัติของ SQLite เลือกดัชนี type/ip ซึ่งช้ากว่าหลายเท่าเมื่อข้อมูลมาก
  const from = `events INDEXED BY ${customers == null ? 'idx_events_overview' : 'idx_events_customer'}`;
  const kpi = db
    .prepare(
      `SELECT COUNT(*) AS events,
              SUM(CASE WHEN severity IN ('critical','high') THEN 1 ELSE 0 END) AS severe,
              SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END) AS critical,
              COUNT(DISTINCT CASE WHEN ip <> '-' THEN ip END) AS ips,
              SUM(CASE WHEN type IN ('honeypot','canary_used') THEN 1 ELSE 0 END) AS honeypot,
              SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END) AS blockedEvents
       FROM ${from} WHERE ts >= ?${scope.sql}`,
    )
    .get(since, ...scope.params);

  // ยอดคำขอของเหตุการณ์ที่ไม่ได้มาจาก key ของลูกค้า ('') ไม่ได้เก็บแยก -> null = ไม่รู้
  let traffic = null;
  if (customers == null) traffic = db.prepare('SELECT COALESCE(SUM(total),0) AS n FROM traffic WHERE hour >= ?').get(Math.floor(since / HOUR)).n;
  else if (!customers.includes('')) traffic = db.prepare(`SELECT COALESCE(SUM(total),0) AS n FROM traffic_customer WHERE hour >= ?${scope.sql}`).get(Math.floor(since / HOUR), ...scope.params).n;

  const timeline = db
    .prepare(
      `SELECT CAST(ts / ? AS INTEGER) AS b, severity, COUNT(*) AS n
       FROM ${from} WHERE ts >= ?${scope.sql} GROUP BY b, severity ORDER BY b`,
    )
    .all(bucketMs, since, ...scope.params);

  const types = db
    .prepare(
      `SELECT type, COUNT(*) AS n, SUM(score) AS score, MAX(ts) AS last,
              COUNT(DISTINCT ip) AS ips
       FROM ${from} WHERE ts >= ?${scope.sql} GROUP BY type ORDER BY n DESC`,
    )
    .all(since, ...scope.params);

  const topIps = db
    .prepare(
      `SELECT ip, COUNT(*) AS n, SUM(score) AS score, MAX(ts) AS last, MIN(ts) AS first,
              GROUP_CONCAT(DISTINCT type) AS types,
              MAX(CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END) AS maxSev
       FROM ${from} WHERE ts >= ? AND ip <> '-'${scope.sql} GROUP BY ip ORDER BY score DESC, n DESC LIMIT 10`,
    )
    .all(since, ...scope.params);

  return { kpi, traffic, timeline, types, topIps };
}

/** เหตุการณ์ของแหล่งข้อมูลหนึ่งในช่วงเวลา (ใช้เชื่อมโยงเหตุการณ์) — เรียงล่าสุดก่อน */
export function recentEvents({ source, since, until = Date.now(), types = [], minSeverity = 'low', limit = 20 }) {
  const sevs = ['low', 'medium', 'high', 'critical'].slice(['low', 'medium', 'high', 'critical'].indexOf(minSeverity));
  const tq = types.length ? `AND type IN (${types.map(() => '?').join(',')})` : '';
  return db
    .prepare(
      `SELECT * FROM events WHERE source = ? AND ts >= ? AND ts <= ? ${tq}
       AND severity IN (${sevs.map(() => '?').join(',')}) ORDER BY ts DESC LIMIT ?`,
    )
    .all(source, since, until, ...types, ...sevs, limit)
    .map(hydrate);
}

export function eventsCsv(since, customers = null) {
  const scope = scopeSql(customers);
  return db
    .prepare(`SELECT id, ts, ip, method, path, query, type, severity, score, action, status, customer, source, ua, evidence, rules FROM events WHERE ts >= ?${scope.sql} ORDER BY ts DESC`)
    .all(since, ...scope.params);
}

export function pruneOld(days) {
  const cutoff = Date.now() - days * 24 * HOUR;
  db.prepare('DELETE FROM events WHERE ts < ?').run(cutoff);
  db.prepare('DELETE FROM traffic WHERE hour < ?').run(Math.floor(cutoff / HOUR));
  db.prepare('DELETE FROM traffic_customer WHERE hour < ?').run(Math.floor(cutoff / HOUR));
}

/* ---------- blocks ---------- */
const blockCache = new Map(); // ip -> expires (ms | null = ถาวร)

for (const b of db.prepare('SELECT ip, expires FROM blocks').all()) blockCache.set(b.ip, b.expires);

export function isBlocked(ip) {
  if (!blockCache.has(ip)) return false;
  const exp = blockCache.get(ip);
  if (exp && exp < Date.now()) {
    removeBlock(ip);
    return false;
  }
  return true;
}

export function addBlock(ip, reason, minutes, auto = false) {
  const now = Date.now();
  const expires = minutes ? now + minutes * 60_000 : null;
  db.prepare(
    `INSERT INTO blocks(ip, reason, created, expires, auto) VALUES(?, ?, ?, ?, ?)
     ON CONFLICT(ip) DO UPDATE SET reason = excluded.reason, created = excluded.created, expires = excluded.expires, auto = excluded.auto`,
  ).run(ip, reason ?? '', now, expires, auto ? 1 : 0);
  blockCache.set(ip, expires);
  return { ip, reason, created: now, expires, auto: auto ? 1 : 0 };
}

export function removeBlock(ip) {
  db.prepare('DELETE FROM blocks WHERE ip = ?').run(ip);
  return blockCache.delete(ip);
}

export function listBlocks() {
  const now = Date.now();
  return db
    .prepare('SELECT * FROM blocks ORDER BY created DESC')
    .all()
    .filter((b) => {
      if (b.expires && b.expires < now) {
        removeBlock(b.ip);
        return false;
      }
      return true;
    });
}
