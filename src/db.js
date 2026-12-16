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
    source    TEXT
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

  CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
  );
`);

const HOUR = 3600_000;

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
export function bumpTraffic(ts = Date.now()) {
  trafficBump.run(Math.floor(ts / HOUR));
}

/* ---------- events ---------- */
const insertStmt = db.prepare(`
  INSERT INTO events (ts, ip, method, host, path, query, ua, type, severity, score, rules, evidence, body, headers, action, status, source)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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

export function listEvents({ since = 0, severity, type, ip, q, limit = 100, offset = 0 } = {}) {
  const where = ['ts >= ?'];
  const params = [since];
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

export function overview(since, bucketMs) {
  const kpi = db
    .prepare(
      `SELECT COUNT(*) AS events,
              SUM(CASE WHEN severity IN ('critical','high') THEN 1 ELSE 0 END) AS severe,
              SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END) AS critical,
              COUNT(DISTINCT CASE WHEN ip <> '-' THEN ip END) AS ips,
              SUM(CASE WHEN type IN ('honeypot','canary_used') THEN 1 ELSE 0 END) AS honeypot,
              SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END) AS blockedEvents
       FROM events WHERE ts >= ?`,
    )
    .get(since);

  const traffic =
    db.prepare('SELECT COALESCE(SUM(total),0) AS n FROM traffic WHERE hour >= ?').get(Math.floor(since / HOUR)).n;

  const timeline = db
    .prepare(
      `SELECT CAST(ts / ? AS INTEGER) AS b, severity, COUNT(*) AS n
       FROM events WHERE ts >= ? GROUP BY b, severity ORDER BY b`,
    )
    .all(bucketMs, since);

  const types = db
    .prepare(
      `SELECT type, COUNT(*) AS n, SUM(score) AS score, MAX(ts) AS last,
              COUNT(DISTINCT ip) AS ips
       FROM events WHERE ts >= ? GROUP BY type ORDER BY n DESC`,
    )
    .all(since);

  const topIps = db
    .prepare(
      `SELECT ip, COUNT(*) AS n, SUM(score) AS score, MAX(ts) AS last, MIN(ts) AS first,
              GROUP_CONCAT(DISTINCT type) AS types,
              MAX(CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END) AS maxSev
       FROM events WHERE ts >= ? AND ip <> '-' GROUP BY ip ORDER BY score DESC, n DESC LIMIT 10`,
    )
    .all(since);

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

export function eventsCsv(since) {
  return db.prepare('SELECT id, ts, ip, method, path, query, type, severity, score, action, status, source, ua, evidence, rules FROM events WHERE ts >= ? ORDER BY ts DESC').all(since);
}

export function pruneOld(days) {
  const cutoff = Date.now() - days * 24 * HOUR;
  db.prepare('DELETE FROM events WHERE ts < ?').run(cutoff);
  db.prepare('DELETE FROM traffic WHERE hour < ?').run(Math.floor(cutoff / HOUR));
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
