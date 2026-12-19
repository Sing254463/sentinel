// API key แยกต่อลูกค้า — รู้ที่มาของข้อมูลจาก key (ชื่อที่ agent ส่งมาเองปลอมได้ แต่ key ปลอมไม่ได้)
// เก็บเฉพาะ hash ของ key: แสดง key เต็มครั้งเดียวตอนสร้าง · key หลุด -> ปิด/ลบเฉพาะรายนั้น ไม่กระทบลูกค้ารายอื่น
import crypto from 'node:crypto';
import { config } from './config.js';
import { db } from './db.js';

db.exec(`
  CREATE TABLE IF NOT EXISTS api_keys (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    customer   TEXT    NOT NULL,
    label      TEXT,
    hash       TEXT    NOT NULL UNIQUE,
    prefix     TEXT    NOT NULL,
    created    INTEGER NOT NULL,
    created_by TEXT,
    last_used  INTEGER,
    last_ip    TEXT,
    disabled   INTEGER NOT NULL DEFAULT 0
  );
`);

const sha = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

export const sharedKeyEnabled = () => config.ingest.sharedKey !== false;

const byHash = db.prepare('SELECT id, customer, disabled, last_used FROM api_keys WHERE hash = ?');
const touch = db.prepare('UPDATE api_keys SET last_used = ?, last_ip = ? WHERE id = ?');

/**
 * ตรวจ API key ที่ส่งมา
 * @returns {{customer: string, keyId: number|null} | null} customer '' = key กลาง
 */
export function resolveKey(key, ip = '') {
  key = String(key || '');
  if (!key || key.length > 200) return null;
  if (sharedKeyEnabled() && config.ingest.apiKey && safeEqual(key, config.ingest.apiKey)) return { customer: '', keyId: null };
  const row = byHash.get(sha(key));
  if (!row || row.disabled) return null;
  const now = Date.now();
  if (!row.last_used || now - row.last_used > 60_000) touch.run(now, String(ip).slice(0, 45), row.id);
  return { customer: row.customer, keyId: row.id };
}

const CUSTOMER_RE = /^[^/\\:<>"|?*\x00-\x1f]{1,40}$/;

/** ชื่อลูกค้าที่จัดรูปแล้ว — โยน error ถ้าใช้ไม่ได้ */
export function cleanCustomer(customer) {
  const name = typeof customer === 'string' ? customer.trim().replace(/\s+/g, ' ') : '';
  if (!CUSTOMER_RE.test(name)) throw Object.assign(new Error('ชื่อลูกค้าต้องยาว 1–40 ตัว และห้ามมีอักขระ / \\ : < > " | ? *'), { status: 400 });
  return name;
}

export function createKey(customer, label, by) {
  customer = cleanCustomer(customer);
  label = String(label || '').trim().slice(0, 60);
  const key = `snt_${crypto.randomBytes(24).toString('base64url')}`;
  const r = db
    .prepare('INSERT INTO api_keys(customer, label, hash, prefix, created, created_by) VALUES(?, ?, ?, ?, ?, ?)')
    .run(customer, label, sha(key), key.slice(0, 10), Date.now(), String(by || '').slice(0, 64));
  return { ...getKey(Number(r.lastInsertRowid)), key };
}

const pub = (r) =>
  r && { id: r.id, customer: r.customer, label: r.label || '', prefix: r.prefix, created: r.created, createdBy: r.created_by || '', lastUsed: r.last_used, lastIp: r.last_ip || '', disabled: Boolean(r.disabled) };

export function getKey(id) {
  return pub(db.prepare('SELECT * FROM api_keys WHERE id = ?').get(id));
}

export function listKeys() {
  return db.prepare('SELECT * FROM api_keys ORDER BY customer COLLATE NOCASE, created').all().map(pub);
}

export function setKeyDisabled(id, disabled) {
  const r = db.prepare('UPDATE api_keys SET disabled = ? WHERE id = ?').run(disabled ? 1 : 0, id);
  return r.changes ? getKey(id) : null;
}

export function deleteKey(id) {
  const k = getKey(id);
  if (k) db.prepare('DELETE FROM api_keys WHERE id = ?').run(id);
  return k;
}
