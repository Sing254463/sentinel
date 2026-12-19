// ผู้ใช้ + บทบาท (RBAC) + session + บันทึกการใช้งาน (audit log)
// ใช้เฉพาะโหมด server (เวอร์ชัน Web) — แอป desktop ใช้คนเดียว ไม่มี login (นับเป็นผู้ใช้ "local" สิทธิ์เต็ม)
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { promisify } from 'node:util';
import { HOME, config, updateConfig } from './config.js';
import { addColumn, db } from './db.js';
import { cleanCustomer } from './apikeys.js';
import { dashboardTls } from './tls.js';
import { hashRecovery, newRecoveryCodes, newSecret, otpauth, verifyCode } from './totp.js';
import { qrRows } from './qr.js';

const scrypt = promisify(crypto.scrypt);

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    username    TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    pass        TEXT    NOT NULL,
    role        TEXT    NOT NULL,
    disabled    INTEGER NOT NULL DEFAULT 0,
    must_change INTEGER NOT NULL DEFAULT 1,
    created     INTEGER NOT NULL,
    last_login  INTEGER,
    customers   TEXT,               -- JSON รายชื่อลูกค้าที่ดูแล · NULL = เห็นทุกลูกค้า
    totp        TEXT,               -- กุญแจ 2FA (เข้ารหัสไว้) · NULL = ยังไม่เปิด 2FA
    totp_last   INTEGER NOT NULL DEFAULT 0, -- ช่วงเวลาของรหัสที่ใช้ไปล่าสุด (รหัสเดิมใช้ซ้ำไม่ได้)
    recovery    TEXT                -- JSON hash ของรหัสสำรองที่ยังไม่ได้ใช้
  );
  CREATE TABLE IF NOT EXISTS sessions (
    id      TEXT    PRIMARY KEY,
    user_id INTEGER NOT NULL,
    created INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    ip      TEXT,
    ua      TEXT
  );
  CREATE TABLE IF NOT EXISTS audit (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    ts     INTEGER NOT NULL,
    user   TEXT,
    role   TEXT,
    action TEXT    NOT NULL,
    target TEXT,
    detail TEXT,
    ip     TEXT,
    ok     INTEGER NOT NULL DEFAULT 1
  );
  CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts);
  CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
`);

addColumn('users', 'customers', 'TEXT'); // ฐานข้อมูลจากรุ่นก่อน v0.6.0
addColumn('users', 'totp', 'TEXT'); // v0.8.0
addColumn('users', 'totp_last', 'INTEGER NOT NULL DEFAULT 0');
addColumn('users', 'recovery', 'TEXT');

/* ---------- บทบาท ----------
   view     ดูแดชบอร์ด / เหตุการณ์ / รายงาน
   defend   บล็อก/ปลดบล็อก IP, สลับโหมดบล็อก
   agents   เปิด/ปิดรับข้อมูล, จัดการ agent และ API key ของลูกค้า
   scan     ตรวจความปลอดภัยเว็บ (passive), นำเข้ารายงาน ZAP
   exploit  ยิงทดสอบช่องโหว่ (active) — ยังจำกัดเฉพาะ exploit.allowedTargets
   settings ตั้งค่าแจ้งเตือน, ซอฟต์แวร์ที่เฝ้าข่าวช่องโหว่
   users    จัดการผู้ใช้, ดู audit log */
export const ROLES = {
  admin: { label: 'Admin', perms: ['view', 'defend', 'agents', 'scan', 'exploit', 'settings', 'users'] },
  it: { label: 'IT', perms: ['view', 'defend', 'agents', 'scan'] },
  dev: { label: 'Dev', perms: ['view', 'scan', 'exploit'] },
  viewer: { label: 'Viewer', perms: ['view'] },
};
export const ALL_PERMS = ROLES.admin.perms;

/** โหมด server เปิดอยู่หรือไม่ (แอป desktop ไม่ใช้โหมดนี้แม้ตั้งไว้ใน config) */
export const serverMode = () => Boolean(config.server?.enabled) && !process.env.SENTINEL_DESKTOP;

export const LOCAL_USER = Object.freeze({ id: 0, username: 'local', role: 'admin', local: true, mustChange: false, customers: null });

/* ---------- ขอบเขตลูกค้า ----------
   ผู้ใช้ที่จำกัดลูกค้า เห็นเฉพาะข้อมูลของลูกค้าที่ดูแล และทำได้เฉพาะเรื่องที่แยกตามลูกค้าได้
   ตัดสิทธิ์ที่มีผลทั้งระบบ: defend (บล็อก IP / สลับโหมด), exploit (สถานะการยิงใช้ร่วมกัน), settings, users */
const SCOPED_PERMS = ['view', 'agents', 'scan'];

/** รายชื่อลูกค้าที่ผู้ใช้เห็นได้ — null = ทุกลูกค้า (admin เห็นทั้งหมดเสมอ) */
export const scopeOf = (user) => (!user || user.role === 'admin' ? null : (user.customers ?? null));
export const inScope = (user, customer) => {
  const scope = scopeOf(user);
  return scope === null || (Boolean(customer) && scope.includes(customer));
};

export const permsOf = (user) => {
  const perms = (user && ROLES[user.role]?.perms) || [];
  return scopeOf(user) === null ? perms : perms.filter((p) => SCOPED_PERMS.includes(p));
};
export const can = (user, perm) => permsOf(user).includes(perm);

// ค่าที่อ่านไม่ได้ = ไม่เห็นลูกค้ารายไหนเลย (ไม่ใช่เห็นทั้งหมด)
function parseCustomers(s) {
  if (s == null) return null;
  try {
    const v = JSON.parse(s);
    return Array.isArray(v) ? v.filter((x) => typeof x === 'string' && x) : [];
  } catch {
    return [];
  }
}
function cleanCustomers(v) {
  if (v === null) return null;
  if (!Array.isArray(v)) throw new AuthError('รายชื่อลูกค้าไม่ถูกต้อง');
  const list = [...new Set(v.map(cleanCustomer))];
  if (!list.length) throw new AuthError('เลือกลูกค้าอย่างน้อย 1 ราย หรือเลือก "ทุกลูกค้า"');
  if (list.length > 500) throw new AuthError('เลือกลูกค้าได้ไม่เกิน 500 ราย');
  return list;
}

/* ---------- รหัสผ่าน ---------- */
const SCRYPT = { N: 16384, r: 8, p: 1 };

export async function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const key = await scrypt(String(pw), salt, 64, SCRYPT);
  return `scrypt$${SCRYPT.N}$${SCRYPT.r}$${SCRYPT.p}$${salt.toString('base64')}$${key.toString('base64')}`;
}

async function verifyPassword(pw, stored) {
  const [alg, N, r, p, salt, hash] = String(stored || '').split('$');
  if (alg !== 'scrypt') return false;
  const want = Buffer.from(hash, 'base64');
  const got = await scrypt(String(pw), Buffer.from(salt, 'base64'), want.length, { N: Number(N), r: Number(r), p: Number(p) });
  return crypto.timingSafeEqual(want, got);
}
// ใช้ตอนไม่พบชื่อผู้ใช้ — ให้เวลาตอบเท่ากับกรณีรหัสผิด (เดาชื่อผู้ใช้จากเวลาไม่ได้)
const DUMMY_HASH = await hashPassword(crypto.randomBytes(16).toString('hex'));

export function checkPasswordPolicy(pw, username = '') {
  const s = String(pw || '');
  if (s.length < 10) return 'รหัสผ่านต้องยาวอย่างน้อย 10 ตัวอักษร';
  if (s.length > 200) return 'รหัสผ่านยาวเกินไป';
  if (username && s.toLowerCase().includes(String(username).toLowerCase())) return 'รหัสผ่านต้องไม่มีชื่อผู้ใช้อยู่ในนั้น';
  return '';
}

const tempPassword = () => crypto.randomBytes(12).toString('base64url'); // 16 ตัว
const USERNAME_RE = /^[A-Za-z0-9._@-]{3,64}$/;

/* ---------- ผู้ใช้ ---------- */
const pub = (u) =>
  u && { id: u.id, username: u.username, role: u.role, disabled: Boolean(u.disabled), mustChange: Boolean(u.must_change), created: u.created, lastLogin: u.last_login, twofa: Boolean(u.totp), customers: u.role === 'admin' ? null : parseCustomers(u.customers) };

export function listUsers() {
  return db.prepare('SELECT * FROM users ORDER BY username').all().map(pub);
}
const getUser = (id) => db.prepare('SELECT * FROM users WHERE id = ?').get(id);
const activeAdmins = () => db.prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND disabled = 0").get().n;
export const userCount = () => db.prepare('SELECT COUNT(*) AS n FROM users').get().n;

class AuthError extends Error {
  constructor(msg, status = 400, extra = {}) {
    super(msg);
    this.status = status;
    Object.assign(this, extra);
  }
}

/** เพิ่มผู้ใช้ — คืนรหัสผ่านชั่วคราว (ผู้ใช้ต้องเปลี่ยนตอน login ครั้งแรก) · customers: null = เห็นทุกลูกค้า */
export async function createUser(username, role, customers = null) {
  username = String(username || '').trim();
  if (!USERNAME_RE.test(username)) throw new AuthError('ชื่อผู้ใช้ต้องยาว 3–64 ตัว ใช้ได้เฉพาะ a-z 0-9 . _ - @');
  if (!ROLES[role]) throw new AuthError('บทบาทไม่ถูกต้อง');
  if (db.prepare('SELECT 1 FROM users WHERE username = ?').get(username)) throw new AuthError(`มีผู้ใช้ชื่อ ${username} อยู่แล้ว`);
  const scope = cleanCustomers(customers);
  if (scope && role === 'admin') throw new AuthError('Admin เห็นทุกลูกค้าเสมอ — จำกัดลูกค้าได้กับบทบาทอื่น');
  const password = tempPassword();
  const r = db
    .prepare('INSERT INTO users(username, pass, role, must_change, created, customers) VALUES(?, ?, ?, 1, ?, ?)')
    .run(username, await hashPassword(password), role, Date.now(), scope && JSON.stringify(scope));
  return { user: pub(getUser(Number(r.lastInsertRowid))), password };
}

/** แก้บทบาท / ลูกค้าที่ดูแล / ระงับบัญชี — กันไม่ให้ระบบเหลือ admin ที่ใช้งานได้ 0 คน */
export function updateUser(id, { role, disabled, customers }, actor) {
  const u = getUser(id);
  if (!u) throw new AuthError('ไม่พบผู้ใช้', 404);
  if (role !== undefined && !ROLES[role]) throw new AuthError('บทบาทไม่ถูกต้อง');
  if (actor && actor.id === u.id && ((role !== undefined && role !== u.role) || disabled)) throw new AuthError('แก้บทบาทหรือระงับบัญชีของตัวเองไม่ได้ — ให้ admin คนอื่นทำ');
  const nextRole = role ?? u.role;
  const nextDisabled = disabled === undefined ? Boolean(u.disabled) : Boolean(disabled);
  const losesAdmin = u.role === 'admin' && !u.disabled && (nextRole !== 'admin' || nextDisabled);
  if (losesAdmin && activeAdmins() <= 1) throw new AuthError('ต้องมี admin ที่ใช้งานได้อย่างน้อย 1 คน');
  let nextScope = customers === undefined ? parseCustomers(u.customers) : cleanCustomers(customers);
  if (nextRole === 'admin') {
    if (customers) throw new AuthError('Admin เห็นทุกลูกค้าเสมอ — จำกัดลูกค้าได้กับบทบาทอื่น');
    nextScope = null;
  }
  const scopeJson = nextScope && JSON.stringify(nextScope);
  db.prepare('UPDATE users SET role = ?, disabled = ?, customers = ? WHERE id = ?').run(nextRole, nextDisabled ? 1 : 0, scopeJson, id);
  // เปลี่ยนสิทธิ์/ลูกค้าที่ดูแล/ระงับ -> ตัด session เดิมทันที ให้ login ใหม่ด้วยสิทธิ์ใหม่
  if (nextRole !== u.role || nextDisabled || scopeJson !== (u.customers ?? null)) killSessions(id);
  return pub(getUser(id));
}

export async function resetPassword(id) {
  const u = getUser(id);
  if (!u) throw new AuthError('ไม่พบผู้ใช้', 404);
  const password = tempPassword();
  db.prepare('UPDATE users SET pass = ?, must_change = 1 WHERE id = ?').run(await hashPassword(password), id);
  killSessions(id);
  return { user: pub(getUser(id)), password };
}

export function deleteUser(id, actor) {
  const u = getUser(id);
  if (!u) throw new AuthError('ไม่พบผู้ใช้', 404);
  if (actor && actor.id === u.id) throw new AuthError('ลบบัญชีของตัวเองไม่ได้');
  if (u.role === 'admin' && !u.disabled && activeAdmins() <= 1) throw new AuthError('ต้องมี admin ที่ใช้งานได้อย่างน้อย 1 คน');
  killSessions(id);
  db.prepare('DELETE FROM users WHERE id = ?').run(id);
  return pub(u);
}

export async function changePassword(user, current, next, keepSession) {
  const u = getUser(user.id);
  if (!u || !(await verifyPassword(current, u.pass))) throw new AuthError('รหัสผ่านปัจจุบันไม่ถูกต้อง');
  const bad = checkPasswordPolicy(next, u.username);
  if (bad) throw new AuthError(bad);
  if (await verifyPassword(next, u.pass)) throw new AuthError('รหัสผ่านใหม่ต้องไม่ซ้ำกับรหัสเดิม');
  db.prepare('UPDATE users SET pass = ?, must_change = 0 WHERE id = ?').run(await hashPassword(next), u.id);
  // ออกจากระบบทุกเครื่องอื่น (เผื่อรหัสเดิมหลุด) เหลือเฉพาะ session ที่กำลังใช้
  db.prepare('DELETE FROM sessions WHERE user_id = ? AND id <> ?').run(u.id, keepSession || '');
  removeInitialPasswordFile(u.username);
  return pub(getUser(u.id));
}

/* ---------- admin คนแรก ---------- */
export const INITIAL_PW_FILE = path.join(HOME, 'initial-admin-password.txt');

function removeInitialPasswordFile(username) {
  try {
    if (fs.existsSync(INITIAL_PW_FILE) && fs.readFileSync(INITIAL_PW_FILE, 'utf8').includes(`username: ${username}\n`)) fs.unlinkSync(INITIAL_PW_FILE);
  } catch {}
}

/** ยังไม่มีผู้ใช้เลย -> สร้าง admin พร้อมรหัสผ่านชั่วคราว (เขียนลงไฟล์ ลบเองเมื่อเปลี่ยนรหัส) */
export async function ensureAdmin() {
  if (userCount() > 0) return null;
  const { user, password } = await createUser('admin', 'admin');
  fs.writeFileSync(
    INITIAL_PW_FILE,
    `Sentinel — บัญชี admin เริ่มต้น (ระบบจะบังคับเปลี่ยนรหัสตอน login ครั้งแรก แล้วลบไฟล์นี้ให้เอง)\nusername: ${user.username}\npassword: ${password}\n`,
    { mode: 0o600 },
  );
  return { username: user.username, password, file: INITIAL_PW_FILE };
}

/* ---------- 2FA (รหัส 6 หลักจากแอป Authenticator) ---------- */
// กุญแจ 2FA ถูกเข้ารหัสด้วยค่าใน config.json — ได้ไฟล์ฐานข้อมูลไปอย่างเดียวสร้างรหัสไม่ได้
function secretKey(create) {
  if (!config.server.secretKey && create) updateConfig(['server', 'secretKey'], crypto.randomBytes(32).toString('base64'));
  const k = Buffer.from(String(config.server.secretKey || ''), 'base64');
  return k.length === 32 ? k : null;
}
function seal(text, id) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', secretKey(true), iv).setAAD(Buffer.from(`totp:${id}`));
  const data = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return `v1.${Buffer.concat([iv, c.getAuthTag(), data]).toString('base64')}`;
}
function unseal(sealed, id) {
  try {
    const b = Buffer.from(String(sealed).split('.')[1], 'base64');
    const d = crypto.createDecipheriv('aes-256-gcm', secretKey(false), b.subarray(0, 12)).setAAD(Buffer.from(`totp:${id}`));
    d.setAuthTag(b.subarray(12, 28));
    return Buffer.concat([d.update(b.subarray(28)), d.final()]).toString('utf8');
  } catch {
    throw new AuthError('อ่านกุญแจ 2FA ไม่ได้ (server.secretKey ใน config.json หายหรือถูกเปลี่ยน) — ให้ admin ปิด 2FA ของบัญชีนี้ หรือบน server รัน npm run user -- 2fa-off <ชื่อผู้ใช้>', 500);
  }
}

const recoveryOf = (u) => {
  try {
    return JSON.parse(u.recovery || '[]');
  } catch {
    return [];
  }
};

/** ใช้รหัส 6 หลักหรือรหัสสำรอง — คืนคำอธิบายว่าใช้แบบไหน ('' = ไม่ถูกต้อง) */
function useCode(u, code) {
  const s = String(code || '').trim().slice(0, 40);
  if (/^[\d\s]+$/.test(s)) {
    const step = verifyCode(unseal(u.totp, u.id), s, u.totp_last);
    if (!step) return '';
    db.prepare('UPDATE users SET totp_last = ? WHERE id = ?').run(step, u.id);
    return '2FA';
  }
  const h = hashRecovery(s);
  const left = recoveryOf(u).filter((x) => x !== h);
  if (left.length === recoveryOf(u).length) return '';
  db.prepare('UPDATE users SET recovery = ? WHERE id = ?').run(JSON.stringify(left), u.id);
  return `รหัสสำรอง (เหลือ ${left.length})`;
}

/** บังคับให้ทุกคนเปิด 2FA หรือไม่ */
export const require2fa = () => Boolean(config.server.require2fa);

const pending = new Map(); // user id -> { secret, until } กุญแจที่ยังไม่ยืนยัน (ยังไม่มีผลกับ login)

async function mustMatch(user, password) {
  const key = `pw|${user.id}`;
  const wait = lockedFor(key);
  if (wait) throw new AuthError(`ลองผิดหลายครั้งเกินไป — รออีก ${Math.ceil(wait / 60_000)} นาที`, 429);
  const u = getUser(user.id);
  if (!u || !(await verifyPassword(String(password || ''), u.pass))) {
    addFail(key, 5);
    throw new AuthError('รหัสผ่านไม่ถูกต้อง');
  }
  fails.delete(key);
}

/** ขั้นที่ 1: ออกกุญแจใหม่ให้สแกน — ต้องใส่รหัสผ่านซ้ำ (คนที่นั่งหน้าเครื่องที่ login ค้างไว้ ผูกมือถือตัวเองไม่ได้) */
export async function setup2fa(user, password) {
  await mustMatch(user, password);
  const u = getUser(user.id);
  if (u.totp) throw new AuthError('บัญชีนี้เปิด 2FA อยู่แล้ว');
  const secret = newSecret();
  pending.set(u.id, { secret, until: Date.now() + 15 * 60_000 });
  return { secret, qr: qrRows(otpauth(u.username, secret)) };
}

/** ขั้นที่ 2: ยืนยันด้วยรหัสจากแอป แล้วค่อยเปิดใช้ — คืนรหัสสำรอง (แสดงครั้งเดียว) */
export function enable2fa(user, code) {
  const p = pending.get(user.id);
  if (!p || p.until < Date.now()) throw new AuthError('หมดเวลาตั้งค่า — เริ่มใหม่อีกครั้ง');
  if (getUser(user.id)?.totp) throw new AuthError('บัญชีนี้เปิด 2FA อยู่แล้ว');
  const key = `setup|${user.id}`;
  if (lockedFor(key)) throw new AuthError('ใส่รหัสผิดหลายครั้งเกินไป — รอสักครู่แล้วเริ่มใหม่', 429);
  const step = verifyCode(p.secret, code);
  if (!step) {
    addFail(key, 10);
    throw new AuthError('รหัสไม่ถูกต้อง — ตรวจว่านาฬิกาของมือถือและ server ตรงกัน');
  }
  const codes = newRecoveryCodes();
  db.prepare('UPDATE users SET totp = ?, totp_last = ?, recovery = ? WHERE id = ?').run(seal(p.secret, user.id), step, JSON.stringify(codes.map(hashRecovery)), user.id);
  pending.delete(user.id);
  db.prepare('DELETE FROM sessions WHERE user_id = ? AND id <> ?').run(user.id, user.sid || ''); // เครื่องอื่นต้อง login ใหม่ด้วย 2FA
  return codes;
}

/** ปิด 2FA ของตัวเอง — ต้องมีทั้งรหัสผ่านและรหัส 2FA */
export async function disable2fa(user, password, code) {
  if (require2fa()) throw new AuthError('ระบบบังคับใช้ 2FA — ปิดเองไม่ได้');
  await mustMatch(user, password);
  const u = getUser(user.id);
  if (!u.totp) throw new AuthError('บัญชีนี้ยังไม่ได้เปิด 2FA');
  const key = `totp|${u.id}`;
  if (lockedFor(key)) throw new AuthError('ใส่รหัส 2FA ผิดหลายครั้งเกินไป — รอ 15 นาที', 429);
  if (!useCode(u, code)) {
    addFail(key, 10);
    throw new AuthError('รหัส 2FA ไม่ถูกต้องหรือใช้ไปแล้ว');
  }
  clear2fa(u.id);
}

const clear2fa = (id) => db.prepare('UPDATE users SET totp = NULL, totp_last = 0, recovery = NULL WHERE id = ?').run(id);

/** admin ปิด 2FA ให้คนที่มือถือหาย — ตัด session ทุกเครื่อง */
export function reset2fa(id, actor) {
  const u = getUser(id);
  if (!u) throw new AuthError('ไม่พบผู้ใช้', 404);
  if (actor && actor.id === u.id) throw new AuthError('ปิดของตัวเองที่เมนูบัญชี (ต้องใส่รหัส 2FA)');
  if (!u.totp) throw new AuthError(`${u.username} ยังไม่ได้เปิด 2FA`);
  clear2fa(id);
  killSessions(id);
  return pub(getUser(id));
}

/** เปิด/ปิดการบังคับ 2FA ทั้งระบบ — คนเปิดต้องใช้ 2FA อยู่แล้ว (กันล็อกตัวเองออก) */
export function setRequire2fa(on, actor) {
  if (on && !getUser(actor.id)?.totp) throw new AuthError('เปิด 2FA ของบัญชีคุณเองก่อน แล้วค่อยบังคับทุกคน');
  updateConfig(['server', 'require2fa'], Boolean(on));
  return require2fa();
}

/* ---------- login + session ---------- */
export const COOKIE = 'sentinel_sid';
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');

// จำกัดการเดารหัส: ผิด 5 ครั้งต่อ (IP + ชื่อผู้ใช้) หรือ 20 ครั้งต่อ IP ใน 15 นาที -> ล็อก 15 นาที
const LOCK_MS = 15 * 60_000;
const fails = new Map(); // key -> { n, first, until }
function lockedFor(key) {
  const f = fails.get(key);
  if (!f) return 0;
  const now = Date.now();
  if (f.until > now) return f.until - now;
  if (now - f.first > LOCK_MS) fails.delete(key);
  return 0;
}
function addFail(key, max) {
  const now = Date.now();
  let f = fails.get(key);
  if (!f || now - f.first > LOCK_MS) f = { n: 0, first: now, until: 0 };
  f.n++;
  if (f.n >= max) f.until = now + LOCK_MS;
  fails.set(key, f);
}
setInterval(() => {
  const now = Date.now();
  for (const [k, f] of fails) if (f.until < now && now - f.first > LOCK_MS) fails.delete(k);
  for (const [k, p] of pending) if (p.until < now) pending.delete(k);
}, 10 * 60_000).unref();

/**
 * ตรวจรหัสชั้นที่สองตอน login (เรียกหลังรหัสผ่านถูกต้องแล้วเท่านั้น)
 * ไม่มี await ในนี้ — อ่าน ตรวจ แล้วจดว่าใช้ไปแล้วในจังหวะเดียว login พร้อมกันสองที่จึงใช้รหัสเดียวกันไม่ได้
 */
function checkSecondFactor(id, code, kUser, ip) {
  const u = getUser(id);
  if (!String(code || '').trim()) throw new AuthError('กรอกรหัส 6 หลักจากแอป Authenticator', 401, { code: 'totp_required' });
  // จำกัดต่อบัญชีด้วย: คนที่มีรหัสผ่านแล้วเปลี่ยน IP ไปเรื่อย ๆ เพื่อเดารหัส 6 หลักไม่ได้
  const kTotp = `totp|${id}`;
  const wait = lockedFor(kTotp);
  if (wait) throw new AuthError(`ใส่รหัส 2FA ผิดหลายครั้งเกินไป — รออีก ${Math.ceil(wait / 60_000)} นาที`, 429);
  const how = useCode(u, code);
  if (!how) {
    addFail(kUser, 5);
    addFail(ip, 20);
    addFail(kTotp, 10);
    throw new AuthError('รหัส 2FA ไม่ถูกต้องหรือใช้ไปแล้ว', 401, { code: 'totp_wrong', tries: fails.get(kTotp).n, username: u.username });
  }
  fails.delete(kTotp);
  return how;
}

/** ตรวจรหัสผ่าน (และรหัส 2FA ถ้าเปิดไว้) แล้วสร้าง session — คืน { token, user } หรือโยน error ภาษาไทย */
export async function login(username, password, { ip = '', ua = '', code = '' } = {}) {
  username = String(username || '').trim().slice(0, 64);
  const kUser = `${ip}|${username.toLowerCase()}`;
  const wait = Math.max(lockedFor(kUser), lockedFor(ip));
  if (wait) throw new AuthError(`ลองผิดหลายครั้งเกินไป — รออีก ${Math.ceil(wait / 60_000)} นาที`, 429);
  const u = username ? db.prepare('SELECT * FROM users WHERE username = ?').get(username) : null;
  const ok = await verifyPassword(String(password || ''), u ? u.pass : DUMMY_HASH);
  if (!u || !ok || u.disabled) {
    addFail(kUser, 5);
    addFail(ip, 20);
    throw new AuthError(u && ok && u.disabled ? 'บัญชีนี้ถูกระงับ — ติดต่อ admin' : 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง', 401);
  }
  const second = u.totp ? checkSecondFactor(u.id, code, kUser, ip) : '';
  fails.delete(kUser);
  const token = crypto.randomBytes(32).toString('base64url');
  const now = Date.now();
  const hours = Math.min(Math.max(Number(config.server.sessionHours) || 12, 1), 24 * 30);
  db.prepare('INSERT INTO sessions(id, user_id, created, expires, ip, ua) VALUES(?, ?, ?, ?, ?, ?)').run(sha(token), u.id, now, now + hours * 3600_000, ip, String(ua).slice(0, 200));
  db.prepare('UPDATE users SET last_login = ? WHERE id = ?').run(now, u.id);
  return { token, user: pub(u), maxAge: hours * 3600, second };
}

export function logout(token) {
  if (token) db.prepare('DELETE FROM sessions WHERE id = ?').run(sha(token));
}

function killSessions(userId) {
  db.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId);
}

const sessionStmt = db.prepare(
  `SELECT u.id, u.username, u.role, u.disabled, u.must_change, u.customers, u.totp IS NOT NULL AS twofa, s.expires FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ?`,
);

const aliveStmt = db.prepare('SELECT u.disabled, u.totp IS NOT NULL AS twofa, s.expires FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ?');

/** ผู้ใช้จาก cookie ของคำขอ (null = ยังไม่ login / หมดอายุ) */
export function sessionUser(token) {
  if (!token) return null;
  const row = sessionStmt.get(sha(token));
  if (!row) return null;
  if (row.expires < Date.now() || row.disabled) {
    logout(token);
    return null;
  }
  return { id: row.id, username: row.username, role: row.role, mustChange: Boolean(row.must_change), customers: parseCustomers(row.customers), twofa: Boolean(row.twofa), sid: sha(token) };
}

/** session นี้ยังใช้ได้อยู่ไหม — ใช้กับการเชื่อมต่อที่เปิดค้าง (SSE) ซึ่งตรวจสิทธิ์แค่ตอนเริ่ม */
export function sessionAlive(sid) {
  const row = aliveStmt.get(sid);
  return Boolean(row && !row.disabled && row.expires >= Date.now() && (row.twofa || !require2fa()));
}

export function cookieToken(req) {
  const m = new RegExp(`(?:^|;\\s*)${COOKIE}=([^;]+)`).exec(req.headers.cookie || '');
  return m ? m[1] : '';
}

// Secure = ส่ง cookie เฉพาะผ่าน HTTPS (หลัง reverse proxy ถือว่าผู้ใช้เข้าผ่าน HTTPS)
const secure = () => (dashboardTls() || config.server.behindProxy ? '; Secure' : '');
export const sessionCookie = (token, maxAge) => `${COOKIE}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${secure()}`;
export const clearCookie = () => `${COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secure()}`;

/** IP ของผู้ใช้ — หลัง reverse proxy ใช้ค่าตัวขวาสุดของ X-Forwarded-For (ค่าที่ proxy ของเราเติมเอง ปลอมไม่ได้) */
export function clientIp(req) {
  const direct = String(req.socket.remoteAddress || '').replace(/^::ffff:/, '');
  if (!config.server?.behindProxy) return direct;
  const xff = String(req.headers['x-forwarded-for'] || '').split(',').map((s) => s.trim()).filter(Boolean);
  return (xff.at(-1) || direct).slice(0, 45);
}

/* ---------- audit log ---------- */
const auditStmt = db.prepare('INSERT INTO audit(ts, user, role, action, target, detail, ip, ok) VALUES(?, ?, ?, ?, ?, ?, ?, ?)');

/** บันทึกว่าใครทำอะไร — user = ผู้ใช้ที่ login (หรือ local ในแอป desktop) */
export function audit(user, action, { target = '', detail = '', ip = '', ok = true } = {}) {
  try {
    auditStmt.run(Date.now(), user?.username || '-', user?.role || '', action, String(target ?? '').slice(0, 300), typeof detail === 'string' ? detail.slice(0, 1000) : JSON.stringify(detail).slice(0, 1000), ip, ok ? 1 : 0);
  } catch (err) {
    console.error('[audit] บันทึกไม่สำเร็จ:', err.message);
  }
}

export function listAudit({ limit = 100, offset = 0, user = '', action = '' } = {}) {
  const where = [];
  const params = [];
  if (user) where.push('user = ?'), params.push(String(user));
  if (action) where.push('action = ?'), params.push(String(action));
  const w = where.length ? `WHERE ${where.join(' AND ')}` : '';
  const total = db.prepare(`SELECT COUNT(*) AS n FROM audit ${w}`).get(...params).n;
  const rows = db.prepare(`SELECT * FROM audit ${w} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`).all(...params, Math.min(Number(limit) || 100, 500), Math.max(Number(offset) || 0, 0));
  return { total, rows: rows.map((r) => ({ ...r, ok: Boolean(r.ok) })) };
}

export function pruneAuth() {
  db.prepare('DELETE FROM sessions WHERE expires < ?').run(Date.now());
  const days = Number(config.storage.auditRetentionDays);
  if (days > 0) db.prepare('DELETE FROM audit WHERE ts < ?').run(Date.now() - days * 24 * 3600_000);
}
