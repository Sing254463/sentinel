// ผู้ใช้ + บทบาท (RBAC) + session + บันทึกการใช้งาน (audit log)
// ใช้เฉพาะโหมด server (เวอร์ชัน Web) — แอป desktop ใช้คนเดียว ไม่มี login (นับเป็นผู้ใช้ "local" สิทธิ์เต็ม)
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { promisify } from 'node:util';
import { HOME, config } from './config.js';
import { db } from './db.js';
import { dashboardTls } from './tls.js';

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
    last_login  INTEGER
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

export const LOCAL_USER = Object.freeze({ id: 0, username: 'local', role: 'admin', local: true, mustChange: false });

export const can = (user, perm) => Boolean(user && ROLES[user.role]?.perms.includes(perm));
export const permsOf = (user) => (user && ROLES[user.role]?.perms) || [];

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
  u && { id: u.id, username: u.username, role: u.role, disabled: Boolean(u.disabled), mustChange: Boolean(u.must_change), created: u.created, lastLogin: u.last_login };

export function listUsers() {
  return db.prepare('SELECT * FROM users ORDER BY username').all().map(pub);
}
const getUser = (id) => db.prepare('SELECT * FROM users WHERE id = ?').get(id);
const activeAdmins = () => db.prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND disabled = 0").get().n;
export const userCount = () => db.prepare('SELECT COUNT(*) AS n FROM users').get().n;

class AuthError extends Error {
  constructor(msg, status = 400) {
    super(msg);
    this.status = status;
  }
}

/** เพิ่มผู้ใช้ — คืนรหัสผ่านชั่วคราว (ผู้ใช้ต้องเปลี่ยนตอน login ครั้งแรก) */
export async function createUser(username, role) {
  username = String(username || '').trim();
  if (!USERNAME_RE.test(username)) throw new AuthError('ชื่อผู้ใช้ต้องยาว 3–64 ตัว ใช้ได้เฉพาะ a-z 0-9 . _ - @');
  if (!ROLES[role]) throw new AuthError('บทบาทไม่ถูกต้อง');
  if (db.prepare('SELECT 1 FROM users WHERE username = ?').get(username)) throw new AuthError(`มีผู้ใช้ชื่อ ${username} อยู่แล้ว`);
  const password = tempPassword();
  const r = db.prepare('INSERT INTO users(username, pass, role, must_change, created) VALUES(?, ?, ?, 1, ?)').run(username, await hashPassword(password), role, Date.now());
  return { user: pub(getUser(Number(r.lastInsertRowid))), password };
}

/** แก้บทบาท / ระงับบัญชี — กันไม่ให้ระบบเหลือ admin ที่ใช้งานได้ 0 คน */
export function updateUser(id, { role, disabled }, actor) {
  const u = getUser(id);
  if (!u) throw new AuthError('ไม่พบผู้ใช้', 404);
  if (role !== undefined && !ROLES[role]) throw new AuthError('บทบาทไม่ถูกต้อง');
  if (actor && actor.id === u.id && ((role !== undefined && role !== u.role) || disabled)) throw new AuthError('แก้บทบาทหรือระงับบัญชีของตัวเองไม่ได้ — ให้ admin คนอื่นทำ');
  const nextRole = role ?? u.role;
  const nextDisabled = disabled === undefined ? Boolean(u.disabled) : Boolean(disabled);
  const losesAdmin = u.role === 'admin' && !u.disabled && (nextRole !== 'admin' || nextDisabled);
  if (losesAdmin && activeAdmins() <= 1) throw new AuthError('ต้องมี admin ที่ใช้งานได้อย่างน้อย 1 คน');
  db.prepare('UPDATE users SET role = ?, disabled = ? WHERE id = ?').run(nextRole, nextDisabled ? 1 : 0, id);
  // เปลี่ยนสิทธิ์/ระงับ -> ตัด session เดิมทันที ให้ login ใหม่ด้วยสิทธิ์ใหม่
  if (nextRole !== u.role || nextDisabled) killSessions(id);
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
}, 10 * 60_000).unref();

/** ตรวจรหัสผ่าน แล้วสร้าง session — คืน { token, user } หรือโยน error ภาษาไทย */
export async function login(username, password, { ip = '', ua = '' } = {}) {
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
  fails.delete(kUser);
  const token = crypto.randomBytes(32).toString('base64url');
  const now = Date.now();
  const hours = Math.min(Math.max(Number(config.server.sessionHours) || 12, 1), 24 * 30);
  db.prepare('INSERT INTO sessions(id, user_id, created, expires, ip, ua) VALUES(?, ?, ?, ?, ?, ?)').run(sha(token), u.id, now, now + hours * 3600_000, ip, String(ua).slice(0, 200));
  db.prepare('UPDATE users SET last_login = ? WHERE id = ?').run(now, u.id);
  return { token, user: pub(u), maxAge: hours * 3600 };
}

export function logout(token) {
  if (token) db.prepare('DELETE FROM sessions WHERE id = ?').run(sha(token));
}

function killSessions(userId) {
  db.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId);
}

const sessionStmt = db.prepare(
  `SELECT u.id, u.username, u.role, u.disabled, u.must_change, s.expires FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ?`,
);

/** ผู้ใช้จาก cookie ของคำขอ (null = ยังไม่ login / หมดอายุ) */
export function sessionUser(token) {
  if (!token) return null;
  const row = sessionStmt.get(sha(token));
  if (!row) return null;
  if (row.expires < Date.now() || row.disabled) {
    logout(token);
    return null;
  }
  return { id: row.id, username: row.username, role: row.role, mustChange: Boolean(row.must_change), sid: sha(token) };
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
