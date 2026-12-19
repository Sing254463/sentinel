// เครื่องมือร่วมของชุดทดสอบ — เปิด Sentinel ตัวจริงในโฟลเดอร์ชั่วคราว ไม่แตะ config.json และฐานข้อมูลของคุณ
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const D = 'http://127.0.0.1:9790'; // แดชบอร์ด
export const C = 'http://127.0.0.1:9791'; // รับข้อมูลจาก agent
export const SENSOR = 'http://127.0.0.1:9792';
export const HOOK = 'http://127.0.0.1:9793'; // ปลายทาง webhook จำลอง
export const UPSTREAM = 'http://127.0.0.1:9799'; // เว็บจำลองหลังตัวดักจับ
export const PW = 'Correct-Horse-9'; // รหัสของบัญชีทดสอบ ใช้เฉพาะในฐานข้อมูลชั่วคราว
export const KEY = 'sharedsharedsharedshared1234';
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const NODE_ARGS = ['--disable-warning=ExperimentalWarning'];

/* ---------- โฟลเดอร์ชั่วคราว ---------- */
export const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-test-'));
const children = new Set();
process.on('exit', () => {
  for (const p of children) p.kill();
  if (process.exitCode === 0) fs.rmSync(TMP, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  else console.log(`เก็บไฟล์ไว้ให้ตรวจที่ ${TMP}`);
});
export function dir(name) {
  const p = path.join(TMP, name);
  fs.mkdirSync(p, { recursive: true });
  return p;
}

// ตัวแปร SENTINEL_* ของเครื่องนี้ (เช่น SENTINEL_CONFIG) ต้องไม่พาชุดทดสอบไปใช้ไฟล์จริง
function envFor(home, extra = {}) {
  if (!path.resolve(home).startsWith(TMP + path.sep)) throw new Error(`โฟลเดอร์ทดสอบต้องอยู่ใน ${TMP}`);
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^SENTINEL_/i.test(k)));
  return { ...env, SENTINEL_HOME: home, ...extra };
}

/** สร้างโฟลเดอร์ข้อมูลใหม่พร้อม config.json ที่ไม่ออกอินเทอร์เน็ต (over = ค่าที่ต้องการแทน) */
export function home(name, over = {}) {
  const h = dir(name);
  fs.mkdirSync(path.join(h, 'data'), { recursive: true });
  const off = { enabled: false };
  fs.writeFileSync(
    path.join(h, 'config.json'),
    JSON.stringify({
      sensor: { host: '127.0.0.1', port: 9792 },
      dashboard: { host: '127.0.0.1', port: 9790, token: '' },
      server: { enabled: true },
      ingest: { apiKey: KEY, sharedKey: true },
      collector: { enabled: true, host: '127.0.0.1', port: 9791 },
      demoTarget: off,
      kev: off,
      vulnFeed: off,
      sigFeed: off,
      inventory: off,
      ...over,
    }),
  );
  return h;
}

/* ---------- เปิด / ปิด Sentinel ---------- */
export async function start(h, { root = ROOT, env = {} } = {}) {
  try {
    await fetch(`${D}/api/auth`);
  } catch {
    const p = spawn(process.execPath, [...NODE_ARGS, path.join(root, 'src/index.js')], { env: envFor(h, env), cwd: h });
    children.add(p);
    p.log = '';
    p.stdout.on('data', (d) => (p.log += d));
    p.stderr.on('data', (d) => (p.log += d));
    for (let i = 0; i < 100 && p.exitCode === null; i++) {
      try {
        await fetch(`${D}/api/auth`);
        return p;
      } catch {
        await sleep(150);
      }
    }
    throw new Error(`Sentinel ไม่เปิด:\n${p.log}`);
  }
  throw new Error('พอร์ต 9790 ถูกใช้อยู่ — ปิดโปรแกรมนั้นก่อน');
}
export async function stop(p) {
  if (p.exitCode === null && p.signalCode === null) {
    const gone = new Promise((r) => p.once('exit', r));
    p.kill();
    await gone;
  }
  children.delete(p);
}
export const cli = (h, script, ...args) =>
  spawnSync(process.execPath, [...NODE_ARGS, path.join(ROOT, 'scripts', script), ...args], { env: envFor(h), cwd: ROOT, encoding: 'utf8' });

/** ไฟล์ของรุ่นที่ออกไปแล้ว จาก git tag — null ถ้า clone มาแบบไม่มี tag */
export function release(tag) {
  const out = path.join(TMP, tag);
  try {
    const tar = execFileSync('git', ['archive', '--format=tar', tag, 'src', 'public', 'scripts', 'agent', 'package.json', 'config.example.json'], {
      cwd: ROOT,
      maxBuffer: 1 << 28,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    fs.mkdirSync(out, { recursive: true });
    fs.writeFileSync(`${out}.tar`, tar);
    execFileSync('tar', ['-xf', `${tag}.tar`, '-C', tag], { cwd: TMP });
    return out;
  } catch {
    return null;
  }
}

/* ---------- ผู้ใช้แดชบอร์ด ---------- */
export function client() {
  let cookie = '';
  const f = async (p, { method = 'GET', body, raw, headers = {} } = {}) => {
    const r = await fetch(D + p, {
      method,
      headers: { 'x-sentinel-csrf': '1', cookie, ...(body ? { 'content-type': 'application/json' } : {}), ...headers },
      body: body && JSON.stringify(body),
    });
    const sc = r.headers.get('set-cookie');
    if (sc) cookie = sc.split(';')[0];
    const t = await r.text();
    if (raw) return { status: r.status, text: t };
    let j = t;
    try {
      j = JSON.parse(t);
    } catch {}
    return { status: r.status, j, t };
  };
  f.cookie = () => cookie;
  f.post = (p, body = {}) => f(p, { method: 'POST', body });
  /** next = ตั้งรหัสใหม่ทันที (login ครั้งแรกถูกบังคับ) */
  f.login = async (username, password, next) => {
    const a = await f.post('/api/login', { username, password });
    if (next) {
      const b = await f.post('/api/me/password', { current: password, next });
      if (b.status !== 200) throw new Error(b.t);
    }
    return a;
  };
  return f;
}
/** login admin ครั้งแรกด้วยรหัสชั่วคราว แล้วตั้งเป็น PW */
export async function firstAdmin(h) {
  const a = client();
  await a.login('admin', /password: (.+)/.exec(fs.readFileSync(path.join(h, 'initial-admin-password.txt'), 'utf8'))[1].trim(), PW);
  return a;
}
export async function sse(cookie) {
  const ac = new AbortController();
  const s = { events: [], closed: false, close: () => ac.abort() };
  const r = await fetch(`${D}/api/stream`, { headers: { cookie }, signal: ac.signal });
  s.status = r.status;
  (async () => {
    let buf = '';
    const dec = new TextDecoder();
    try {
      for await (const c of r.body) {
        buf += dec.decode(c, { stream: true });
        for (let i; (i = buf.indexOf('\n\n')) >= 0; buf = buf.slice(i + 2)) {
          const m = /event: (\w+)\ndata: (.*)/s.exec(buf.slice(0, i));
          if (m) s.events.push({ kind: m[1], data: JSON.parse(m[2]), raw: m[2] });
        }
      }
    } catch {}
    s.closed = true;
  })();
  return s;
}

/* ---------- ฝั่ง agent ---------- */
export const agent = (key, what, body) =>
  fetch(`${C}/api/agent/${what}`, { method: 'POST', headers: { 'x-api-key': key, 'content-type': 'application/json' }, body: JSON.stringify(body) }).then(async (r) => ({
    status: r.status,
    j: await r.json(),
  }));
/** ส่ง log ของ IIS หนึ่งบรรทัดที่มี SQL injection */
export function attack(key, name, ip, marker) {
  const [day, time] = new Date().toISOString().split('T');
  return agent(key, 'logs', {
    agent: { name, host: name, version: '1.3.0' },
    format: 'w3c',
    fields: '#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status',
    lines: [`${day} ${time.slice(0, 8)} 10.0.0.1 GET /${marker}.php id=1+UNION+SELECT+password+FROM+users-- 443 - ${ip} Mozilla/5.0 200`],
  });
}
/** agent ตัวจริงด้วย PowerShell 5.1 */
export const psArgs = (file, ...args) => ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', file, ...args];
export function psEnv(agentHome) {
  const env = envFor(agentHome, { SENTINEL_AGENT_HOME: path.resolve(agentHome) });
  delete env.PSModulePath; // ของ PowerShell 7 ทำให้ 5.1 โหลดโมดูลผิดตัว
  return env;
}
export function psStart(args, env) {
  const p = spawn('powershell.exe', args, { env });
  children.add(p);
  p.log = '';
  p.stdout.on('data', (d) => (p.log += d));
  p.stderr.on('data', (d) => (p.log += d));
  return p;
}

/** เซิร์ฟเวอร์จำลอง: got = [{ path, j }] */
export async function listen(port, handler) {
  const got = [];
  const server = http.createServer((q, r) => {
    let b = '';
    q.on('data', (c) => (b += c));
    q.on('end', () => {
      const j = /json/.test(q.headers['content-type'] || '') && b ? JSON.parse(b) : null;
      got.push({ path: q.url, j });
      if (handler) handler(q, r, j, b);
      else r.end('ok');
    });
  });
  await new Promise((res, rej) => server.once('error', rej).listen(port, '127.0.0.1', res));
  server.unref();
  return Object.assign(got, { close: () => (server.close(), server.closeAllConnections()) });
}

/* ---------- ผล ---------- */
let pass = 0;
let fail = 0;
export function ok(cond, name, extra) {
  cond ? pass++ : fail++;
  const x = cond || extra === undefined ? '' : `  ${(typeof extra === 'string' ? extra : JSON.stringify(extra) || '').slice(0, 900)}`;
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${x}`);
}
/** เรียกท้ายทุกชุด — ไม่เรียก = ถือว่าไม่ผ่าน (run.mjs ตรวจบรรทัดสรุปนี้) */
export function done() {
  console.log(`${pass} ผ่าน / ${fail} ไม่ผ่าน`);
  process.exitCode = fail || !pass ? 1 : 0;
  process.exit();
}
export function skip(why) {
  console.log(`SKIP  ${why}`);
  process.exitCode = 0;
  process.exit();
}
