// npm run test:ui — เปิดหน้าเว็บจริงใน Electron แล้วกดใช้งาน (ภาพหน้าจออยู่ในโฟลเดอร์ที่แสดงตอนจบ)
//   SENTINEL_TEST_ELECTRON=<electron.exe>  ใช้ Electron ตัวอื่น เช่น เมื่อ Smart App Control บล็อกรุ่นใหม่
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ROOT, agent, client, done, dir, firstAdmin, home, ok, release, start, stop, PW } from '../lib.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const exe = process.env.SENTINEL_TEST_ELECTRON || createRequire(import.meta.url)('electron');
const shots = path.join(ROOT, 'dist', 'test-ui');
fs.rmSync(shots, { recursive: true, force: true });
fs.mkdirSync(shots, { recursive: true });

async function browser(mode) {
  const env = { ...process.env, UI_MODE: mode, UI_SHOTS: shots, UI_DATA: dir(`electron-${mode}`), UI_PW: PW };
  delete env.ELECTRON_RUN_AS_NODE;
  const e = spawn(exe, [path.join(here, 'app.cjs')], { env, stdio: ['ignore', 'pipe', 'inherit'] });
  let out = '';
  e.stdout.setEncoding('utf8').on('data', (d) => (out += d));
  const code = await new Promise((r, j) => (e.on('exit', r), e.on('error', j)));
  const lines = out.split('\n').filter((l) => l.startsWith('{'));
  for (const l of lines) {
    const { c, n, x } = JSON.parse(l);
    ok(c, n, x);
  }
  ok(code === 0 && lines.length > 0, `${mode}: ทดสอบจนจบ`, out.slice(-800));
}

/* ---------- หน้าที่ใช้งานทั่วไป ---------- */
let H = home('main');
let p = await start(H);
let a = await firstAdmin(H);
const key = (await a.post('/api/keys', { customer: 'Alpha', label: '' })).j.key;
const A = (name, o = {}) => ({ name, host: name, version: '1.7.0', fim: 'C:\\w', fimFiles: 10, eventLog: true, ransom: true, ...o });
await agent(key, 'heartbeat', { agent: A('WEB1') });
await agent(key, 'heartbeat', { agent: A('GONE') });
await agent(key, 'heartbeat', { agent: { name: 'OLD', host: 'OLD', version: '1.6.0', fim: 'C:\\w', eventLog: true } });
await agent(key, 'bye', { agent: A('GONE'), by: 'X\\<img src=x onerror=window.__x=1>' });
await agent(key, 'events', {
  agent: A('WEB1'),
  events: [
    { type: 'ransom_shadow', severity: 'critical', message: 'สำเนาสำรองของ Windows (shadow copy) ของ C:\\ ถูกลบ 3 ชุด ไม่เหลือเลย' },
    { type: 'ransom_files', severity: 'critical', message: 'ไฟล์ในโฟลเดอร์เว็บ 158 ไฟล์' },
  ],
});
const it = (await a.post('/api/users', { username: 'it.one', role: 'it' })).j;
await client().login('it.one', it.password, PW);
await browser('main');
await stop(p);

/* ---------- "มีอะไรใหม่" + ทัวร์ หลังอัปเดต ---------- */
const old = release('v0.7.0');
if (old) {
  H = home('upgrade');
  p = await start(H, { root: old });
  a = await firstAdmin(H);
  await a.post('/api/keys', { customer: 'Alpha', label: '' });
  const u = (await a.post('/api/users', { username: 'scoped.it', role: 'it', customers: ['Alpha'] })).j;
  await client().login('scoped.it', u.password, PW);
  await stop(p);
  p = await start(H);
  await browser('whatsnew');
  await stop(p);
}
console.log(`ภาพหน้าจอ: ${shots}`);
done();
