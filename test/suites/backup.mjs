// สำรองและกู้คืน: ระบบไม่ค้างระหว่างสำรอง, เก็บตามจำนวน, ไฟล์เสียไม่ทับของเดิม, กู้คืนแล้วข้อมูลครบ
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { DatabaseSync } from 'node:sqlite';
import { PW, cli, client, done, firstAdmin, home, ok, sleep, start, stop } from '../lib.mjs';

const EVENTS = 60_000;
const H = home('home');
let p = await start(H);
const a = await firstAdmin(H);
const it = (await a.post('/api/users', { username: 'it.one', role: 'it' })).j;
await stop(p);
{
  const d = new DatabaseSync(H + '/data/sentinel.db');
  const add = d.prepare('INSERT INTO events (ts, ip, type, severity, score, evidence, source, path) VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
  d.exec('BEGIN');
  for (let i = 0; i < EVENTS; i++) add.run(Date.now() - i * 1000, `192.0.2.${i % 250}`, 'sqli', 'high', 20, 'x'.repeat(300) + i, 'sensor', `/a?id=${i}`);
  d.exec('COMMIT');
  d.close();
}

/* ---------- สำรอง ---------- */
p = await start(H);
let slowest = 0;
let finished = false;
const job = a.post('/api/backup/run').finally(() => (finished = true));
while (!finished) {
  const t = performance.now();
  await a('/api/me');
  slowest = Math.max(slowest, performance.now() - t);
  await sleep(20);
}
let r = await job;
ok(r.status === 200 && r.j.last?.events === EVENTS && r.j.files.length === 1 && r.j.sameDisk, 'สำรองสำเร็จ', r.j);
ok(slowest < 1000, 'ระหว่างสำรอง server ยังตอบได้', `ช้าสุด ${Math.round(slowest)} ms`);
const first = r.j.last.file;
const bd = H + '/data/backups';
const files = fs.readdirSync(bd);
ok(files.length === 2 && files.some((f) => /\.db\.gz$/.test(f)) && files.some((f) => /\.config\.json$/.test(f)), 'ได้ฐานข้อมูล + config', files);
const un = H + '/un.db';
fs.writeFileSync(
  un,
  zlib.gunzipSync(
    fs.readFileSync(
      path.join(
        bd,
        files.find((f) => /gz$/.test(f)),
      ),
    ),
  ),
);
const d = new DatabaseSync(un);
ok(d.prepare('PRAGMA integrity_check').get().integrity_check === 'ok' && d.prepare('SELECT COUNT(*) n FROM users').get().n === 2, 'แตกไฟล์แล้วเปิดได้ ผู้ใช้ครบ');
d.close();
ok(!fs.readdirSync(H + '/data').some((f) => /backup-tmp/.test(f)), 'ไม่เหลือไฟล์ชั่วคราว', fs.readdirSync(H + '/data'));
fs.writeFileSync(bd + '/อย่าลบ.txt', 'x');
fs.writeFileSync(bd + '/sentinel-20200101-000000.db.gz.bak', 'x');
for (let i = 0; i < 8; i++) {
  await a.post('/api/backup/run');
  await sleep(1050);
}
const left = fs.readdirSync(bd);
ok(
  left.filter((f) => f.endsWith('.db.gz')).length === 7 &&
    left.filter((f) => f.endsWith('.config.json')).length === 7 &&
    left.includes('อย่าลบ.txt') &&
    left.includes('sentinel-20200101-000000.db.gz.bak'),
  'เก็บ 7 ชุด ไม่ลบไฟล์อื่นในโฟลเดอร์',
  left,
);
const v = client();
await v.login('it.one', it.password, PW);
ok((await v('/api/backup')).status === 403 && (await v.post('/api/backup/run')).status === 403, 'IT สั่งสำรองไม่ได้');

/* ---------- กู้คืน ---------- */
const newest = fs
  .readdirSync(bd)
  .filter((f) => f.endsWith('.db.gz'))
  .sort()
  .at(-1);
ok(!fs.existsSync(path.join(bd, first)) && cli(H, 'restore.mjs').stdout.includes(newest), 'restore: แสดงรายการสำเนา');
r = cli(H, 'restore.mjs', newest);
ok(r.status === 1 && /ยังทำงานอยู่/.test(r.stderr), 'restore: ไม่ยอมทำขณะ Sentinel เปิดอยู่', r.stderr);
await a.post('/api/users', { username: 'later.user', role: 'it' });
await stop(p);
fs.writeFileSync(H + '/bad.db.gz', crypto.randomBytes(5000));
r = cli(H, 'restore.mjs', H + '/bad.db.gz');
ok(r.status === 1 && fs.existsSync(H + '/data/sentinel.db'), 'restore: ไฟล์เสีย ไม่แตะของเดิม', r.stderr);
r = cli(H, 'restore.mjs', newest, '--config');
ok(r.status === 0 && fs.readdirSync(H + '/data').some((f) => /before-restore/.test(f)), 'restore: สำเร็จ และเก็บของเดิมไว้', r.stderr);
p = await start(H);
ok((await a('/api/me')).status === 401, 'restore: session เดิมใช้ไม่ได้');
await a.login('admin', PW);
const names = (await a('/api/users')).j.users.map((u) => u.username).sort();
ok(names.join() === 'admin,it.one' && (await a('/api/events?range=30d')).j.total === EVENTS, 'restore: ข้อมูลกลับเป็นตอนที่สำรอง', names);

/* ---------- ปลายทางใช้ไม่ได้ / แอป desktop ---------- */
await stop(p);
const cfgFile = H + '/config.json';
const cj = JSON.parse(fs.readFileSync(cfgFile));
cj.backup = { dir: 'Q:\\nope', everyHours: 1 };
fs.writeFileSync(cfgFile, JSON.stringify(cj));
p = await start(H);
r = await a.post('/api/backup/run');
ok(r.status === 500 && /ไดรฟ์ปลายทาง|โฟลเดอร์/.test(r.j.error), 'ปลายทางไม่มี -> บอกสาเหตุ', r.j);
ok(!/undefined|TypeError|ReferenceError/.test(p.log), 'log ไม่มี error แปลก', p.log);
await stop(p);

p = await start(H, { env: { SENTINEL_DESKTOP: '1' } });
ok((await client()('/api/backup')).status === 200, 'แอป desktop มีสำรองข้อมูลด้วย');
await stop(p);
done();
