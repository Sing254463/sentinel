// agent ตัวจริง (PowerShell 5.1) กับโฟลเดอร์เว็บจำลอง: สัญญาณเรียกค่าไถ่, รุ่นซอฟต์แวร์, การถอน (ราว 2 นาที)
// ใช้รอบตรวจสั้นลง และอ่านรายการ shadow copy จากไฟล์แทนของเครื่อง · ของจริงทดสอบใน test/sandbox
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { C, ROOT, TMP, dir, done, listen, ok, psArgs, psEnv, psStart, skip, sleep } from '../lib.mjs';

if (process.platform !== 'win32') skip('ต้องใช้ Windows');
const evs = [];
const byes = [];
const beats = [];
let down = false;
await listen(9791, (q, r, j) => {
  if (down) {
    r.statusCode = 503;
    return r.end();
  }
  if (q.url.endsWith('/events')) evs.push(...j.events);
  if (q.url.endsWith('/bye')) byes.push(j);
  if (q.url.endsWith('/heartbeat')) beats.push(j);
  r.setHeader('content-type', 'application/json');
  r.end('{"ok":true,"name":"T"}');
});
const W = dir('web').replace(/\\/g, '/');
const AH = dir('agent-home');
const IIS = dir('iis');
fs.writeFileSync(path.join(IIS, 'u_ex261220.log'), '#Fields: date time\n');
const R = (n) => crypto.randomBytes(n);
const txt = (n) => '<%@ Page Language="C#" %>\n' + 'สวัสดี <div class="row">hello world</div>\n'.repeat(n);
fs.mkdirSync(W + '/uploads');
fs.mkdirSync(W + '/pages');
for (let i = 0; i < 60; i++) fs.writeFileSync(`${W}/uploads/doc${i}.pdf`, R(3000));
for (let i = 0; i < 12; i++) fs.writeFileSync(`${W}/pages/p${i}.aspx`, txt(40 + i));
fs.writeFileSync(W + '/web.config', '<configuration>' + ' <a/>\n'.repeat(90) + '</configuration>');
fs.writeFileSync(W + '/pages/how-to-decrypt.txt', 'มีอยู่ก่อนแล้ว');
const shadow = path.join(TMP, 'shadows.json').replace(/\\/g, '/');
const day = Date.now() - 86400000;
const sh = (o) => fs.writeFileSync(shadow, JSON.stringify(o));
const three = { a: { vol: 'V1', t: day, ca: true }, b: { vol: 'V1', t: day + 1, ca: true }, c: { vol: 'V1', t: day + 2, ca: true } };
sh(three);
let src = fs.readFileSync(path.join(ROOT, 'agent/sentinel-agent.ps1'), 'utf8');
const rep = (a, b) => {
  if (!src.includes(a)) throw new Error('ไม่พบ ' + a);
  src = src.replace(a, b);
};
rep("$TaskName = 'SentinelAgent'", "$TaskName = 'SentinelAgentTest'"); // -Uninstall ในชุดนี้ต้องไม่ถอน agent ตัวจริงของเครื่องที่รันทดสอบ
rep('$FimEverySec = 60', '$FimEverySec = 2');
rep('$ShadowEverySec = 120', '$ShadowEverySec = 2');
rep(
  'function Invoke-ShadowCheck {',
  `function Get-Shadows { $h = @{}; $o = Get-Content '${shadow}' -Raw | ConvertFrom-Json; foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = @{ vol = [string]$p.Value.vol; t = [int64]$p.Value.t; ca = [bool]$p.Value.ca } }; return $h }\nfunction Invoke-ShadowCheck {`,
);
const ps = path.join(TMP, 'agent-test.ps1');
fs.writeFileSync(ps, src);
const env = psEnv(AH);
const settings = ['-Collector', C, '-ApiKey', 'k'.repeat(24), '-LogDir', IIS, '-Name', 'T', '-WebRoot', W, '-NoEventLog', '-IntervalSec', '1'];
const started = [];
const run = (...extra) => {
  const x = psStart(psArgs(ps, ...settings, ...extra), env);
  started.push(x);
  return x;
};
const log = () => started.map((x) => x.log).join('\n');
const rn = (t) => evs.filter((e) => e.type === t);
const wait = async (f, s = 25) => {
  for (let i = 0; i < s * 4; i++) {
    try {
      if (f()) return true;
    } catch (e) {
      if (e.code !== 'EBUSY') throw e; // agent กำลังเขียนไฟล์นั้นอยู่
    }
    await sleep(250);
  }
  return false;
};
let p = run();
await wait(
  () =>
    fs.existsSync(AH + '/sentinel-agent.ransom.json') &&
    /"notes"/.test(fs.readFileSync(AH + '/sentinel-agent.ransom.json', 'utf8')) &&
    fs.existsSync(AH + '/sentinel-agent.fim.json'),
);
await sleep(6000);
ok(!evs.filter((e) => /ransom/.test(e.type)).length, 'เริ่มครั้งแรก: ไม่แจ้งไฟล์/สำเนาที่มีอยู่แล้ว', evs);
ok(beats[0]?.agent.ransom === true, 'แจ้งสถานะว่าเปิดอยู่', beats[0]);
await wait(() => beats.some((b) => b.software));
const sw = beats.find((b) => b.software)?.software;
ok(sw?.os?.build > 0 && sw.node?.some((n) => n.version === process.versions.node && n.running), 'รายงานรุ่น Windows และ Node.js ที่ทำงานอยู่', sw);
/* ---- สิ่งปกติที่ต้องไม่แจ้ง ---- */
for (let i = 0; i < 40; i++) {
  fs.writeFileSync(`${W}/uploads/new${i}.pdf`, R(2000));
  fs.writeFileSync(`${W}/uploads/model${i}.usdz3`, R(3000));
} // อัปโหลดนามสกุลแปลก แต่ไฟล์เดิมไม่หาย
for (let i = 0; i < 12; i++) fs.writeFileSync(`${W}/pages/p${i}.aspx`, txt(80 + i));
for (let i = 0; i < 30; i++) fs.writeFileSync(`${W}/pages/n${i}.aspx`, txt(20 + i)); // deploy
for (let i = 0; i < 25; i++) {
  fs.rmSync(`${W}/uploads/doc${i}.pdf`);
  fs.writeFileSync(`${W}/pages/t${i}.xcustom`, 'ข้อความธรรมดา\n'.repeat(60));
} // ลบของเก่า + ไฟล์ข้อความนามสกุลแปลก
fs.writeFileSync(W + '/pages/restore-guide.html', 'x');
fs.writeFileSync(W + '/pages/readme.txt', 'x');
fs.writeFileSync(W + '/pages/jquery.readme.txt', 'x');
fs.writeFileSync(W + '/pages/data-recovery-service.aspx', txt(9));
sh({ b: three.b, c: three.c, d: { vol: 'V1', t: Date.now(), ca: true } }); // Windows หมุนชุดเก่าออก
await sleep(9000);
ok(
  !evs.filter((e) => /ransom/.test(e.type)).length && evs.some((e) => e.rule === 'fim-deploy'),
  'deploy / อัปโหลด / ลบไฟล์ / หมุนสำเนาเก่า ไม่แจ้งเป็น ransomware',
  evs.filter((e) => /ransom/.test(e.type)),
);
sh({ b: three.b, c: three.c, d: { vol: 'V1', t: Date.now(), ca: true }, tmp: { vol: 'V1', t: Date.now() - 60000, ca: false } });
await sleep(4000);
sh({ b: three.b, c: three.c, d: { vol: 'V1', t: Date.now(), ca: true } });
await sleep(4000);
ok(!rn('ransom_shadow').length, 'สำเนาชั่วคราวของโปรแกรมสำรองข้อมูล ไม่แจ้ง', rn('ransom_shadow'));
/* ---- ลบ shadow ---- */
down = true;
sh({});
await sleep(5000);
down = false;
await wait(() => rn('ransom_shadow').length, 40);
await sleep(3000);
ok(
  rn('ransom_shadow').length === 1 && rn('ransom_shadow')[0].severity === 'critical',
  'ลบสำเนาทั้งหมด -> วิกฤต ครั้งเดียว (แม้ Sentinel ล่มตอนนั้น ส่งซ้ำให้ภายหลัง)',
  rn('ransom_shadow'),
);
/* ---- เข้ารหัส + เปลี่ยนนามสกุล ---- */
for (const d of ['uploads', 'pages'])
  for (const f of fs.readdirSync(W + '/' + d)) {
    if (/\.(pdf|aspx)$/.test(f)) {
      fs.writeFileSync(`${W}/${d}/${f}`, R(2500));
      fs.renameSync(`${W}/${d}/${f}`, `${W}/${d}/${f}.l0ck9`);
    }
  }
fs.writeFileSync(W + '/uploads/HOW_TO_DECRYPT.txt', 'pay');
fs.writeFileSync(W + '/aB3dE9xYz.README.txt', 'pay');
await wait(() => rn('ransom_files').length && rn('ransom_note').length, 30);
await sleep(6000);
const rf = rn('ransom_files');
ok(rf.length >= 1 && rf.length <= 2 && rf[0].severity === 'critical' && rf[0].details.extensions.includes('.l0ck9'), 'เข้ารหัส + เปลี่ยนนามสกุล -> วิกฤต', rf);
const nn = rn('ransom_note');
ok(nn.length >= 1 && nn.some((x) => /HOW_TO_DECRYPT/.test(x.message)) && nn.some((x) => /aB3dE9xYz/.test(x.message)) && nn[0].severity === 'high', 'พบไฟล์เรียกค่าไถ่', nn);
ok(!evs.some((e) => /มีอยู่ก่อนแล้ว|how-to-decrypt\.txt/.test(e.message)), 'ไม่แจ้งไฟล์ที่มีอยู่ก่อนติดตั้ง');
let n0 = evs.filter((e) => /ransom/.test(e.type)).length;
p.kill();
await sleep(1500);
p = run();
await sleep(12000);
ok(evs.filter((e) => /ransom/.test(e.type)).length === n0, 'เริ่ม agent ใหม่ไม่แจ้งซ้ำ', evs.slice(-2));
/* ---- เข้ารหัสทับโดยไม่เปลี่ยนชื่อ ---- */
for (let i = 0; i < 12; i++) fs.writeFileSync(`${W}/pages/q${i}.aspx`, txt(50 + i));
await sleep(6000);
n0 = rn('ransom_files').length;
for (let i = 0; i < 12; i++) fs.writeFileSync(`${W}/pages/q${i}.aspx`, R(4000));
await wait(() => rn('ransom_files').length > n0, 20);
ok(rn('ransom_files').at(-1)?.rule === 'ransom-inplace' && rn('ransom_files').length === n0 + 1, 'เข้ารหัสทับไฟล์เดิม -> วิกฤต', rn('ransom_files').slice(-1));
p.kill();
await sleep(1000);
/* ---- -NoRansom + log ---- */
n0 = evs.length;
fs.rmSync(AH, { recursive: true, force: true });
fs.mkdirSync(AH);
beats.length = 0;
p = run('-NoRansom');
await sleep(7000);
fs.writeFileSync(W + '/HOW_TO_RESTORE_FILES.txt', 'x');
await sleep(5000);
ok(
  !evs.slice(n0).some((e) => /ransom/.test(e.type)) && beats[0]?.agent.ransom === false && !fs.existsSync(AH + '/sentinel-agent.ransom.json'),
  '-NoRansom ปิดจริง',
  evs.slice(n0),
);
p.kill();
ok(
  !/retry in/.test(
    log()
      .replace(/.*503.*retry.*/g, '')
      .replace(/.*\(503\).*/g, ''),
  ),
  'log ของ agent ไม่มี error',
  log()
    .split('\n')
    .filter((l) => /WARN/.test(l)),
);
/* ---- uninstall ---- */
fs.writeFileSync(AH + '/sentinel-agent.config.json', '\uFEFF' + JSON.stringify({ Collector: C + '/', ApiKey: 'k'.repeat(24), Name: 'เครื่องไทย' }));
const child = psStart(psArgs(ps, '-Uninstall'), env);
await new Promise((r) => child.on('exit', r));
ok(byes.length === 1 && byes[0].agent.name === 'เครื่องไทย' && /\\/.test(byes[0].by), '-Uninstall บอก Sentinel', [byes, child.log]);
spawnSync('icacls', [AH, '/reset', '/T', '/C', '/Q']); // -Uninstall ล็อกโฟลเดอร์ไว้เมื่อไม่ได้รันแบบ admin
done();
