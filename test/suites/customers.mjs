// แยกข้อมูลตามลูกค้า: อัปเดตจาก v0.5.2, สิทธิ์ของผู้ใช้ที่จำกัดลูกค้า, ช่องทางแจ้งเตือนของแต่ละลูกค้า
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { HOOK, KEY, PW, attack, client, done, firstAdmin, home, listen, ok, release, skip, sleep, sse, start, stop } from '../lib.mjs';

const old = release('v0.5.2') || skip('ไม่มี git tag v0.5.2 (git fetch --tags)');
const KA = 'บริษัท ก';
const KB = 'Beta Co';
const H = home('home', { storage: { dbPath: 'data/sentinel.db', retentionDays: 30 }, alerts: { cooldownSec: 300 } });
const cfg = () => JSON.parse(fs.readFileSync(H + '/config.json', 'utf8'));
const got = await listen(9793);

/* ---------- ข้อมูลที่ v0.5.2 สร้างไว้ ---------- */
const keys = {};
let p = await start(H, { root: old });
{
  const a = await firstAdmin(H);
  const ids = {};
  for (const c of [KA, KB, '__proto__', 'Gone Ltd']) {
    const r = await a.post('/api/keys', { customer: c });
    Object.defineProperty(keys, c, { value: r.j.key, enumerable: true });
    ids[`${c}#`] = r.j.id;
  }
  await attack(keys[KA], 'WEB01', '203.0.113.10', 'olda');
  await attack(keys[KB], 'WEB01', '203.0.113.20', 'oldb');
  await attack(keys['Gone Ltd'], 'X', '203.0.113.30', 'oldg');
  await a(`/api/keys/${ids['Gone Ltd#']}`, { method: 'DELETE' });
  await attack(KEY, 'SHARED01', '203.0.113.40', 'olds');
  await a.post('/api/users', { username: 'olduser', role: 'viewer' });
  await sleep(2500); // ยอดคำขอบันทึกเป็นรอบ
}
await stop(p);
{
  const db = new DatabaseSync(H + '/data/sentinel.db');
  const add = db.prepare('INSERT INTO events (ts, ip, type, severity, source, path) VALUES (?, ?, ?, ?, ?, ?)');
  add.run(Date.now() - 3600e3, '203.0.113.50', 'sqli', 'high', 'agent:fake/box', '/legacy');
  add.run(Date.now() - 60 * 864e5, '203.0.113.10', 'sqli', 'high', `agent:${KA}/WEB01`, '/sixty');
  db.close();
}
p = await start(H);

console.log('\n== อัปเกรดจาก v0.5.2 ==');
const a = client();
ok((await a.login('admin', PW)).status === 200, 'admin เดิม login ได้');
const all = (await a('/api/events?range=90d&limit=100')).j;
const by = (src) => all.rows.find((e) => e.source === src);
ok(by('agent:บริษัท ก/WEB01')?.customer === KA && by('agent:Beta Co/WEB01')?.customer === KB, 'เติมลูกค้าให้ประวัติเดิม');
ok(by('agent:Gone Ltd/X')?.customer === 'Gone Ltd', 'ลูกค้าที่ลบ key ไปแล้วยังแยกได้ (จาก audit log)');
ok(by('agent:fake/box')?.customer === '', 'ชื่อเครื่องรุ่นเก่าที่มี / ไม่ถูกนับเป็นลูกค้า');
ok(by('agent:SHARED01')?.customer === '', 'key กลาง = ไม่ระบุลูกค้า');
ok(cfg().storage.retentionDays === 90, 'retention 30 -> 90', cfg().storage.retentionDays);
ok(
  all.rows.some((e) => e.path === '/sixty'),
  'เหตุการณ์อายุ 60 วันยังอยู่และเห็นในช่วง 90 วัน',
);
const users0 = (await a('/api/users')).j.users;
ok(
  users0.every((u) => u.customers === null),
  'ผู้ใช้เดิมเห็นทุกลูกค้าเหมือนเดิม',
);
ok(all.rows.length === all.total, 'จำนวนรวมตรง');

console.log('\n== กรองทีละลูกค้า (admin) ==');
const cust = (await a('/api/customers')).j.customers;
ok(
  cust
    .map((c) => c.name)
    .sort()
    .join() === [KA, KB, '__proto__', 'Gone Ltd'].sort().join(),
  'รายชื่อลูกค้าครบ',
  JSON.stringify(cust),
);
const q = (c) => encodeURIComponent(c);
const ea = (await a(`/api/events?range=90d&customer=${q(KA)}`)).j;
ok(ea.total === 2 && ea.rows.every((e) => e.customer === KA), 'events กรองลูกค้า', ea.total);
ok(
  (await a(`/api/events?range=90d&customer=${q('/')}`)).j.rows.every((e) => e.customer === ''),
  'ไม่ระบุลูกค้า',
);
await attack(keys[KA], 'WEB01', '203.0.113.11', 'newa');
await attack(keys[KB], 'WEB02', '203.0.113.21', 'newb');
const oa = (await a(`/api/overview?range=24h&customer=${q(KA)}`)).j,
  oall = (await a('/api/overview?range=24h')).j;
ok(
  oa.kpi.events === 2 &&
    oa.topIps.every((x) => ['203.0.113.10', '203.0.113.11'].includes(x.ip)) &&
    oa.types.reduce((s, t) => s + t.n, 0) === 2 &&
    oa.timeline.reduce((s, t) => s + t.n, 0) === 2,
  'overview กรองทุกส่วน',
  JSON.stringify(oa),
);
ok(oa.traffic === 1 && oall.traffic === 6 && oa.activeBlocks === undefined && oall.activeBlocks === 0, 'ยอดคำขอแยกตามลูกค้า', `${oa.traffic} ${oall.traffic}`);
ok((await a(`/api/overview?range=24h&customer=${q('/')}`)).j.traffic === null, 'ยอดคำขอของ "ไม่ระบุลูกค้า" = ไม่ทราบ');
const csv = (await a(`/api/export.csv?range=90d&customer=${q(KB)}`, { raw: true })).text;
ok(csv.includes('oldb') && csv.includes('newb') && !csv.includes('olda') && csv.includes('"Beta Co"'), 'CSV กรองลูกค้า');

console.log('\n== ผู้ใช้ที่จำกัดลูกค้า ==');
const mk = async (username, role, customers) => a('/api/users', { method: 'POST', body: { username, role, customers } });
ok((await mk('xadm', 'admin', [KA])).status === 400, 'จำกัดลูกค้าของ admin ไม่ได้');
ok(
  (await mk('xempty', 'it', [])).status === 400 &&
    (await mk('xbad', 'it', 'abc')).status === 400 &&
    (await mk('xbad2', 'it', ['a/b'])).status === 400 &&
    (await mk('xbad3', 'it', [{}])).status === 400,
  'รายชื่อว่าง/ผิดรูปแบบถูกปฏิเสธ',
);
ok((await a('/api/users')).j.users.length === 2, 'ไม่มีผู้ใช้ค้างจากคำขอที่ผิด');
const cl = {};
for (const [n, r] of [
  ['it.a', 'it'],
  ['dev.a', 'dev'],
  ['view.a', 'viewer'],
]) {
  const x = await mk(n, r, [KA]);
  cl[n] = client();
  await cl[n].login(n, x.j.password, PW);
}
const it = cl['it.a'],
  dev = cl['dev.a'];
const me = (await it('/api/auth')).j;
ok(me.user.customers.join() === KA && me.perms.join() === 'view,agents,scan', 'IT เหลือสิทธิ์ view/agents/scan', me.perms);
ok((await dev('/api/auth')).j.perms.join() === 'view,scan', 'Dev เหลือ view/scan (ไม่มี exploit)');
// อ่านทุก API แล้วต้องไม่มีร่องรอยลูกค้าอื่น
const bId = by('agent:Beta Co/WEB01').id,
  aId = by('agent:บริษัท ก/WEB01').id,
  sId = by('agent:SHARED01').id;
await a('/api/scan/check', { method: 'POST', body: { url: 'http://127.0.0.1:9790/' } });
const scanId = (await a('/api/scans')).j.rows[0].id;
await a('/api/blocks', { method: 'POST', body: { ip: '203.0.113.21', minutes: 60, reason: 'Beta Co attacker' } });
const LEAK = /Beta Co|Gone Ltd|__proto__|oldb|newb|oldg|olds|203\.0\.113\.(2|3|4|5)\d|SHARED01|sharedshared|legacy/;
const reads = [
  '/api/info',
  '/api/overview?range=90d',
  '/api/events?range=90d&limit=1000',
  '/api/events?range=90d&q=oldb',
  '/api/events?range=90d&ip=203.0.113.20',
  '/api/export.csv?range=90d',
  '/api/customers',
  '/api/collector',
  '/api/keys',
  '/api/scans',
  '/api/me',
  '/api/auth',
  `/api/events/${aId}`,
];
for (const u of reads)
  for (const [n, c] of Object.entries(cl)) {
    const r = await c(u);
    if (u === '/api/keys' && n !== 'it.a') {
      ok(r.status === 403, `${n} ${u} 403`);
      continue;
    }
    ok(r.status === 200 && !LEAK.test(r.t), `${n} GET ${u} ไม่รั่ว`, r.status + ' ' + (LEAK.exec(r.t)?.[0] || '') + r.t.slice(0, 150));
  }
for (const u of [`/api/events/${bId}`, `/api/events/${sId}`, `/api/scans/${scanId}`, `/report/scan/${scanId}`]) ok((await it(u)).status === 404, `it.a GET ${u} 404`);
for (const u of [
  '/api/blocks',
  '/api/session',
  '/api/exploit',
  '/api/alerts',
  '/api/users',
  '/api/audit',
  `/api/events?customer=${q(KB)}`,
  `/api/overview?customer=${q('/')}`,
  `/api/export.csv?customer=${q(KB)}`,
])
  ok((await it(u)).status === 403, `it.a GET ${u} 403`, (await it(u)).status);
const kid = (await a('/api/keys')).j.keys;
const kB = kid.find((k) => k.customer === KB),
  kA = kid.find((k) => k.customer === KA);
const W = [
  ['POST', '/api/blocks', { ip: '1.2.3.4' }, 403],
  ['DELETE', '/api/blocks/203.0.113.21', null, 403],
  ['POST', '/api/mode', { mode: 'monitor' }, 403],
  ['POST', '/api/collector', { enabled: false }, 403],
  ['POST', '/api/keys/shared', { enabled: false }, 403],
  ['POST', '/api/keys/shared/rotate', {}, 403],
  ['POST', '/api/keys', { customer: KB }, 403],
  ['POST', '/api/keys', { customer: 'ใหม่' }, 403],
  ['POST', `/api/keys/${kB.id}`, { disabled: true }, 404],
  ['DELETE', `/api/keys/${kB.id}`, null, 404],
  ['POST', '/api/keys/download', { customer: KB }, 403],
  ['POST', '/api/keys/download', {}, 403],
  ['DELETE', `/api/agents/${q(KB + '/WEB01')}`, null, 404],
  ['DELETE', '/api/agents/SHARED01', null, 404],
  ['POST', '/api/session/start', { url: 'http://x' }, 403],
  ['POST', '/api/session/stop', {}, 403],
  ['POST', '/api/exploit/run', {}, 403],
  ['POST', '/api/users', {}, 403],
  ['POST', '/api/alerts', {}, 403],
  ['POST', '/api/test-alert', {}, 403],
  ['DELETE', `/api/scans/${scanId}`, null, 404],
];
for (const [m, u, b, want] of W) {
  const r = await it(u, { method: m, body: b || undefined });
  ok(r.status === want, `it.a ${m} ${u} ${want}`, r.status + r.t);
}
ok((await dev('/api/exploit/run', { method: 'POST', body: {} })).status === 403, 'dev.a ยิงทดสอบไม่ได้');
const nk = await it('/api/keys', { method: 'POST', body: { customer: `  ${KA} `, label: 'QA' } });
ok(nk.status === 200 && nk.j.customer === KA, 'IT สร้าง key ของลูกค้าที่ดูแลได้', nk.t);
ok((await it(`/api/keys/${nk.j.id}`, { method: 'DELETE' })).status === 200, 'และลบได้');
await it('/api/scan/check', { method: 'POST', body: { url: 'http://127.0.0.1:9790/' } });
ok(
  (await it('/api/scans')).j.rows.length === 1 && (await a('/api/scans')).j.rows.length === 2 && (await dev('/api/scans')).j.rows.length === 0,
  'ผลตรวจเว็บเห็นเฉพาะของตัวเอง',
);

console.log('\n== สตรีมสด ==');
const sa = await sse(a.cookie()),
  si = await sse(it.cookie()),
  sd = await sse(dev.cookie());
await attack(keys[KA], 'WEB01', '203.0.113.12', 'livea');
await attack(keys[KB], 'WEB09', '203.0.113.22', 'newblive');
await attack(KEY, 'SHARED02', '203.0.113.41', 'olds2');
await a('/api/blocks', { method: 'POST', body: { ip: '203.0.113.22', minutes: 5 } });
await sleep(400);
const ev = (s) => s.events.filter((e) => e.kind === 'event').length;
ok(ev(sa) === 3 && sa.events.some((e) => e.kind === 'block'), 'admin ได้ครบ', ev(sa));
ok(ev(si) === 1 && !si.events.some((e) => LEAK.test(e.raw) || e.kind === 'block'), 'it.a ได้เฉพาะลูกค้าที่ดูแล', si.events.map((e) => e.raw).join());
const uid = (n) => a('/api/users').then((r) => r.j.users.find((u) => u.username === n).id);
ok((await a(`/api/users/${await uid('it.a')}`, { method: 'POST', body: { customers: [KB] } })).j.customers[0] === KB, 'เปลี่ยนลูกค้าที่ดูแล');
await a(`/api/users/${await uid('dev.a')}`, { method: 'POST', body: { disabled: true } });
await sleep(1100);
const before = ev(si);
await attack(keys[KA], 'WEB01', '203.0.113.13', 'livea2');
await sleep(300);
ok(si.closed && ev(si) === before, 'สตรีมเดิมถูกตัดหลังเปลี่ยนขอบเขต');
ok(sd.closed, 'สตรีมของผู้ใช้ที่ถูกระงับถูกตัด');
ok(!sa.closed, 'สตรีม admin ยังอยู่');
ok((await it('/api/events')).status === 401, 'session เดิมใช้ไม่ได้');
await it.login('it.a', PW);
ok((await it('/api/events?range=24h')).j.rows.every((e) => e.customer === KB) && (await it(`/api/events/${aId}`)).status === 404, 'login ใหม่เห็นเฉพาะ Beta Co');
const promoted = await a(`/api/users/${await uid('view.a')}`, { method: 'POST', body: { role: 'admin' } });
ok(promoted.j.customers === null, 'เลื่อนเป็น admin -> เห็นทั้งหมด');

console.log('\n== แจ้งเตือนแยกลูกค้า ==');
const save = (b) => a('/api/alerts', { method: 'POST', body: b });
const wait = async (n = 350) => {
  await sleep(n);
  const r = got
    .splice(0)
    .map((g) => g.path)
    .sort()
    .join();
  return r;
};
await save({ channels: { webhook: { url: HOOK + '/central' } }, cooldownSec: 300 });
await attack(keys[KA], 'W', '203.0.113.60', 'x1');
ok((await wait()) === '/central', 'ไม่ได้ตั้งของลูกค้า -> ช่องทางกลาง');
let r = await save({ customer: KA, channels: { webhook: { url: HOOK + '/a' } } });
ok(r.status === 200 && r.j.customers[0].channels.webhook.ready && !JSON.stringify(r.j).includes('9793/a'), 'ตั้งของลูกค้า + ไม่ส่งค่าลับกลับ', r.t);
await attack(keys[KA], 'W', '203.0.113.61', 'x2');
ok((await wait()) === '/a,/central', 'ส่งทั้งของลูกค้าและกลาง');
await attack(keys[KB], 'W', '203.0.113.61', 'x3');
ok((await wait()) === '/central', 'IP เดียวกันโจมตีลูกค้าอื่น -> แจ้งด้วย และไม่ไปช่องของลูกค้า ก');
await save({ customer: KA, only: true });
await attack(keys[KA], 'W', '203.0.113.62', 'x4');
ok((await wait()) === '/a', 'only -> เฉพาะของลูกค้า');
await attack(keys[KA], 'W', '203.0.113.62', 'x5');
ok((await wait()) === '', 'กันแจ้งซ้ำยังทำงาน');
await save({ customer: KA, only: false, channels: { webhook: { url: HOOK + '/central' } } });
await attack(keys[KA], 'W', '203.0.113.63', 'x6');
ok((await wait()) === '/central', 'ปลายทางเดียวกัน ส่งครั้งเดียว');
await save({ customer: KA, only: true, clear: ['webhook'] });
await attack(keys[KA], 'W', '203.0.113.64', 'x7');
ok((await wait()) === '/central', 'only แต่ไม่มีช่องทาง -> ยังส่งเข้ากลาง');
await save({ customer: KA, only: true, channels: { webhook: { url: HOOK + '/a', minSeverity: 'critical' } } });
await attack(keys[KA], 'W', '203.0.113.65', 'x8');
const g = got.length;
ok((await wait()) === '', 'ระดับของช่องทางลูกค้ามีผล', g);
r = await a('/api/test-alert', { method: 'POST', body: { channel: 'webhook', customer: KA } });
ok(r.j.webhook === 'ok' && got.at(-1)?.path === '/a' && got.at(-1).j.text.includes(KA), 'ทดสอบช่องทางของลูกค้า', r.t);
got.length = 0;
await save({ channels: { telegram: { botToken: '123456:ABCDEFGHIJKLMNOPQRSTUV' } } });
r = await save({ customer: KA, channels: { telegram: { chatId: '-100123' } } });
const tg = r.j.customers.find((c) => c.name === KA).channels.telegram;
ok(tg.ready && tg.inherits.join() === 'botToken' && !r.j.channels.telegram.ready && !r.t.includes('ABCDEFG'), 'Telegram ใช้ bot ของช่องทางกลาง ต่างกลุ่ม', r.t);
r = await save({ customer: '__proto__', channels: { webhook: { url: HOOK + '/proto' } } });
ok(r.status === 200 && {}.webhook === undefined && cfg().alerts.customers.some((c) => c.name === '__proto__'), 'ชื่อลูกค้าแปลก ๆ ไม่ทำให้พัง');
const pk = (await a('/api/keys', { method: 'POST', body: { customer: '__proto__' } })).j.key;
ok((await attack(pk, 'W', '203.0.113.68', 'x0')).status === 200, 'key ของลูกค้าชื่อ __proto__ ใช้ได้');
await wait();
await attack(pk, 'W', '203.0.113.66', 'x9');
ok((await wait()) === '/central,/proto', 'และส่งได้จริง');
for (const b of [
  { customer: 5 },
  { customer: 'a/b' },
  { customer: KA, channels: { constructor: {} } },
  { customer: KA, channels: { webhook: { url: 'ftp://x' } } },
  { customer: KA, only: 'yes' },
  { customer: KA, minSeverity: 'low' },
])
  ok((await save(b)).status === 400, 'ปฏิเสธ ' + JSON.stringify(b));
r = await save({ customer: KA, remove: true });
ok(!r.j.customers.some((c) => c.name === KA), 'ลบช่องทางของลูกค้า');
await attack(keys[KA], 'W', '203.0.113.67', 'x10');
ok((await wait()) === '/central', 'กลับไปช่องทางกลาง');
const au = (await a('/api/audit?limit=200')).t;
ok(au.includes('alerts_save') && au.includes(KA) && !au.includes('9793'), 'audit มีการแก้แจ้งเตือน ไม่มีค่าลับ');

console.log('\n== เปิดใหม่ + ตั้ง 30 วันเอง ==');
sa.close();
await stop(p);
const c2 = cfg();
c2.storage.retentionDays = 30;
fs.writeFileSync(H + '/config.json', JSON.stringify(c2));
p = await start(H);
await a.login('admin', PW);
ok(cfg().storage.retentionDays === 30 && (await a('/api/info')).j.retentionDays === 30, 'ตั้ง 30 เองหลังอัปเดต -> ไม่ถูกเปลี่ยนอีก');
ok(!(await a('/api/events?range=90d&limit=500')).j.rows.some((e) => e.path === '/sixty'), 'และลบเหตุการณ์เก่ากว่า 30 วันตามที่ตั้ง');
ok(
  (await a('/api/alerts')).j.customers.some((c) => c.name === '__proto__'),
  'ช่องทางของลูกค้าอยู่หลังเปิดใหม่',
);
await stop(p);

// ฐานข้อมูลใหม่ใช้กับรุ่นเก่าได้ (ย้อนรุ่น)
p = await start(H, { root: old });
const o = client();
ok(
  (await o.login('admin', PW)).status === 200 && (await attack(keys[KA], 'W', '203.0.113.70', 'down')).status === 200 && (await o('/api/events?range=24h')).j.total > 5,
  'ย้อนกลับไป v0.5.2 ยังเปิดและบันทึกได้',
);
await stop(p);
done();
