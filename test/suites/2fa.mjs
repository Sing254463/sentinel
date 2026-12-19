// 2FA: เปิด/ปิด, รหัสใช้ซ้ำไม่ได้, รหัสสำรอง, บังคับทุกคน, ล็อกเมื่อเดา, ปิดให้จาก command line
import { DatabaseSync } from 'node:sqlite';
import * as T from '../../src/totp.js';
import { HOOK, PW, cli, client, done, firstAdmin, home, listen, ok, sleep, sse, start, stop } from '../lib.mjs';

const H = home('home', { alerts: { webhook: { url: HOOK + '/central' } } });
const hooks = await listen(9793);
const ev = (t, u) => hooks.filter(({ path, j }) => j.event?.type === t && (!u || path === u));
const p = await start(H);
const a = await firstAdmin(H);

const now = () => Math.floor(Date.now() / 30000);
ok((await a.post('/api/me/2fa/setup', { password: 'x' })).status === 400, '2FA: รหัสผ่านผิด เริ่มไม่ได้');
ok((await a.post('/api/users/require-2fa', { enabled: true })).status === 400, '2FA: บังคับทุกคนไม่ได้ถ้าตัวเองยังไม่เปิด');
const st = (await a.post('/api/me/2fa/setup', { password: PW })).j;
ok(st.secret?.length === 32 && st.qr?.length > 20, '2FA: ได้กุญแจ + QR', st);
ok((await a.post('/api/me/2fa/enable', { code: '000000' })).status === 400, '2FA: ยืนยันด้วยรหัสผิดไม่ได้');
const other = client();
ok((await other.login('admin', PW)).status === 200, '2FA: ยังไม่ยืนยัน = ยังไม่มีผลกับ login');
let step = now();
const en = (await a.post('/api/me/2fa/enable', { code: T.codeAt(st.secret, step) })).j;
ok(en.codes?.length === 10, '2FA: เปิดสำเร็จ + รหัสสำรอง 10 ชุด', en);
ok((await other('/api/me')).status === 401 && (await a('/api/me')).j.user.twofa, '2FA: เครื่องอื่นหลุด เครื่องนี้ใช้ต่อได้');
const raw = new DatabaseSync(H + '/data/sentinel.db', { readOnly: true });
const row = raw.prepare('SELECT * FROM users WHERE username = ?').get('admin');
raw.close();
ok(
  !JSON.stringify(row).includes(st.secret) && !en.codes.some((c) => JSON.stringify(row).includes(c)) && row.totp.startsWith('v1.'),
  '2FA: ในฐานข้อมูลไม่มีกุญแจ/รหัสสำรองแบบอ่านได้',
  row,
);
ok(!JSON.stringify((await a('/api/users')).j).match(/v1\.|recovery|totp/), '2FA: API ไม่ส่งกุญแจออก');
const li = (body) => client().post('/api/login', { username: 'admin', password: PW, ...body });
let r = await li({});
ok(r.status === 401 && r.j.code === 'totp_required', '2FA: รหัสผ่านอย่างเดียวเข้าไม่ได้', r.j);
r = await client().post('/api/login', { username: 'admin', password: 'ผิด', code: '123456' });
ok(r.status === 401 && !r.j.code, '2FA: รหัสผ่านผิด ไม่บอกว่ามี 2FA', r.j);
r = await li({ code: T.codeAt(st.secret, step) });
ok(r.status === 401 && r.j.code === 'totp_wrong', '2FA: รหัสที่ใช้ตอนเปิดแล้ว ใช้ซ้ำไม่ได้', r.j);
const c2 = T.codeAt(st.secret, step + 1);
const two = await Promise.all([li({ code: c2 }), li({ code: c2 })]);
ok(
  two.filter((x) => x.status === 200).length === 1,
  '2FA: ใช้รหัสเดียวกันพร้อมกัน 2 ที่ ผ่านแค่ที่เดียว',
  two.map((x) => x.j),
);
ok((await li({ code: en.codes[0].toLowerCase() })).status === 200, '2FA: รหัสสำรองใช้ได้ (พิมพ์เล็กได้)');
ok((await li({ code: en.codes[0] })).status === 401, '2FA: รหัสสำรองใช้ซ้ำไม่ได้');
for (const c of ['111111', '222222', '333333', '444444']) r = await li({ code: c });
ok(ev('login_2fa_fail').length === 1, '2FA: รหัสผ่านถูกแต่ 2FA ผิดซ้ำ -> แจ้งเตือนครั้งเดียว', [ev('login_2fa_fail').length, hooks.map((x) => x.j.event?.type)]);
for (let i = 0; i < 6; i++) r = await li({ code: '55555' + i });
ok(r.status === 429, '2FA: เดาซ้ำโดนล็อก', r);
/* ---- บังคับ ---- */
const u1 = (await a.post('/api/users', { username: 'it.one', role: 'it' })).j;
const b = client();
await b.login('it.one', u1.password, PW);
const s1 = await sse(b.cookie());
ok(s1.status === 200, 'ก่อนบังคับ it.one ใช้ได้');
ok((await b.post('/api/users/require-2fa', { enabled: false })).status === 403, 'IT สั่งบังคับไม่ได้');
ok((await b.post(`/api/users/1/2fa-off`)).status === 403, 'IT ปิด 2FA ของ admin ไม่ได้');
ok((await a.post('/api/users/require-2fa', { enabled: true })).j.require2fa === true, 'admin บังคับทุกคน');
r = await b('/api/events');
ok(r.status === 403 && r.j.code === 'must_enable_2fa', 'it.one ต้องเปิด 2FA ก่อน', r.j);
ok((await b('/api/auth')).j.user.must2fa, 'หน้าเว็บรู้ว่าต้องเปิด 2FA');
await a.post('/api/users', { username: 'x.two', role: 'viewer' });
await sleep(1200);
ok((await b('/api/stream')).status === 403, 'SSE ถูกปฏิเสธ');
const sb = (await b.post('/api/me/2fa/setup', { password: PW })).j;
const eb = await b.post('/api/me/2fa/enable', { code: T.codeAt(sb.secret, now()) });
ok(eb.status === 200 && (await b('/api/events')).status === 200, 'เปิดแล้วใช้งานต่อได้ทันที', eb.j);
ok((await b.post('/api/me/2fa/disable', { password: PW, code: eb.j.codes[0] })).status === 400, 'ระหว่างบังคับ ปิดเองไม่ได้');
const uid = (await a('/api/users')).j.users.find((x) => x.username === 'it.one').id;
ok((await a.post(`/api/users/${uid}/2fa-off`)).j.twofa === false && (await b('/api/me')).status === 401, 'admin ปิด 2FA ให้ + ตัด session');
ok((await a.post('/api/users/1/2fa-off')).status === 400, 'admin ปิดของตัวเองทางนี้ไม่ได้');
await a.post('/api/users/require-2fa', { enabled: false });
ok(
  (await a.post('/api/me/2fa/disable', { password: PW, code: en.codes[2] })).status === 200 && !(await a('/api/me')).j.user.twofa,
  'ปิด 2FA ของตัวเองด้วยรหัสผ่าน + รหัสสำรอง',
);
const b2 = client();
await b2.login('it.one', PW);
const s3 = (await b2.post('/api/me/2fa/setup', { password: PW })).j;
await b2.post('/api/me/2fa/enable', { code: T.codeAt(s3.secret, now()) });
const off = cli(H, 'user.js', '2fa-off', 'it.one');
ok(off.status === 0 && /ปิด 2FA/.test(off.stdout) && (await b2('/api/me')).status === 401, 'CLI 2fa-off', off.stdout + off.stderr);
const au = (await a('/api/audit?limit=200')).j.rows.map((x) => x.action);
ok(
  ['2fa_on', '2fa_require', '2fa_reset'].every((x) => au.includes(x)),
  'audit ครบ',
  [...new Set(au)],
);
ok(!JSON.stringify((await a('/api/audit?limit=200')).j).includes(st.secret), 'audit ไม่มีกุญแจ');
await stop(p);
done();
