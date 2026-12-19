// อัปเดตจาก v0.7.0 ด้วยฐานข้อมูลที่รุ่นเก่าสร้างจริง และถอยกลับได้
import { PW, agent, client, done, firstAdmin, home, ok, release, skip, start, stop } from '../lib.mjs';

const old = release('v0.7.0') || skip('ไม่มี git tag v0.7.0 (git fetch --tags)');
const H = home('home', { alerts: { cooldownSec: 77 } });
const total = async (f) => (await f('/api/events?range=30d')).j.total;

let p = await start(H, { root: old });
const a = await firstAdmin(H);
const key = (await a.post('/api/keys', { customer: 'Alpha', label: '' })).j.key;
const A = { name: 'WEB1', host: 'WEB1', version: '1.6.0', fim: 'C:\\w', fimFiles: 3, eventLog: true };
await agent(key, 'heartbeat', { agent: A });
await agent(key, 'events', { agent: A, events: [{ type: 'webshell_file', severity: 'critical', message: 'x.aspx' }] });
await a.post('/api/users', { username: 'scoped.it', role: 'it', customers: ['Alpha'] });
const before = await total(a);
await stop(p);

p = await start(H);
ok((await a('/api/me')).status === 200, 'session เดิมยังใช้ได้');
ok(before > 0 && (await total(a)) >= before, 'เหตุการณ์เดิมอยู่ครบ', String(before));
const alerts = (await a('/api/alerts')).j;
ok(alerts.agentSilentMin === 10 && alerts.cooldownSec === 77, 'ค่าตั้งเดิมอยู่ ค่าใหม่ใช้ค่าเริ่มต้น', alerts);
const users = (await a('/api/users')).j;
ok(users.users.length === 2 && users.require2fa === false && users.users.every((u) => !u.twofa), 'ผู้ใช้เดิมอยู่ครบ ไม่ถูกบังคับ 2FA', users);
ok(users.users.find((u) => u.username === 'scoped.it').customers.join() === 'Alpha', 'ผู้ใช้ที่จำกัดลูกค้ายังถูกจำกัด');
ok((await agent(key, 'heartbeat', { agent: A })).status === 200, 'agent 1.6.0 ยังส่งได้');
const w = (await a('/api/collector')).j.agents.find((x) => /WEB1/.test(x.name));
ok(w?.online && w.ransom == null, 'agent เดิมออนไลน์ และไม่อ้างว่าจับสัญญาณเรียกค่าไถ่ได้', w);
ok(!/TypeError|ReferenceError|SQLITE/.test(p.log), 'log ไม่มี error', p.log);
await stop(p);

p = await start(H, { root: old });
ok((await client().login('admin', PW)).status === 200 && (await total(a)) >= before, 'ถอยกลับไป 0.7.0 ได้');
await stop(p);
done();
