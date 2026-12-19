// ฝั่ง server ของ agent: ถูกถอน, เงียบ, กลับมา, สัญญาณเรียกค่าไถ่ และการปลอมเหตุการณ์ (ใช้เวลาราว 3 นาที เพราะรอให้เงียบจริง)
import { HOOK, agent, done, firstAdmin, home, listen, ok, sleep, start, stop } from '../lib.mjs';

const H = home('home', {
  alerts: { agentSilentMin: 0.2, webhook: { url: HOOK + '/central' }, customers: [{ name: 'Alpha', only: true, webhook: { url: HOOK + '/alpha' } }] },
});
const hooks = await listen(9793);
const ev = (t, u) => hooks.filter(({ path, j }) => j.event?.type === t && (!u || path === u));
let p = await start(H);
const a = await firstAdmin(H);

const ka = (await a.post('/api/keys', { customer: 'Alpha', label: '' })).j.key,
  kb = (await a.post('/api/keys', { customer: 'Beta', label: '' })).j.key;
const ag = async (...args) => (await agent(...args)).j;
const A = (name, o = {}) => ({ name, host: name, version: '1.7.0', fim: 'C:\\inetpub\\wwwroot', eventLog: true, ...o });
await ag(ka, 'heartbeat', { agent: A('WEB1') });
await ag(kb, 'heartbeat', { agent: A('WEB2') });
await ag(kb, 'heartbeat', { agent: { name: 'TESTONLY', host: 'TESTONLY', version: '1.7.0' } });
await ag(kb, 'heartbeat', { agent: A('GONE') });
const r = await ag(kb, 'bye', { agent: A('GONE'), by: 'SRV\\somchai' });
await sleep(300);
ok(r.ok && ev('agent_removed', '/central').length === 1, 'ถอน agent -> แจ้งเตือน', hooks.at(-1));
ok((await ag(kb, 'bye', { agent: A('NOSUCH') })).ok === false && ev('agent_removed').length === 1, 'ถอนเครื่องที่ไม่รู้จัก ไม่แจ้ง');
await ag(kb, 'bye', { agent: A('WEB1') });
ok(ev('agent_removed').length === 1, 'key ของ Beta ถอนเครื่องของ Alpha ไม่ได้');
await ag(kb, 'heartbeat', { agent: { name: 'GONE', host: 'GONE', version: '1.7.0' } });
const rw = (
  await ag(ka, 'events', {
    agent: A('WEB1'),
    events: [
      { type: 'ransom_shadow', severity: 'critical', message: 'สำเนาหาย 3 ชุด' },
      { type: 'ransom_files', severity: 'critical', message: 'x' },
      { type: 'ransom_note', severity: 'high', message: 'y' },
      { type: 'agent_silent', severity: 'high', message: 'ปลอม' },
      { type: 'backup_failed', severity: 'high', message: 'ปลอม' },
    ],
  })
).results;
ok(rw.map((x) => x.ok).join() === 'true,true,true,false,false', 'รับ ransom_* · ปลอม agent_silent/backup_failed ไม่ได้', rw);
await sleep(300);
ok(ev('ransom_shadow', '/alpha').length === 1 && !ev('ransom_shadow', '/central').length, 'แจ้ง ransomware ไปช่องของลูกค้า');
for (let i = 0; i < 75 && ev('agent_silent').length < 2; i++) await sleep(1000);
ok(
  ev('agent_silent', '/alpha').length === 1 && ev('agent_silent', '/central').length === 1,
  'เงียบ -> แจ้งครั้งเดียวต่อเครื่อง ไปช่องของแต่ละลูกค้า (TESTONLY/GONE ไม่แจ้ง)',
  hooks.map(({ path, j }) => [path, j.event?.type, j.event?.source]),
);
await stop(p);
p = await start(H);
await sleep(62000);
ok(ev('agent_silent').length === 2, 'เริ่มใหม่แล้วไม่แจ้งซ้ำ', ev('agent_silent').length);
await ag(ka, 'heartbeat', { agent: A('WEB1') });
await sleep(500);
ok(hooks.filter(({ path, j }) => path === '/alpha' && /กลับมาส่งข้อมูลแล้ว/.test(j.text)).length === 1, 'กลับมา -> บอกช่องเดิม', hooks.at(-1));
const web2 = (await a('/api/collector')).j.agents.find((x) => x.name === 'Beta/GONE');
ok(web2.removed > 0, 'แดชบอร์ดรู้ว่าถูกถอน', web2);
ok(
  (await a.post('/api/alerts', { agentSilentMin: 1 })).status === 400 &&
    (await a.post('/api/alerts', { agentSilentMin: 15 })).j.agentSilentMin === 15 &&
    (await a.post('/api/alerts', { agentSilentMin: 0 })).j.agentSilentMin === 0,
  'ตั้งเวลาเงียบจากแดชบอร์ด',
);
await stop(p);
done();
