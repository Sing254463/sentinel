// รุ่นซอฟต์แวร์บน server ลูกค้า: ตัดสินว่าต้องอัปเดตอะไร, แจ้งครั้งเดียว, ข้อมูลปลอมถูกคัดออก — ใช้ข้อมูลแพตช์จำลอง ไม่ออกอินเทอร์เน็ต
import fs from 'node:fs';
import { HOOK, PW, agent, client, done, firstAdmin, home, listen, ok, sleep, start, stop } from '../lib.mjs';

const H = home('home', {
  inventory: { enabled: true },
  alerts: { webhook: { url: HOOK + '/central' }, customers: [{ name: 'Alpha', only: true, webhook: { url: HOOK + '/alpha' } }] },
});
// รูปแบบเดียวกับที่ src/patchinfo.js ย่อไว้ · เลข CVE-2000-* เป็นของสมมติ
const now = Date.now();
fs.writeFileSync(
  H + '/data/patch-info.json',
  JSON.stringify({
    node: {
      vulns: [{ cve: 'CVE-2026-143945', sev: 'critical', title: 'JSON.parse', vulnerable: '26.x', patched: '^26.15.1' }],
      eol: { 22: '2099-01-01', 24: '2099-01-01', 26: '2099-01-01' },
      latest: { 22: '22.23.4', 24: '24.24.0', 26: '26.15.1' },
    },
    dotnet: {
      '8.0': { latest: '8.0.22', eol: '2020-01-01', releases: [{ v: '8.0.22', cves: ['CVE-2000-0001'] }] },
      '10.0': { latest: '10.0.16', eol: '2099-01-01', releases: [{ v: '10.0.16', cves: ['CVE-2000-0002'] }] },
    },
    windows: {
      months: {
        '2026-Dec': {
          rev: 'test',
          os: { '20348|server': { '10.0.20348.6019': { kb: '5137000', cves: { 'CVE-2000-0010': 'high' } } } },
          netfx: { 'Microsoft .NET Framework 4.8 on Windows Server 2022': { '4.8.4813.0': { kb: '5137287', cves: { 'CVE-2000-0020': 'high' } } } },
          core: {},
          exploited: { 'CVE-2000-0010': 'สมมติ', 'CVE-2000-0020': 'สมมติ' },
        },
      },
    },
    synced: { node: now, dotnet: now, windows: now },
    errors: {},
  }),
);
const hooks = await listen(9793);
const alerts = () => hooks.filter(({ j }) => j.event?.type === 'vulnerable_software');
let p = await start(H);
const a = await firstAdmin(H);
const ka = (await a.post('/api/keys', { customer: 'Alpha', label: '' })).j.key;
const kb = (await a.post('/api/keys', { customer: 'Beta', label: '' })).j.key;
const beat = async (key, name, software) => (await agent(key, 'heartbeat', { agent: { name, host: name, version: '1.6.0' }, software })).status;
const srv = (ubr, o = {}) => ({
  os: { name: 'Windows Server 2022 Standard', display: '21H2', build: 20348, ubr, server: true },
  netfx: { release: 528449, file: '4.8.4813.0' },
  kbs: ['KB5137287'],
  dotnet: [],
  node: [],
  ...o,
});
ok(
  (await beat(
    ka,
    'BAD',
    srv(5000, {
      netfx: { release: 528449, file: '4.8.4700.0' },
      kbs: [],
      dotnet: [
        { fw: 'core', version: '8.0.11' },
        { fw: 'core', version: '8.0.5' },
        { fw: 'aspnet', version: '8.0.11' },
        { fw: 'core', version: '10.0.16' },
      ],
      node: [
        { version: '26.14.0', path: 'C:\\Program Files\\nodejs\\node.exe', running: true },
        { version: '24.24.0', path: 'C:\\nvm\\v24.24.0\\node.exe', running: false },
      ],
    }),
  )) === 200,
  'รับข้อมูล',
);
await beat(kb, 'GOOD', srv(6019, { node: [{ version: '24.24.0', path: 'C:\\x\\node.exe', running: true }], dotnet: [{ fw: 'core', version: '10.0.16' }] }));
await beat(
  kb,
  'IDLE',
  srv(6019, {
    node: [
      { version: '24.24.0', path: 'a', running: true },
      { version: '26.3.0', path: 'b', running: false },
    ],
  }),
);
await beat(ka, 'OFF', { off: true });
await beat(ka, 'EVIL', {
  os: { name: '<img src=x onerror=alert(1)>', build: '20348; rm', ubr: {}, server: 'x' },
  node: [{ version: '1.0.0<script>', path: 'x' }, { version: '26.1.0', path: '<img src=x onerror=window.__x=1>' }, null],
  dotnet: 'x',
  kbs: [{}, '__proto__'],
  netfx: { release: 1e99 },
});
await sleep(3500);
const c = (await a('/api/collector')).j;
const ag = (n) => c.agents.find((x) => x.name.endsWith(n));
const it = (n, k) => ag(n).software.items.filter((x) => x.kind === k);
ok(
  it('BAD', 'node').find((x) => x.version === '26.14.0').state === 'critical' && it('BAD', 'node').find((x) => x.version === '24.24.0').state === 'ok',
  'Node.js',
  it('BAD', 'node'),
);
ok(it('BAD', 'windows')[0].state === 'critical' && /20348\.6019/.test(it('BAD', 'windows')[0].fix), 'Windows ขาดอัปเดต', it('BAD', 'windows'));
ok(
  it('BAD', 'netfx')[0].state === 'critical' && it('BAD', 'netfx')[0].exploited.includes('CVE-2000-0020') && it('BAD', 'netfx')[0].fix === 'KB5137287',
  '.NET Framework',
  it('BAD', 'netfx'),
);
const d8 = it('BAD', 'dotnet').find((x) => x.name === '.NET 8.0');
ok(d8.ended && d8.version === '8.0.11' && d8.total > 0, '.NET 8 หมดการสนับสนุน + ใช้รุ่นย่อยใหม่สุด', d8);
ok(it('BAD', 'dotnet').find((x) => x.name === '.NET 10.0').state === 'ok', '.NET 10 ล่าสุดไม่แจ้ง', it('BAD', 'dotnet'));
ok(
  ag('GOOD').software.items.every((x) => x.state === 'ok'),
  'เครื่องที่อัปเดตครบไม่มีอะไรขึ้น',
  ag('GOOD').software.items.filter((x) => x.state !== 'ok'),
);
ok(ag('OFF').software.off === true, 'ปิดการเก็บ');
ok(it('EVIL', 'node').length === 1, 'ข้อมูลปลอมถูกคัดออก', ag('EVIL').software);
const al = alerts();
ok(
  al.length === 2 && al.every(({ path }) => path === '/alpha'),
  'แจ้งเฉพาะ BAD กับ EVIL ไปช่องของ Alpha (IDLE ไม่แจ้งเพราะรุ่นเก่าไม่ได้ทำงาน)',
  al.map(({ path, j }) => [path, j.event.evidence]),
);
await beat(
  ka,
  'BAD',
  srv(5000, { netfx: { release: 528449, file: '4.8.4700.0' }, kbs: [], node: [{ version: '26.14.0', path: 'C:\\Program Files\\nodejs\\node.exe', running: true }] }),
);
await sleep(2500);
ok(alerts().length === 2, 'ไม่แจ้งซ้ำ');
await stop(p);
p = await start(H);
await sleep(8000);
ok(alerts().length === 2, 'เริ่มใหม่แล้วไม่แจ้งซ้ำ');
const u = (await a.post('/api/users', { username: 'beta.it', role: 'it', customers: ['Beta'] })).j;
const b = client();
await b.login('beta.it', u.password, PW);
const bc = (await b('/api/collector')).j;
ok(bc.agents.length === 2 && bc.agents.every((x) => x.customer === 'Beta'), 'ผู้ใช้ที่จำกัดเห็นเฉพาะ Beta');
ok(!(await b('/api/info')).j.node, 'ไม่เห็นรุ่น Node ของ Sentinel');
const inf = (await a('/api/info')).j.node;
ok(inf.version === process.versions.node && inf.state, 'รุ่น Node ของ Sentinel', inf);
await stop(p);
done();
