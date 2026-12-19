// ตัวดักจับหน้าเว็บ: JSON ซ้อนลึก (CVE-2026-143945) ถูกบล็อกก่อนถึงเว็บ และการเพิ่ม Node.js ในข่าวช่องโหว่ให้ครั้งเดียว
import fs from 'node:fs';
import { SENSOR, UPSTREAM, done, home, listen, ok, start, stop } from '../lib.mjs';

const H = home('home', {
  sensor: { host: '127.0.0.1', port: 9792, upstream: UPSTREAM, mode: 'block' },
  detection: { autoBlock: false },
  collector: { enabled: false },
  vulnFeed: { enabled: false, watch: ['IIS', 'Exchange'] },
});
const web = await listen(9799);
const nest = (n, a = '[', z = ']') => a.repeat(n) + z.repeat(n);
const post = async (body, ct = 'application/json') =>
  (await fetch(`${SENSOR}/api/x`, { method: 'POST', body, headers: { 'content-type': ct, 'x-sentinel-sim-ip': '203.0.113.77' } })).status;
const watch = () => JSON.parse(fs.readFileSync(H + '/config.json', 'utf8')).vulnFeed.watch.join();

let p = await start(H);
ok((await post(nest(50))) === 200 && web.length === 1, 'คำขอปกติผ่านถึงเว็บ');
ok((await post('['.repeat(2000))) === 403, 'ซ้อนลึกไม่ปิดวงเล็บ: บล็อก');
ok((await post(nest(2000, '{"a":', '}'), 'text/plain')) === 403, 'ส่งมาเป็น text/plain: บล็อก');
ok((await post(`["${'x'.repeat(300000)}",${'['.repeat(2000)}`)) === 403, 'เติมข้อมูลนำหน้า 300 KB: บล็อก');
ok(web.length === 1, 'คำขอที่บล็อกไม่ถึงเว็บ', String(web.length));
await stop(p);
ok(watch() === 'IIS,Exchange,Node.js', 'เพิ่ม Node.js ในรายการติดตามให้', watch());
const c = JSON.parse(fs.readFileSync(H + '/config.json', 'utf8'));
c.vulnFeed.watch = ['IIS'];
fs.writeFileSync(H + '/config.json', JSON.stringify(c));
p = await start(H);
await stop(p);
ok(watch() === 'IIS', 'ผู้ใช้ลบแล้วไม่เพิ่มกลับ', watch());
web.close();
done();
