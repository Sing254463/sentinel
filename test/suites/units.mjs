// ฟังก์ชันล้วน ๆ ไม่เปิดเซิร์ฟเวอร์: รุ่น Node.js ที่ไม่รับ, ตัวนับชั้น JSON, TOTP (RFC 6238), QR code
import crypto from 'node:crypto';
import { done, home, ok } from '../lib.mjs';

process.env.SENTINEL_HOME = home('home'); // ต้องตั้งก่อน import เพราะ src/config.js อ่านทันที
delete process.env.SENTINEL_CONFIG;
const { unsafeRuntime: u } = await import('../../src/runtime-check.js');
const { jsonDepth: d, inspect, detectableCves } = await import('../../src/detector.js');
const T = await import('../../src/totp.js');
const { qrRows } = await import('../../src/qr.js');

/* ---------- รุ่น Node.js ---------- */
for (const v of ['26.0.0', '26.12.1', '26.14.0', '26.15.0', '26.15.1-rc.1', '27.0.0-alpha.0.3.0', 'v26.15.0']) ok(u(v).includes('CVE-2026-143945'), `Node ${v} ต้องไม่รับ`);
for (const v of ['22.13.0', '24.20.0', '24.24.0', '26.15.1', '26.15.10', '26.16.0', '27.0.0', '28.1.0']) ok(u(v) === '', `Node ${v} ต้องรับ`, u(v));

/* ---------- JSON ซ้อนลึก ---------- */
const open = '['.repeat(500);
const nest = (n) => '['.repeat(n) + ']'.repeat(n);
ok(d(nest(50), 100) === 50, 'JSON: นับ 50 ชั้น');
ok(d(`{"a":"${open}"}`, 100) === 1, 'JSON: วงเล็บในข้อความไม่นับ');
ok(d(`{"a":"\\"${open}"}`, 100) === 1, 'JSON: เครื่องหมายคำพูดที่ escape');
ok(d('[],'.repeat(5000), 100) === 1, 'JSON: เรียงกันไม่ใช่ซ้อน');
ok(d(`a=${open}`, 100) === 0, 'JSON: ฟอร์มไม่ใช่ JSON');
ok(d(`\ufeff \n${open}`, 100) === 101, 'JSON: มี BOM นำหน้า');
ok(d(`x${open}`, 100, 'application/json') === 101, 'JSON: ดูจาก content-type');
ok(detectableCves().has('CVE-2026-143945'), 'JSON: ขึ้นป้ายว่าตรวจจับได้');
const hit = inspect({ path: '/x', body: '['.repeat(3000) });
ok(hit?.type === 'json_nesting' && hit.severity === 'high', 'JSON: ซ้อนลึกถูกแจ้ง', hit);
ok(!inspect({ path: '/x', body: nest(90) }), 'JSON: 90 ชั้นไม่แจ้ง');
const big = Buffer.from(`[${'{"a":"bcdefgh"},'.repeat(600000)}`);
const t0 = performance.now();
d(big, 100);
ok(performance.now() - t0 < 1500, 'JSON: สแกน ~10 MB เร็วพอ', `${Math.round(performance.now() - t0)} ms`);

/* ---------- TOTP ---------- */
const secret = T.base32(Buffer.from('12345678901234567890')); // ค่าทดสอบจาก RFC 6238 ภาคผนวก B
for (const [s, want] of [
  [59, '287082'],
  [1111111109, '081804'],
  [1111111111, '050471'],
  [1234567890, '005924'],
  [2000000000, '279037'],
  [20000000000, '353130'],
])
  ok(T.codeAt(secret, Math.floor(s / 30)) === want, `TOTP: RFC 6238 เวลา ${s}`);
const at = 3000e3; // ms -> ช่วงที่ 100
ok(T.verifyCode(secret, T.codeAt(secret, 100), 0, at) === 100, 'TOTP: รหัสปัจจุบันผ่าน');
ok(!T.verifyCode(secret, T.codeAt(secret, 100), 100, at), 'TOTP: ใช้ซ้ำไม่ได้');
ok(T.verifyCode(secret, T.codeAt(secret, 99), 0, at) === 99, 'TOTP: นาฬิกาคลาด 1 ช่วงยังผ่าน');
ok(!T.verifyCode(secret, T.codeAt(secret, 98), 0, at), 'TOTP: คลาด 2 ช่วงไม่ผ่าน');
const codes = T.newRecoveryCodes(10);
ok(new Set(codes).size === 10 && codes.every((c) => /^[A-Z2-7]{5}-[A-Z2-7]{5}$/.test(c)), 'TOTP: รหัสสำรอง', codes);

/* ---------- QR: ลายที่เคยอ่านกลับด้วยโปรแกรมอ่าน QR แล้วถูกต้อง ---------- */
// แก้ src/qr.js แล้วข้อนี้ไม่ผ่าน = ลายเปลี่ยน ต้องสแกนด้วยของจริงให้ได้ก่อนค่อยเปลี่ยนค่าในตาราง
const QR = [
  ['A', 21, 'f195dbbdf146dae0ddeba600'],
  ['https://example.com/', 25, 'ede2aece5ac269d18c3a33d2'],
  ['otpauth://totp/Sentinel:admin?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Sentinel', 37, '3256079b40b6d0c9a20f0504'],
  ['x'.repeat(150), 45, '1b893491bd8934e7e281a781'],
  ['y'.repeat(230), 53, '515605422ad232e340695fb4'],
];
for (const [text, size, want] of QR) {
  const rows = qrRows(text);
  ok(rows.length === size && crypto.createHash('sha256').update(rows.join('\n')).digest('hex').startsWith(want), `QR: ${text.length} ตัวอักษร`);
}
done();
