// สร้าง dist/Sentinel-Web-<version>.zip — ชุดติดตั้งเวอร์ชัน Web สำหรับ server กลาง (ไม่มี Electron)
//   npm run pack:web
// ใช้แต่ zlib ของ Node (ไม่มี dependency) · ใส่เฉพาะไฟล์ที่อยู่ใน git จึงไม่มีทางหยิบ config.json / data / ใบรับรองติดไปด้วย
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
const top = `Sentinel-Web-${pkg.version}`;
const out = path.join(ROOT, 'dist', `${top}.zip`);

const INCLUDE = [/^src\//, /^public\//, /^agent\//, /^server\//, /^docs\//, /^scripts\/(setup-server\.mjs|restore\.mjs|user\.js|run-sentinel\.cmd|simulate\.js)$/, /^(config\.example\.json|package\.json|README\.md|CHANGELOG\.md|LICENSE)$/];
const files = execFileSync('git', ['ls-files', '-z'], { cwd: ROOT, encoding: 'utf8' })
  .split('\0')
  .filter((f) => f && INCLUDE.some((re) => re.test(f)))
  .filter((f) => fs.existsSync(path.join(ROOT, f))); // ไฟล์ที่ลบไปแล้วแต่ยังไม่ commit
for (const must of ['src/index.js', 'server/install-server.ps1', 'server/run-server.cmd', 'scripts/setup-server.mjs', 'scripts/restore.mjs', 'src/backup.js', 'src/totp.js', 'src/qr.js', 'agent/sentinel-agent.ps1', 'agent/sentinel-agent.exe', 'docs/web-install.md']) {
  if (!files.includes(must)) throw new Error(`ไม่พบ ${must} ใน git — git add ก่อน`);
}

// ---- ZIP writer (deflate, ชื่อไฟล์ UTF-8) ----
const dosTime = (d) => ((d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1)) & 0xffff;
const dosDate = (d) => (((d.getFullYear() - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate()) & 0xffff;
const chunks = [];
const central = [];
let offset = 0;
const now = new Date();
for (const f of files.sort()) {
  const data = fs.readFileSync(path.join(ROOT, f));
  const name = Buffer.from(`${top}/${f}`, 'utf8');
  const comp = zlib.deflateRawSync(data, { level: 9 });
  const crc = zlib.crc32(data);
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0);
  local.writeUInt16LE(20, 4);
  local.writeUInt16LE(0x0800, 6); // UTF-8 names
  local.writeUInt16LE(8, 8);
  local.writeUInt16LE(dosTime(now), 10);
  local.writeUInt16LE(dosDate(now), 12);
  local.writeUInt32LE(crc, 14);
  local.writeUInt32LE(comp.length, 18);
  local.writeUInt32LE(data.length, 22);
  local.writeUInt16LE(name.length, 26);
  chunks.push(local, name, comp);
  const cen = Buffer.alloc(46);
  cen.writeUInt32LE(0x02014b50, 0);
  cen.writeUInt16LE(20, 4);
  cen.writeUInt16LE(20, 6);
  cen.writeUInt16LE(0x0800, 8);
  cen.writeUInt16LE(8, 10);
  cen.writeUInt16LE(dosTime(now), 12);
  cen.writeUInt16LE(dosDate(now), 14);
  cen.writeUInt32LE(crc, 16);
  cen.writeUInt32LE(comp.length, 20);
  cen.writeUInt32LE(data.length, 24);
  cen.writeUInt16LE(name.length, 28);
  cen.writeUInt32LE(offset, 42);
  central.push(cen, name);
  offset += local.length + name.length + comp.length;
}
const cenBuf = Buffer.concat(central);
const end = Buffer.alloc(22);
end.writeUInt32LE(0x06054b50, 0);
end.writeUInt16LE(files.length, 8);
end.writeUInt16LE(files.length, 10);
end.writeUInt32LE(cenBuf.length, 12);
end.writeUInt32LE(offset, 16);

fs.mkdirSync(path.dirname(out), { recursive: true });
fs.writeFileSync(out, Buffer.concat([...chunks, cenBuf, end]));
console.log(`✓ ${path.relative(ROOT, out)} — ${files.length} ไฟล์, ${(fs.statSync(out).size / 1024).toFixed(0)} KB`);
