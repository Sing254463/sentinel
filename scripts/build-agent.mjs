// สร้าง agent/sentinel-agent.exe จาก agent/launcher/SentinelAgent.cs + ฝัง agent/sentinel-agent.ps1
//   npm run build:agent
// ใช้ csc.exe ของ .NET Framework 4 ที่มีในตัว Windows (ไม่ต้องติดตั้งอะไรเพิ่ม) — exe ที่ได้รันบน Windows Server 2012 R2 ขึ้นไป
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const out = path.join(ROOT, 'agent', 'sentinel-agent.exe');
const csc = path.join(process.env.SystemRoot || 'C:\\Windows', 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'csc.exe');

if (process.platform !== 'win32' || !fs.existsSync(csc)) {
  if (fs.existsSync(out)) {
    console.log(`(ข้าม) ไม่พบ csc.exe — ใช้ ${path.relative(ROOT, out)} ที่มีอยู่`);
    process.exit(0);
  }
  console.error('✖ ต้อง build บน Windows ที่มี .NET Framework 4 (csc.exe)');
  process.exit(1);
}

// เลขเวอร์ชันใน .cs / manifest ต้องตรงกับสคริปต์
const ps1 = fs.readFileSync(path.join(ROOT, 'agent', 'sentinel-agent.ps1'), 'utf8');
const ver = /\$AgentVersion = '([\d.]+)'/.exec(ps1)[1];
const cs = fs.readFileSync(path.join(ROOT, 'agent', 'launcher', 'SentinelAgent.cs'), 'utf8');
if (!cs.includes(`Sentinel Agent ${ver}"`) || !cs.includes(`AssemblyVersion("${ver}.0")`)) {
  console.error(`✖ เลขเวอร์ชันใน agent/launcher/SentinelAgent.cs ไม่ตรงกับ sentinel-agent.ps1 (${ver})`);
  process.exit(1);
}

execFileSync(
  csc,
  [
    '/nologo',
    '/target:exe',
    '/platform:anycpu',
    '/optimize+',
    '/codepage:65001', // ข้อความภาษาไทยใน .cs
    `/out:${out}`,
    `/win32manifest:${path.join(ROOT, 'agent', 'launcher', 'app.manifest')}`,
    `/win32icon:${path.join(ROOT, 'build', 'icon.ico')}`,
    `/resource:${path.join(ROOT, 'agent', 'sentinel-agent.ps1')},sentinel-agent.ps1`,
    path.join(ROOT, 'agent', 'launcher', 'SentinelAgent.cs'),
  ],
  { stdio: 'inherit' },
);
console.log(`✓ ${path.relative(ROOT, out)} (agent ${ver}, ${(fs.statSync(out).size / 1024).toFixed(0)} KB)`);
