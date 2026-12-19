// npm test                      ทุกชุด
// npm test -- 2fa backup        เฉพาะชุดที่ระบุ
// npm test -- --verbose         แสดงทุกข้อ ไม่ใช่แค่ข้อที่ไม่ผ่าน
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), 'suites');
const args = process.argv.slice(2);
const verbose = args.includes('--verbose');
const want = args.filter((a) => !a.startsWith('--'));
const all = fs
  .readdirSync(DIR)
  .filter((f) => f.endsWith('.mjs'))
  .map((f) => f.slice(0, -4));
const unknown = want.filter((w) => !all.includes(w));
if (unknown.length) {
  console.error(`ไม่มีชุด ${unknown.join(', ')} — มี: ${all.join(', ')}`);
  process.exit(1);
}

let bad = 0;
let skips = 0;
for (const name of want.length ? want : all) {
  const t0 = Date.now();
  const p = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', path.join(DIR, `${name}.mjs`)], { stdio: ['ignore', 'pipe', 'pipe'] });
  let out = '';
  for (const s of [p.stdout, p.stderr])
    s.setEncoding('utf8').on('data', (d) => {
      out += d;
      if (verbose) process.stdout.write(d);
    });
  const code = await new Promise((r) => p.on('close', r));
  const sum = /^(\d+) ผ่าน \/ (\d+) ไม่ผ่าน$/m.exec(out);
  const skipped = /^SKIP  (.+)$/m.exec(out);
  const good = code === 0 && (sum || skipped);
  if (!good) bad++;
  else if (skipped) skips++;
  console.log(
    `${good ? (skipped ? '–' : '✓') : '✖'} ${name.padEnd(12)} ${skipped ? `ข้าม: ${skipped[1]}` : sum ? sum[0] : 'หยุดกลางทาง'}  (${Math.round((Date.now() - t0) / 1000)} วิ)`,
  );
  if (!good && !verbose)
    console.log(
      sum
        ? out
            .split('\n')
            .filter((l) => /^FAIL|^เก็บไฟล์/.test(l))
            .join('\n')
        : out.slice(-3000),
    );
}
console.log(`\n${bad ? `ไม่ผ่าน ${bad} ชุด` : skips ? 'ชุดที่รันผ่านหมด' : 'ผ่านทุกชุด'}${skips ? ` · ข้าม ${skips} ชุด (ยังไม่ได้ทดสอบ)` : ''}`);
process.exit(bad ? 1 : 0);
