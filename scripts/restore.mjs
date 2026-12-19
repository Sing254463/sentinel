// กู้คืนข้อมูลจากไฟล์ที่ Sentinel สำรองไว้ (หยุด Sentinel ก่อน)
//   npm run restore                                     ดูรายการสำเนาที่มี
//   npm run restore -- <ไฟล์ sentinel-….db.gz>            กู้คืนฐานข้อมูล
//   npm run restore -- <ไฟล์ sentinel-….db.gz> --config   กู้คืน config.json ของชุดเดียวกันด้วย (ย้ายไปเครื่องใหม่)
// ของเดิมไม่ถูกลบ — เปลี่ยนชื่อเป็น *.before-restore-<เวลา>
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import zlib from 'node:zlib';
import { pipeline } from 'node:stream/promises';
import { DatabaseSync } from 'node:sqlite';
import { CONFIG_FILE, HOME, config } from '../src/config.js';

const args = process.argv.slice(2);
const file = args.find((a) => !a.startsWith('--'));
const withConfig = args.includes('--config');
const dir = path.resolve(HOME, config.backup.dir);
const target = path.resolve(HOME, config.storage.dbPath);
const stamp = new Date(Date.now() - new Date().getTimezoneOffset() * 60_000).toISOString().replace(/\D/g, '').slice(0, 14); // เวลาเครื่อง

const running = () =>
  new Promise((resolve) => {
    const s = net.connect({ port: config.dashboard.port, host: config.dashboard.host === '0.0.0.0' ? '127.0.0.1' : config.dashboard.host, timeout: 2000 });
    s.once('connect', () => (s.destroy(), resolve(true)));
    s.once('error', () => resolve(false));
    s.once('timeout', () => (s.destroy(), resolve(false)));
  });
const keepOld = (p) => fs.existsSync(p) && fs.renameSync(p, `${p}.before-restore-${stamp}`);

try {
  if (!file) {
    const list = fs.existsSync(dir) ? fs.readdirSync(dir).filter((n) => /^sentinel-\d{8}-\d{6}\.db\.gz$/.test(n)).sort().reverse() : [];
    console.log(list.length ? `สำเนาใน ${dir} (ใหม่สุดก่อน):\n${list.map((n) => `  ${n}`).join('\n')}\n\nกู้คืนด้วย: npm run restore -- <ชื่อไฟล์>` : `ไม่พบสำเนาใน ${dir}`);
  } else {
    const src = [path.resolve(file), path.join(dir, file)].find((f) => fs.existsSync(f));
    if (!src || !src.endsWith('.db.gz')) throw new Error(`ไม่พบไฟล์ ${file} (ต้องเป็น sentinel-….db.gz)`);
    const cfg = src.replace(/\.db\.gz$/, '.config.json');
    if (withConfig && !fs.existsSync(cfg)) throw new Error(`ไม่พบ ${cfg}`);
    if (await running()) throw new Error(`Sentinel ยังทำงานอยู่ (พอร์ต ${config.dashboard.port}) — หยุดก่อน: Stop-ScheduledTask 'Sentinel Server'`);

    fs.mkdirSync(path.dirname(target), { recursive: true });
    const tmp = `${target}.restore-tmp`;
    await pipeline(fs.createReadStream(src), zlib.createGunzip(), fs.createWriteStream(tmp, { mode: 0o600 }));
    const d = new DatabaseSync(tmp);
    const ok = Object.values(d.prepare('PRAGMA quick_check').get())[0] === 'ok';
    const events = ok && d.prepare('SELECT COUNT(*) AS n FROM events').get().n;
    // session ที่ถูกตัดไปหลังวันที่สำรอง ต้องไม่กลับมาใช้ได้
    if (ok && d.prepare("SELECT 1 FROM sqlite_master WHERE name = 'sessions'").get()) d.exec('DELETE FROM sessions');
    d.close();
    if (!ok) {
      fs.rmSync(tmp, { force: true });
      throw new Error('ไฟล์สำรองเสียหาย — ลองชุดอื่น (ข้อมูลปัจจุบันไม่ถูกแตะ)');
    }
    for (const ext of ['', '-wal', '-shm']) keepOld(target + ext);
    fs.renameSync(tmp, target);
    if (withConfig) {
      keepOld(CONFIG_FILE);
      fs.copyFileSync(cfg, CONFIG_FILE);
    }
    console.log(`กู้คืนแล้ว: ${events} เหตุการณ์ จาก ${path.basename(src)}${withConfig ? ' พร้อม config.json' : ''}\nข้อมูลเดิมเก็บไว้ที่ ${target}.before-restore-${stamp}\nเปิด Sentinel ได้เลย: Start-ScheduledTask 'Sentinel Server' — ทุกคนต้อง login ใหม่`);
  }
} catch (err) {
  console.error(`✖ ${err.message}`);
  process.exitCode = 1;
}
