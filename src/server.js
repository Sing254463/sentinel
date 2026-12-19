// เริ่มทุกส่วนของ Sentinel — ใช้ร่วมกันทั้งแบบ command line (index.js) และแอป desktop
import crypto from 'node:crypto';
import { config, updateConfig } from './config.js';
import { startCollector } from './collector.js';
import { pruneOld, getMeta, setMeta } from './db.js';
import { startSensor } from './sensor.js';
import { startDashboard } from './dashboard.js';
import { startLogWatch } from './logwatch.js';
import { startDemoTarget } from './demo-target.js';
import { startKevUpdates } from './kev.js';
import { startVulnFeed } from './vulnfeed.js';
import { startInventory } from './inventory.js';
import { startBackup } from './backup.js';
import { startExploit } from './exploit.js';
import { serverMode, ensureAdmin, pruneAuth } from './auth.js';
import { dashboardTls } from './tls.js';
import { recordVersion } from './whatsnew.js';
import { unsafeRuntime } from './runtime-check.js';

const LOOPBACK = new Set(['127.0.0.1', 'localhost', '::1']);

/** โหมด server ต้องมี HTTPS — ไม่งั้นรหัสผ่านและ session วิ่งผ่านเครือข่ายแบบอ่านได้ */
function checkServerMode() {
  if (!serverMode()) return;
  const host = config.dashboard.host;
  if (dashboardTls() || LOOPBACK.has(host)) return;
  if (config.server.behindProxy) return; // reverse proxy ทำ HTTPS ให้
  throw new Error(
    `โหมด server เปิดแดชบอร์ดให้เครื่องอื่นเข้า (${host}) แต่ยังไม่มี HTTPS — ` +
      'ใส่ไฟล์ใบรับรองใน tls.certFile + tls.keyFile (หรือ tls.pfxFile) หรือวางไว้หลัง reverse proxy ที่ทำ HTTPS แล้วตั้ง server.behindProxy = true และ dashboard.host = "127.0.0.1"',
  );
}

/**
 * ค่าเริ่มต้นของการเก็บประวัติเปลี่ยนจาก 30 เป็น 90 วันใน v0.6.0
 * รุ่นก่อนคัดลอกค่าเริ่มต้นลง config.json ให้ตั้งแต่เปิดครั้งแรก ค่า 30 ในไฟล์จึงแทบทั้งหมดไม่ได้มาจากการเลือกเอง -> ปรับให้ครั้งเดียว
 * ค่าอื่น (เช่น 60, 365, 0) ไม่แตะ และถ้าตั้งกลับเป็น 30 หลังจากนี้ จะใช้ 30 ตามที่ตั้ง
 */
function keepNinetyDays() {
  if (getMeta('retention90')) return;
  if (Number(config.storage.retentionDays) === 30) {
    updateConfig(['storage', 'retentionDays'], 90);
    console.log('[sentinel] เก็บประวัติเพิ่มจาก 30 เป็น 90 วัน (ค่าเริ่มต้นใหม่ของ v0.6.0) — ถ้าต้องการ 30 วันตามเดิม แก้ storage.retentionDays ใน config.json');
  }
  setMeta('retention90', '1');
}

/** เพิ่ม Node.js ในซอฟต์แวร์ที่เฝ้าข่าวช่องโหว่ ให้เครื่องที่ติดตั้งก่อน v0.6.1 ครั้งเดียว (Sentinel เองก็ทำงานบน Node.js) — ลบออกเองภายหลังได้ ไม่ถูกเพิ่มกลับ */
function watchNodejs() {
  if (getMeta('watch_nodejs')) return;
  const words = config.vulnFeed.watch || [];
  // ลบออกจนว่าง = ตั้งใจไม่เฝ้า
  if (words.length && !words.some((w) => /^node(\.?js)?$/i.test(String(w).trim()))) updateConfig(['vulnFeed', 'watch'], [...words, 'Node.js']);
  setMeta('watch_nodejs', '1');
}

function listening(server, name, port) {
  return new Promise((resolve, reject) => {
    server.once('listening', resolve);
    server.once('error', (err) => {
      if (err.code === 'EADDRINUSE') err.message = `พอร์ต ${port} (${name}) ถูกใช้อยู่ — อาจมี Sentinel อีกตัวเปิดอยู่แล้ว`;
      reject(err);
    });
  });
}

export async function startSentinel() {
  const unsafe = unsafeRuntime();
  if (unsafe) throw new Error(unsafe);

  // API key ยังเป็นค่าตัวอย่าง -> สุ่มให้ใหม่ (ใช้ยืนยันตัวตนของ agent และแอปที่ส่งข้อมูลเข้ามา)
  if (!config.ingest.apiKey || config.ingest.apiKey.startsWith('change-me')) {
    updateConfig(['ingest', 'apiKey'], crypto.randomBytes(24).toString('base64url'));
  }

  checkServerMode();
  recordVersion();
  const initialAdmin = serverMode() ? await ensureAdmin() : null;

  const servers = [];
  const wait = [];
  const warnings = [];
  // optional = พอร์ตชนแล้วไม่ต้องหยุดทั้งระบบ (เช่น กำลังรัน npm run dev ของเว็บตัวเองที่พอร์ต 3000 / API ที่ 8080)
  const add = (server, name, port, optional = false) => {
    servers.push(server);
    const p = listening(server, name, port);
    wait.push(
      optional
        ? p.catch((err) => {
            if (err.code !== 'EADDRINUSE') throw err;
            servers.splice(servers.indexOf(server), 1);
            warnings.push(`พอร์ต ${port} ถูกโปรแกรมอื่นใช้อยู่ — ข้าม${name}`);
            console.warn(`[sentinel] ${warnings.at(-1)}`);
          })
        : p,
    );
  };

  if (config.demoTarget.enabled) add(startDemoTarget(), 'แอปเดโม', config.demoTarget.port, true);
  add(startSensor(), 'ตัวดักจับ', config.sensor.port, true);
  add(startDashboard(), 'แดชบอร์ด', config.dashboard.port);

  try {
    await Promise.all(wait);
  } catch (err) {
    for (const s of servers) s.close();
    throw err;
  }

  startLogWatch();
  watchNodejs(); // ก่อนโหลดข่าวช่องโหว่รอบแรก
  startKevUpdates(); // ทำงานเบื้องหลัง ไม่รอ — ออฟไลน์ก็เปิดระบบได้ปกติ
  startVulnFeed(); // ข่าวช่องโหว่ใหม่ (NVD / KEV / GitHub / RSS) + ดึงลายเซ็นตรวจจับมาอัปเดตตัวตรวจจับ — เบื้องหลังเช่นกัน
  startInventory(); // รุ่นซอฟต์แวร์บน server ลูกค้า เทียบกับช่องโหว่ที่แก้แล้ว
  startBackup(); // สำรองฐานข้อมูล + config ตาม backup.everyHours
  startExploit(); // ตรวจหา nuclei ไว้ล่วงหน้า (เฉพาะเมื่อเปิด exploit.enabled)
  await startCollector(); // เปิดเฉพาะเมื่อ collector.enabled = true (พอร์ตชนจะไม่ทำให้ระบบหลักล้ม)
  keepNinetyDays();
  // retentionDays = 0 -> เก็บประวัติไว้ตลอด ไม่ลบ
  const prune = () => {
    if (config.storage.retentionDays > 0) pruneOld(config.storage.retentionDays);
    pruneAuth(); // session หมดอายุ + audit log เก่ากว่า storage.auditRetentionDays
  };
  prune();
  setInterval(prune, 3600_000).unref();

  if (serverMode() && config.server.behindProxy && !LOOPBACK.has(config.dashboard.host)) {
    warnings.push(`server.behindProxy = true แต่แดชบอร์ดผูกกับ ${config.dashboard.host} — เครื่องอื่นเข้าตรงแบบ HTTP ได้โดยไม่ผ่าน proxy ควรตั้ง dashboard.host = "127.0.0.1"`);
    console.warn(`[sentinel] ${warnings.at(-1)}`);
  }

  return {
    dashboardUrl: `${dashboardTls() ? 'https' : 'http'}://${config.dashboard.host === '0.0.0.0' ? '127.0.0.1' : config.dashboard.host}:${config.dashboard.port}`,
    initialAdmin,
    close: () => servers.forEach((s) => s.close()),
    warnings,
  };
}
