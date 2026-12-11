// เริ่มทุกส่วนของ Sentinel — ใช้ร่วมกันทั้งแบบ command line (index.js) และแอป desktop
import crypto from 'node:crypto';
import { config, updateConfig } from './config.js';
import { startCollector } from './collector.js';
import { pruneOld } from './db.js';
import { startSensor } from './sensor.js';
import { startDashboard } from './dashboard.js';
import { startLogWatch } from './logwatch.js';
import { startDemoTarget } from './demo-target.js';
import { startKevUpdates } from './kev.js';
import { startVulnFeed } from './vulnfeed.js';
import { startExploit } from './exploit.js';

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
  // API key ยังเป็นค่าตัวอย่าง -> สุ่มให้ใหม่ (ใช้ยืนยันตัวตนของ agent และแอปที่ส่งข้อมูลเข้ามา)
  if (!config.ingest.apiKey || config.ingest.apiKey.startsWith('change-me')) {
    updateConfig(['ingest', 'apiKey'], crypto.randomBytes(24).toString('base64url'));
  }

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
  startKevUpdates(); // ทำงานเบื้องหลัง ไม่รอ — ออฟไลน์ก็เปิดระบบได้ปกติ
  startVulnFeed(); // ข่าวช่องโหว่ใหม่ (NVD / KEV / GitHub / RSS) + ดึงลายเซ็นตรวจจับมาอัปเดตตัวตรวจจับ — เบื้องหลังเช่นกัน
  startExploit(); // ตรวจหา nuclei ไว้ล่วงหน้า (เฉพาะเมื่อเปิด exploit.enabled)
  await startCollector(); // เปิดเฉพาะเมื่อ collector.enabled = true (พอร์ตชนจะไม่ทำให้ระบบหลักล้ม)
  // retentionDays = 0 -> เก็บประวัติไว้ตลอด ไม่ลบ
  const prune = () => config.storage.retentionDays > 0 && pruneOld(config.storage.retentionDays);
  prune();
  setInterval(prune, 3600_000).unref();

  return {
    dashboardUrl: `http://${config.dashboard.host === '0.0.0.0' ? '127.0.0.1' : config.dashboard.host}:${config.dashboard.port}`,
    close: () => servers.forEach((s) => s.close()),
    warnings,
  };
}
