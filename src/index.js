// โหมด command line:  npm start
import { config, CONFIG_FILE } from './config.js';
import { startSentinel } from './server.js';
import { configuredChannels } from './alerts.js';
import { serverMode } from './auth.js';
import { tlsEnabled } from './tls.js';

let started;
try {
  started = await startSentinel();
} catch (err) {
  console.error(`\n  ✖ เริ่มระบบไม่สำเร็จ: ${err.message}\n`);
  process.exit(1);
}

const s = config.sensor;
const d = config.dashboard;
const channels = configuredChannels();
console.log(`
  ███ Sentinel — ระบบเฝ้าระวังการโจมตี ███

  แดชบอร์ด       ${started.dashboardUrl.replace('127.0.0.1', d.host)}${!serverMode() && d.token ? '/?token=***' : ''}
  รูปแบบ          ${serverMode() ? `Web (โหมด server) — ต้อง login · ${tlsEnabled() ? 'HTTPS' : config.server.behindProxy ? 'HTTPS ผ่าน reverse proxy' : 'HTTP (เฉพาะเครื่องนี้)'}` : 'ผู้ใช้คนเดียว (ไม่มี login)'}
  ตัวดักจับ        http://${s.host}:${s.port}  →  ${s.upstream || '(ไม่มีแอปปลายทาง)'}
  โหมด           ${s.mode === 'block' ? `บล็อก (ระดับ ${s.blockSeverity} ขึ้นไป) + บล็อก IP อัตโนมัติ` : 'เฝ้าดูอย่างเดียว (ไม่บล็อก)'}
  กับดัก          ${config.honeypot.enabled ? 'เปิด' : 'ปิด'}
  แจ้งเตือน       ${channels.length ? channels.join(', ') : 'บนแดชบอร์ด (ช่องทางภายนอกยังไม่ได้ตั้งค่า)'}
  ไฟล์ตั้งค่า      ${CONFIG_FILE}
  ${config.demoTarget.enabled ? `แอปเดโม        http://127.0.0.1:${config.demoTarget.port}  (ลองยิงทดสอบ: npm run simulate)` : ''}
`);
if (started.initialAdmin) {
  const a = started.initialAdmin;
  console.log(`  ★ สร้างบัญชี admin เริ่มต้นแล้ว — username: ${a.username}  password: ${a.password}
    (บันทึกไว้ที่ ${a.file} ด้วย · ระบบจะบังคับเปลี่ยนรหัสตอน login ครั้งแรก แล้วลบไฟล์นั้นให้เอง)
`);
}
if (!serverMode() && !d.token && d.host !== '127.0.0.1' && d.host !== 'localhost') {
  console.warn('  ⚠️  แดชบอร์ดเปิดให้เครื่องอื่นเข้าได้แต่ยังไม่ได้ตั้ง dashboard.token');
}
if (!config.ingest.apiKey || config.ingest.apiKey.startsWith('change-me')) {
  console.warn('  ⚠️  ingest.apiKey ยังเป็นค่าเริ่มต้น — เปลี่ยนก่อนให้แอปอื่นส่งข้อมูลเข้ามา');
}
