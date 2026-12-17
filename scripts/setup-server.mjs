// ตั้งค่า Sentinel เป็นเวอร์ชัน Web (โหมด server) — ใช้โดย server/install-server.ps1 หรือรันเองก็ได้
//   node scripts/setup-server.mjs --pfx C:\certs\sentinel.pfx --pfx-pass "..." --public-url https://sentinel.example.com:9100
//   node scripts/setup-server.mjs --cert C:\certs\s.crt --key C:\certs\s.key
//   node scripts/setup-server.mjs --behind-proxy                 (มี IIS/Nginx ทำ HTTPS ให้อยู่แล้ว)
// ตัวเลือกอื่น: --port 9000  --collector-port 9100
// แก้เฉพาะค่าที่เกี่ยวกับโหมด server ใน config.json (ค่าอื่น เช่น การแจ้งเตือน คงเดิม)
import fs from 'node:fs';
import path from 'node:path';
import tls from 'node:tls';
import crypto from 'node:crypto';

const args = process.argv.slice(2);
const opt = (name) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 && args[i + 1] && !args[i + 1].startsWith('--') ? args[i + 1] : '';
};
const flag = (name) => args.includes(`--${name}`);

function fail(msg) {
  console.error(`✖ ${msg}`);
  process.exit(1);
}

const { config, updateConfig, CONFIG_FILE } = await import('../src/config.js');

const behindProxy = flag('behind-proxy');
const pfx = opt('pfx');
const cert = opt('cert');
const key = opt('key');
const pass = opt('pfx-pass') || opt('pass');
const port = Number(opt('port')) || config.dashboard.port || 9000;
const collectorPort = Number(opt('collector-port')) || config.collector.port || 9100;
const publicUrl = opt('public-url');

if (!behindProxy && !pfx && !(cert && key)) {
  fail('เวอร์ชัน Web ต้องมี HTTPS: ใส่ --pfx <ไฟล์.pfx> หรือ --cert <ไฟล์.crt> --key <ไฟล์.key> หรือ --behind-proxy ถ้ามี reverse proxy ทำ HTTPS ให้');
}
if (publicUrl && !/^https:\/\/[^\s/]+(:\d+)?\/?$/.test(publicUrl)) {
  fail('--public-url ต้องเป็น https://ชื่อโดเมน:พอร์ต เช่น https://sentinel.example.com:9100');
}

// ตรวจใบรับรองตั้งแต่ตอนนี้ — ดีกว่าไปเจอตอน service เปิดไม่ขึ้น
let tlsCfg = { certFile: '', keyFile: '', pfxFile: '', passphrase: '' };
if (!behindProxy) {
  try {
    if (pfx) {
      const file = path.resolve(pfx);
      tls.createSecureContext({ pfx: fs.readFileSync(file), passphrase: pass || undefined });
      tlsCfg = { ...tlsCfg, pfxFile: file, passphrase: pass };
    } else {
      const c = path.resolve(cert);
      const k = path.resolve(key);
      tls.createSecureContext({ cert: fs.readFileSync(c), key: fs.readFileSync(k), passphrase: pass || undefined });
      tlsCfg = { ...tlsCfg, certFile: c, keyFile: k, passphrase: pass };
    }
  } catch (err) {
    fail(`ใช้ใบรับรองไม่ได้: ${err.code === 'ENOENT' ? `ไม่พบไฟล์ ${err.path}` : err.message}${/mac verify|bad decrypt/i.test(err.message) ? ' (รหัสผ่านของไฟล์ไม่ถูกต้อง)' : ''}`);
  }
}

updateConfig(['server', 'enabled'], true);
updateConfig(['server', 'behindProxy'], behindProxy);
// หลัง proxy: เปิดเฉพาะเครื่องนี้ ให้ proxy เป็นทางเข้าเดียว
updateConfig(['dashboard', 'host'], behindProxy ? '127.0.0.1' : '0.0.0.0');
updateConfig(['dashboard', 'port'], port);
updateConfig(['tls'], tlsCfg);
updateConfig(['collector', 'enabled'], true);
updateConfig(['collector', 'host'], '0.0.0.0');
updateConfig(['collector', 'port'], collectorPort);
if (publicUrl) updateConfig(['collector', 'publicUrl'], publicUrl.replace(/\/+$/, ''));
// server กลางไม่ต้องมีแอปเดโม และห้ามรับ IP ปลอมจาก loopback
updateConfig(['demoTarget', 'enabled'], false);
updateConfig(['simulation', 'allowSpoofedIpFromLoopback'], false);
if (!config.ingest.apiKey || config.ingest.apiKey.startsWith('change-me')) updateConfig(['ingest', 'apiKey'], crypto.randomBytes(24).toString('base64url'));

console.log(`✓ ตั้งค่าเวอร์ชัน Web แล้ว (${CONFIG_FILE})
  แดชบอร์ด   ${behindProxy ? `http://127.0.0.1:${port} (ให้ reverse proxy ชี้มาที่นี่)` : `https://<ชื่อเครื่องนี้>:${port}`}
  รับข้อมูล agent  พอร์ต ${collectorPort}${!behindProxy ? ' (HTTPS)' : ''}${publicUrl ? ` — agent จะใช้ ${publicUrl}` : ''}`);
if (behindProxy) console.log('  ⚠ พอร์ตรับข้อมูลจาก agent ยังเป็น HTTP — ให้ proxy ทำ HTTPS ให้พอร์ตนี้ด้วย หรือใส่ใบรับรองใน tls ของ config.json');
