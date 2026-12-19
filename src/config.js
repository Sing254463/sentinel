import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// ROOT = ที่อยู่ของโค้ด (อาจอยู่ใน .asar ซึ่งอ่านได้อย่างเดียวเมื่อเป็น exe)
// HOME = ที่เก็บ config.json และฐานข้อมูล (แอป desktop ตั้งเป็นโฟลเดอร์ AppData ของผู้ใช้)
export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const HOME = path.resolve(process.env.SENTINEL_HOME || ROOT);
export const CONFIG_FILE = process.env.SENTINEL_CONFIG || path.join(HOME, 'config.json');

const DEFAULTS = {
  sensor: {
    host: '127.0.0.1',
    port: 8080,
    upstream: 'http://127.0.0.1:3000',
    mode: 'block', // 'block' = ตัดคำขอที่อันตราย, 'monitor' = บันทึกอย่างเดียว
    blockSeverity: 'high',
    trustProxy: false,
    preserveHost: true,
    maxBodyBytes: 10 * 1024 * 1024,
    inspectBodyBytes: 64 * 1024,
    maxJsonDepth: 100, // JSON ที่ซ้อนลึกเกินนี้ = น่าสงสัย (ข้อมูลจริงแทบไม่เกิน 20–50 ชั้น) · 0 = ไม่ตรวจ
    upstreamTimeoutMs: 30000,
  },
  dashboard: { host: '127.0.0.1', port: 9000, token: '' },
  // โหมด server (เวอร์ชัน Web): ทีม IT/Dev หลายคนเข้าผ่านเบราว์เซอร์ — บังคับ login + บทบาท (RBAC) + audit log
  // ต้องมี HTTPS: ใส่ไฟล์ใบรับรองใน tls หรือวางหลัง reverse proxy ที่ทำ HTTPS ให้ (behindProxy = true)
  // แอป desktop (.exe) ไม่ใช้โหมดนี้ — ใช้คนเดียวบนเครื่องตัวเอง ไม่มี login
  // require2fa = ทุกคนต้องเปิด 2FA ก่อนใช้งาน (ตั้งได้จากแดชบอร์ด)
  server: { enabled: false, behindProxy: false, sessionHours: 12, require2fa: false },
  // HTTPS สำหรับแดชบอร์ดและตัวรับข้อมูลจาก agent — PEM (certFile + keyFile) หรือ PFX (pfxFile + passphrase)
  tls: { certFile: '', keyFile: '', pfxFile: '', passphrase: '' },
  // apiKey = key กลาง (ใช้ร่วมกันทุกเครื่อง) · sharedKey = false -> รับเฉพาะ key ที่ออกให้แต่ละลูกค้า
  ingest: { apiKey: '', sharedKey: true },
  demoTarget: { enabled: true, port: 3000 },
  detection: {
    whitelist: ['127.0.0.1', '::1'],
    floodThreshold: 120,
    floodWindowSec: 60,
    bruteForceThreshold: 8,
    bruteForceWindowSec: 300,
    notFoundThreshold: 20,
    notFoundWindowSec: 60,
    autoBlock: true,
    autoBlockScore: 120,
    autoBlockMinutes: 60,
  },
  honeypot: { enabled: true, extraPaths: [] },
  // แต่ละช่องทางตั้ง minSeverity ของตัวเองได้ ('' = ใช้ alerts.minSeverity) · ตั้งค่าได้จากแดชบอร์ด
  alerts: {
    minSeverity: 'high',
    cooldownSec: 300,
    agentSilentMin: 10, // แจ้งเตือนเมื่อ agent ไม่ติดต่อมานานกว่านี้ (นาที) — เผื่อเวลารีสตาร์ตเครื่อง · 0 = ไม่แจ้ง
    // อีเมลผ่าน Microsoft Graph: app registration ใน Entra ID ที่มีสิทธิ์ Mail.Send (Application) + admin consent
    office365: { tenantId: '', clientId: '', clientSecret: '', from: '', to: [], minSeverity: '' },
    discord: { webhookUrl: '', minSeverity: '' },
    telegram: { botToken: '', chatId: '', minSeverity: '' },
    line: { channelAccessToken: '', to: '', minSeverity: '' },
    webhook: { url: '', minSeverity: '' },
    // แจ้งเตือนแยกต่อลูกค้า: [{ name, only, office365: { to }, line: { to }, … }] — ช่องที่เว้นว่างใช้ค่าเดียวกับช่องทางกลางด้านบน
    // only = true -> ส่งเฉพาะช่องทางของลูกค้ารายนี้ ไม่ส่งเข้าช่องทางกลาง
    customers: [],
  },
  logWatch: { files: [] },
  storage: { dbPath: 'data/sentinel.db', retentionDays: 90, auditRetentionDays: 365 },
  // สำรองฐานข้อมูล + config.json (มีค่าลับ) — dir ควรอยู่คนละเครื่อง เช่น "\\\\nas\\sentinel" เพราะ ransomware เข้ารหัสทั้งดิสก์
  backup: { enabled: true, dir: 'data/backups', everyHours: 24, keep: 7 },
  simulation: { allowSpoofedIpFromLoopback: true },
  // publicUrl = ที่อยู่ที่ agent บน server ลูกค้าใช้ติดต่อกลับมา เช่น https://sentinel.example.com:9100 (ใช้สร้างคำสั่งติดตั้ง)
  collector: { enabled: false, host: '0.0.0.0', port: 9100, publicUrl: '' },
  // ดึงรายการ CISA KEV (CVE ที่ถูกโจมตีจริง) จาก cisa.gov — ปิดได้ถ้าเครื่องไม่มีอินเทอร์เน็ต
  kev: { enabled: true, refreshHours: 24 },
  // ข่าวช่องโหว่ใหม่: NVD (CVE ระดับสูง/วิกฤต) + CISA KEV + GitHub Advisories + ข่าว RSS
  // watch = ชื่อซอฟต์แวร์ที่ใช้อยู่ ตรงกับข้อไหนจะขึ้นว่า "เกี่ยวกับระบบของฉัน" และส่งแจ้งเตือน
  vulnFeed: {
    enabled: true,
    refreshHours: 3,
    days: 14,
    watch: ['IIS', 'HTTP.sys', 'ASP.NET', '.NET Framework', 'Next.js', 'Node.js'],
    alert: true,
    nvdApiKey: '',
    githubToken: '',
    rss: [
      { name: 'CISA', url: 'https://www.cisa.gov/cybersecurity-advisories/all.xml' },
      { name: 'BleepingComputer', url: 'https://www.bleepingcomputer.com/feed/' },
      { name: 'The Hacker News', url: 'https://feeds.feedburner.com/TheHackersNews' },
    ],
  },
  // ดึง "ลายเซ็นตรวจจับ" ของ CVE ใหม่ (ที่ถูกโจมตีจริง + ตรงกับซอฟต์แวร์ที่เฝ้า) จาก nuclei-templates
  // มาเพิ่มเข้าตัวตรวจจับอัตโนมัติ เพื่อให้ดักการโจมตี CVE ใหม่ได้โดยไม่ต้องอัปเดตโปรแกรม
  sigFeed: { enabled: true, refreshHours: 6, maxPerRun: 12 },
  // ⚠️ ยิงทดสอบช่องโหว่แบบ active (ใช้ nuclei เป็น engine) — สำหรับ IT/Dev ตรวจ staging/UAT ก่อน deploy
  // ยิงได้เฉพาะ host ใน allowedTargets เท่านั้น (ต้องเป็นระบบที่คุณได้รับอนุญาตให้ทดสอบ) · ปิดเป็นค่าเริ่มต้น
  exploit: {
    enabled: false,
    nucleiPath: '', // เว้นว่าง = หา nuclei ใน PATH เอง
    allowedTargets: [], // host/origin ที่อนุญาตให้ยิง เช่น ["staging.myapp.local", "http://10.0.0.5:8080"] — ว่าง = ยิงไม่ได้
    severity: 'critical,high',
    tags: '', // จำกัดชนิด เช่น "iis,aspnet,apache" (ว่าง = ตาม severity)
    onlyFeedCves: false, // true = ยิงเฉพาะ CVE ที่อยู่ในฟีด (ถูกโจมตีจริง + ตรงกับซอฟต์แวร์ที่เฝ้า)
    rateLimit: 150, // คำขอต่อวินาที (ลดลงถ้า staging บอบบาง)
    timeoutMin: 20, // หยุดถ้ายิงเกินเวลานี้
  },
  // เทียบรุ่น Node.js / .NET / Windows ที่ agent รายงาน กับรายการช่องโหว่จาก Node.js, NVD และ Microsoft (ดาวน์โหลดอย่างเดียว)
  inventory: { enabled: true, refreshHours: 12 },
  desktop: { notify: true, notifyMinSeverity: 'high', openAtLogin: false, startHidden: false },
};

function isObj(v) {
  return v && typeof v === 'object' && !Array.isArray(v);
}

function merge(base, over) {
  const out = { ...base };
  for (const [k, v] of Object.entries(over || {})) {
    out[k] = isObj(v) && isObj(base[k]) ? merge(base[k], v) : v;
  }
  return out;
}

// ตัด BOM ออก — ไฟล์ที่แก้ด้วย Windows PowerShell / Notepad รุ่นเก่ามักมี BOM ซึ่ง JSON.parse ไม่รับ
const readText = (f) => fs.readFileSync(f, 'utf8').replace(/^\uFEFF/, '');

function readUser() {
  return fs.existsSync(CONFIG_FILE) ? JSON.parse(readText(CONFIG_FILE)) : {};
}

/**
 * แก้ค่า config ทั้งในหน่วยความจำ (มีผลทันที) และในไฟล์ config.json
 * @param {string[]} keyPath เช่น ['sensor', 'mode']
 */
export function updateConfig(keyPath, value) {
  let mem = config;
  for (const k of keyPath.slice(0, -1)) mem = mem[k] ??= {};
  mem[keyPath.at(-1)] = value;

  const user = readUser();
  let node = user;
  for (const k of keyPath.slice(0, -1)) node = node[k] = isObj(node[k]) ? node[k] : {};
  node[keyPath.at(-1)] = value;
  fs.writeFileSync(CONFIG_FILE, JSON.stringify(user, null, 2) + '\n');
}

function load() {
  const file = CONFIG_FILE;
  // ครั้งแรกที่รัน: คัดลอก config.example.json (อยู่ใน git, ไม่มีความลับ) มาเป็น config.json
  // (config.json อยู่ใน .gitignore เพราะจะมี API key / token จริง)
  const example = path.join(ROOT, 'config.example.json');
  if (!fs.existsSync(file) && fs.existsSync(example)) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, fs.readFileSync(example));
  }
  let user = {};
  if (fs.existsSync(file)) {
    try {
      user = JSON.parse(readText(file));
    } catch (err) {
      console.error(`[config] อ่านไฟล์ ${file} ไม่ได้: ${err.message}`);
      process.exit(1);
    }
  }
  return merge(DEFAULTS, user);
}

export const config = load();
