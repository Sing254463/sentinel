// กับดัก (honeypot): URL ล่อที่ผู้ใช้จริงไม่มีทางเข้า + คีย์ล่อ (canary) ที่ถ้าถูกนำกลับมาใช้ = จับได้คาหนังคาเขา
import crypto from 'node:crypto';
import { config } from './config.js';
import { getMeta, setMeta } from './db.js';
import { setCanaryTokens } from './detector.js';

function rand(n, alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789') {
  const bytes = crypto.randomBytes(n);
  return Array.from(bytes, (b) => alphabet[b % alphabet.length]).join('');
}

function ensureCanaries() {
  let raw = getMeta('canaries');
  if (!raw) {
    raw = JSON.stringify({
      stripe: `sk_live_51SNTL${rand(20, 'abcdefghijklmnopqrstuvwxyz0123456789')}`,
      aws: `AKIA${rand(16)}`,
      api: `sntl_${crypto.randomBytes(16).toString('hex')}`,
      dbPass: `Pr0d_${rand(10)}!`,
    });
    setMeta('canaries', raw);
  }
  return JSON.parse(raw);
}

export const canaries = ensureCanaries();
setCanaryTokens(Object.values(canaries));

const LOGIN_FORM = (title) => `<!doctype html><html><head><meta charset="utf-8"><title>${title}</title></head>
<body style="font-family:sans-serif;max-width:320px;margin:80px auto">
<h2>${title}</h2>
<form method="post"><p><input name="username" placeholder="Username"></p>
<p><input name="password" type="password" placeholder="Password"></p><button>Log in</button></form></body></html>`;

const TRAPS = [
  {
    match: ['/.env', '/.env.local', '/.env.production', '/app/.env', '/api/.env'],
    label: 'ไฟล์ .env ปลอม (มีคีย์ล่อ)',
    respond: () => ({
      status: 200,
      type: 'text/plain',
      body: `APP_ENV=production\nAPP_DEBUG=false\nDB_HOST=10.0.12.4\nDB_USER=app_prod\nDB_PASSWORD=${canaries.dbPass}\nSTRIPE_SECRET_KEY=${canaries.stripe}\nAWS_ACCESS_KEY_ID=${canaries.aws}\nAWS_SECRET_ACCESS_KEY=${rand(40)}\nINTERNAL_API_KEY=${canaries.api}\n`,
    }),
  },
  {
    match: ['/wp-login.php', '/wp-admin'],
    label: 'หน้า WordPress admin ปลอม',
    respond: (req) => (req.method === 'POST' ? { status: 200, type: 'text/html', body: LOGIN_FORM('ERROR: Incorrect password') } : { status: 200, type: 'text/html', body: LOGIN_FORM('WordPress Log In') }),
  },
  {
    match: ['/phpmyadmin', '/pma', '/myadmin', '/phpMyAdmin'],
    label: 'หน้า phpMyAdmin ปลอม',
    respond: () => ({ status: 200, type: 'text/html', body: LOGIN_FORM('phpMyAdmin') }),
  },
  {
    match: ['/administrator', '/admin.php', '/cpanel', '/manager/html'],
    label: 'หน้าแอดมินปลอม',
    respond: () => ({ status: 200, type: 'text/html', body: LOGIN_FORM('Administrator Login') }),
  },
  {
    match: ['/.git/config', '/.git/HEAD'],
    label: 'ไฟล์ .git ปลอม',
    respond: () => ({
      status: 200,
      type: 'text/plain',
      body: `[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = https://deploy:${canaries.api}@git.internal.example/app.git\n`,
    }),
  },
  {
    match: ['/backup.sql', '/db.sql', '/dump.sql', '/backup.zip', '/database.sql'],
    label: 'ไฟล์ backup ฐานข้อมูลปลอม',
    respond: () => ({
      status: 200,
      type: 'text/plain',
      body: `-- MySQL dump\nINSERT INTO settings VALUES ('stripe_key','${canaries.stripe}');\nINSERT INTO users VALUES (1,'admin','${canaries.dbPass}');\n`,
    }),
  },
  {
    match: ['/api/internal/debug', '/api/v1/admin/config', '/actuator/env'],
    label: 'API ภายในปลอม',
    respond: () => ({ status: 200, type: 'application/json', body: JSON.stringify({ env: 'production', internalApiKey: canaries.api, aws: { accessKeyId: canaries.aws } }) }),
  },
  { match: ['/xmlrpc.php'], label: 'XML-RPC ปลอม', respond: () => ({ status: 405, type: 'text/plain', body: 'XML-RPC server accepts POST requests only.' }) },
];

for (const p of config.honeypot.extraPaths || []) {
  TRAPS.push({ match: [p], label: `กับดักกำหนดเอง ${p}`, respond: () => ({ status: 404, type: 'text/plain', body: 'Not Found' }) });
}

export function matchTrap(path) {
  if (!config.honeypot.enabled) return null;
  const p = path.toLowerCase().replace(/\/+$/, '') || '/';
  for (const trap of TRAPS) {
    for (const m of trap.match) {
      const ml = m.toLowerCase();
      if (p === ml || p.startsWith(ml + '/')) return trap;
    }
  }
  return null;
}

/** ดึงชื่อผู้ใช้ที่ผู้บุกรุกลองกรอก (ไม่เก็บรหัสผ่าน เก็บแค่ความยาว) */
export function describeAttempt(body) {
  if (!body) return '';
  const params = new URLSearchParams(body);
  const user = params.get('username') || params.get('log') || params.get('pma_username') || params.get('user');
  const pass = params.get('password') || params.get('pwd') || params.get('pma_password');
  if (!user && !pass) return '';
  return ` | ลองล็อกอินด้วย username="${(user || '').slice(0, 60)}" (รหัสผ่านยาว ${pass ? pass.length : 0} ตัวอักษร)`;
}

export function trapList() {
  return TRAPS.map((t) => ({ paths: t.match, label: t.label }));
}
