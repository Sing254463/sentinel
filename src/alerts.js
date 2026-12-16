import os from 'node:os';
import { config, updateConfig } from './config.js';
import { runtime } from './bus.js';
import { SEV_RANK, cvesForRules } from './detector.js';
import { kevEntry } from './kev.js';
import { labelOf } from './defense.js';
import { mitreFor, mitreLine } from './mitre.js';

const SEV_TH = { low: 'ต่ำ', medium: 'กลาง', high: 'สูง', critical: 'วิกฤต' };
const SEV_ICON = { low: 'ℹ️', medium: '⚠️', high: '🔶', critical: '🚨' };
const SEV_COLOR = { low: '#2a78d6', medium: '#c98a00', high: '#e0621b', critical: '#d0312d' };
const ACTION_TH = { blocked: 'บล็อกแล้ว', logged: 'บันทึกไว้ (ไม่ได้บล็อก)', honeypot: 'ติดกับดัก', allowed: 'ปล่อยผ่าน' };
const SEVERITIES = ['low', 'medium', 'high', 'critical'];

const cooldown = new Map(); // key -> { t: เวลาที่ส่งล่าสุด, sev: ระดับที่ส่งล่าสุด }

/* ---------- ช่องทางแจ้งเตือน ----------
   แต่ละช่องทางตั้ง minSeverity ของตัวเองได้ ('' = ใช้ค่ารวม alerts.minSeverity)
   เช่น Discord ของทีมรับตั้งแต่ระดับกลาง แต่อีเมลหัวหน้ารับเฉพาะวิกฤต */
const toList = (v) =>
  (Array.isArray(v) ? v : String(v || '').split(/[,;\s]+/))
    .map((s) => String(s).trim())
    .filter(Boolean);

const CHANNELS = {
  office365: {
    label: 'Office 365 (อีเมล)',
    fields: ['tenantId', 'clientId', 'clientSecret', 'from', 'to', 'minSeverity'],
    secrets: ['clientSecret'],
    ready: (c) => Boolean(c.tenantId && c.clientId && c.clientSecret && c.from && toList(c.to).length),
    send: (c, msg) => sendOffice365(c, msg),
  },
  discord: {
    label: 'Discord',
    fields: ['webhookUrl', 'minSeverity'],
    secrets: ['webhookUrl'],
    ready: (c) => Boolean(c.webhookUrl),
    send: (c, msg) => post(c.webhookUrl, { content: msg.text.slice(0, 1900) }),
  },
  telegram: {
    label: 'Telegram',
    fields: ['botToken', 'chatId', 'minSeverity'],
    secrets: ['botToken'],
    ready: (c) => Boolean(c.botToken && c.chatId),
    send: (c, msg) => post(`https://api.telegram.org/bot${c.botToken}/sendMessage`, { chat_id: c.chatId, text: msg.text.slice(0, 4000) }),
  },
  line: {
    label: 'LINE',
    fields: ['channelAccessToken', 'to', 'minSeverity'],
    secrets: ['channelAccessToken'],
    ready: (c) => Boolean(c.channelAccessToken && c.to),
    send: (c, msg) =>
      post('https://api.line.me/v2/bot/message/push', { to: c.to, messages: [{ type: 'text', text: msg.text.slice(0, 4900) }] }, {
        Authorization: `Bearer ${c.channelAccessToken}`,
      }),
  },
  webhook: {
    label: 'Webhook (JSON)',
    fields: ['url', 'minSeverity'],
    secrets: ['url'],
    ready: (c) => Boolean(c.url),
    send: (c, msg) => post(c.url, msg.payload),
  },
};

const chanCfg = (name) => config.alerts[name] || {};
const chanMin = (name) => (SEV_RANK[chanCfg(name).minSeverity] ? chanCfg(name).minSeverity : config.alerts.minSeverity);

function readyChannels() {
  return Object.entries(CHANNELS).filter(([name, ch]) => ch.ready(chanCfg(name)));
}

export function configuredChannels() {
  return readyChannels().map(([name]) => name);
}

async function post(url, payload, headers = {}) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(8000),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
}

/* ---------- Office 365: ส่งอีเมลผ่าน Microsoft Graph ----------
   ใช้ app registration ใน Microsoft Entra ID แบบ client credentials (สิทธิ์ Mail.Send แบบ Application + admin consent)
   ไม่ใช้ SMTP เพราะ Exchange Online เลิกรองรับ SMTP AUTH ด้วยรหัสผ่านแล้ว */
const tokenCache = new Map(); // `${tenant}|${client}|${secret}` -> { token, exp }

const AAD_HINT = {
  AADSTS90002: 'ไม่พบ Tenant — ตรวจ Tenant ID',
  AADSTS900023: 'Tenant ID ไม่ถูกต้อง',
  AADSTS700016: 'ไม่พบแอปใน tenant นี้ — ตรวจ Client ID',
  AADSTS7000215: 'Client Secret ไม่ถูกต้อง (ต้องใช้ค่า "Value" ไม่ใช่ "Secret ID")',
  AADSTS7000222: 'Client Secret หมดอายุแล้ว — สร้างใหม่ใน Entra ID',
  AADSTS700027: 'ข้อมูลยืนยันตัวตนของแอปไม่ถูกต้อง',
};

async function graphToken(c) {
  const key = `${c.tenantId}|${c.clientId}|${c.clientSecret}`;
  const hit = tokenCache.get(key);
  if (hit && hit.exp > Date.now()) return hit.token;
  const res = await fetch(`https://login.microsoftonline.com/${encodeURIComponent(c.tenantId)}/oauth2/v2.0/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      client_id: c.clientId,
      client_secret: c.clientSecret,
      scope: 'https://graph.microsoft.com/.default',
      grant_type: 'client_credentials',
    }),
    signal: AbortSignal.timeout(10000),
  });
  const j = await res.json().catch(() => ({}));
  if (!res.ok || !j.access_token) {
    const code = /AADSTS\d+/.exec(j.error_description || '')?.[0] || j.error || `HTTP ${res.status}`;
    throw new Error(`ขอสิทธิ์จาก Microsoft ไม่สำเร็จ (${code})${AAD_HINT[code] ? ': ' + AAD_HINT[code] : ''}`);
  }
  tokenCache.set(key, { token: j.access_token, exp: Date.now() + (Number(j.expires_in) || 3600) * 1000 - 120_000 });
  return j.access_token;
}

const escHtml = (s) => String(s ?? '').replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch]);

function mailHtml(msg) {
  const [head, ...rest] = msg.text.split('\n');
  const color = SEV_COLOR[msg.severity] || SEV_COLOR.high;
  return `<div style="font-family:'Segoe UI',Tahoma,sans-serif;font-size:14px;line-height:1.6;color:#1b1b1b">
<div style="border-left:4px solid ${color};background:#f5f6f8;padding:10px 14px;font-weight:600">${escHtml(head)}</div>
<div style="padding:10px 14px;white-space:pre-wrap;word-break:break-word">${rest.map(escHtml).join('<br>')}</div>
<div style="padding:8px 14px;color:#777;font-size:12px;border-top:1px solid #e3e5e8">ส่งจาก Sentinel บนเครื่อง ${escHtml(os.hostname())}</div>
</div>`;
}

async function sendOffice365(c, msg) {
  const token = await graphToken(c);
  const subject = msg.text.split('\n')[0].replace(/\s+/g, ' ').slice(0, 200);
  const res = await fetch(`https://graph.microsoft.com/v1.0/users/${encodeURIComponent(c.from)}/sendMail`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({
      message: {
        subject,
        importance: msg.severity === 'critical' ? 'high' : 'normal',
        body: { contentType: 'HTML', content: mailHtml(msg) },
        toRecipients: toList(c.to).map((address) => ({ emailAddress: { address } })),
      },
      saveToSentItems: false,
    }),
    signal: AbortSignal.timeout(15000),
  });
  if (res.status === 202 || res.ok) return;
  const j = await res.json().catch(() => ({}));
  const code = j.error?.code || `HTTP ${res.status}`;
  if (res.status === 401) tokenCache.clear();
  const hint =
    res.status === 403
      ? 'แอปยังไม่มีสิทธิ์ส่งอีเมล — เพิ่ม Microsoft Graph › Application permission › Mail.Send แล้วกด Grant admin consent (ถ้าจำกัดสิทธิ์ด้วย RBAC for Applications ต้องรวมกล่องจดหมายผู้ส่งไว้ด้วย)'
      : res.status === 404 || /InvalidUser|MailboxNotEnabled|ResourceNotFound/i.test(code)
        ? `ไม่พบกล่องจดหมายผู้ส่ง "${c.from}" หรือกล่องจดหมายนี้ไม่มี license Exchange Online`
        : j.error?.message || '';
  throw new Error(`ส่งอีเมลไม่สำเร็จ (${code})${hint ? ': ' + hint : ''}`);
}

/* ---------- ข้อความ ---------- */
// การโจมตีที่เล็งช่องโหว่ในรายการ CISA KEV (มีคนใช้โจมตีจริงแล้ว) -> บอกในข้อความแจ้งเตือนด้วย
function kevLine(ev) {
  const listed = cvesForRules(ev.rules).filter((c) => kevEntry(c));
  if (!listed.length) return [];
  const ransom = listed.some((c) => kevEntry(c).ransomware);
  return [`🚨 เล็งช่องโหว่ที่ถูกโจมตีจริง (CISA KEV): ${listed.join(', ')}${ransom ? ' · เคยใช้ใน ransomware' : ''}`];
}

function formatEvent(ev) {
  const req = ev.path ? `${ev.method || ''} ${ev.path}${ev.query ? '?' + ev.query : ''}`.trim().slice(0, 200) : '';
  return [
    `${SEV_ICON[ev.severity] || '⚠️'} Sentinel: ตรวจพบ ${labelOf(ev.type)} (ระดับ${SEV_TH[ev.severity] || ev.severity})`,
    ...kevLine(ev),
    ...(ev.ip && ev.ip !== '-' ? [`IP: ${ev.ip}`] : []),
    ...(ev.evidence && (!ev.path || ev.type === 'compromise_chain') ? [`รายละเอียด: ${String(ev.evidence).slice(0, 400)}`] : []),
    ...(req ? [`คำขอ: ${req}`] : []),
    `การตอบสนอง: ${ACTION_TH[ev.action] || ev.action || '-'}`,
    `แหล่งข้อมูล: ${ev.source || '-'}`,
    `เวลา: ${new Date(ev.ts).toLocaleString('th-TH')}`,
    mitreLine(ev),
  ]
    .filter(Boolean)
    .join('\n');
}

function dispatch(text, payload, severity) {
  const msg = { text, payload, severity };
  for (const [name, ch] of readyChannels()) {
    if (SEV_RANK[severity] < SEV_RANK[chanMin(name)]) continue;
    ch.send(chanCfg(name), msg)
      .then(() => runtime.alertsSent++)
      .catch((err) => {
        runtime.alertErrors++;
        console.warn(`[alert] ส่งแจ้งเตือนทาง ${name} ไม่สำเร็จ: ${err.message}`);
      });
  }
}

export function alertEvent(ev) {
  // ระดับต่ำสุดที่มีช่องทางใดช่องทางหนึ่งรับ — ต่ำกว่านี้ไม่มีใครรับ ไม่ต้องนับ cooldown
  const floor = Math.min(...readyChannels().map(([name]) => SEV_RANK[chanMin(name)]));
  if (!(SEV_RANK[ev.severity] >= floor)) return;
  // เหตุการณ์ระดับเครื่อง (ไม่มี IP) แยกตามเครื่อง + รายละเอียดบรรทัดแรก (เช่นชื่อไฟล์) ไม่งั้นไฟล์คนละไฟล์จะกันกันเอง
  const key = ev.ip && ev.ip !== '-' ? `${ev.ip}|${ev.type}` : `${ev.source}|${ev.type}|${String(ev.evidence || '').split('\n')[0]}`;
  const now = Date.now();
  const win = config.alerts.cooldownSec * 1000;
  const prev = cooldown.get(key);
  // ระดับสูงกว่าที่เคยส่ง -> ส่งเสมอ แม้ยังอยู่ในช่วงกันซ้ำ
  if (prev && now - prev.t < win && SEV_RANK[ev.severity] <= SEV_RANK[prev.sev]) return;
  cooldown.set(key, { t: now, sev: ev.severity });
  if (cooldown.size > 5000) for (const [k, v] of cooldown) if (now - v.t > win) cooldown.delete(k);
  dispatch(formatEvent(ev), { kind: 'event', event: { ...ev, mitre: mitreFor(ev).map((t) => t.id) } }, ev.severity);
}

export function alertBlock(block) {
  const until = block.expires ? new Date(block.expires).toLocaleString('th-TH') : 'ถาวร';
  dispatch(`⛔ Sentinel: บล็อก IP ${block.ip} อัตโนมัติ\nเหตุผล: ${block.reason}\nถึง: ${until}`, { kind: 'block', block }, 'high');
}

// ข่าวช่องโหว่ใหม่ที่ตรงกับซอฟต์แวร์ที่เฝ้าไว้ (จาก vulnfeed.js) — ส่งรวมเป็นข้อความเดียวต่อรอบอัปเดต
export function alertVulns(text, items) {
  dispatch(text, { kind: 'vulns', items }, items.some((v) => v.exploited) ? 'critical' : 'high');
}

/** ส่งข้อความทดสอบ — ระบุ channel เพื่อทดสอบช่องทางเดียว ไม่ระบุ = ทุกช่องทางที่ตั้งค่าครบ */
export async function testAlert(channel) {
  const text = '✅ Sentinel: ทดสอบการแจ้งเตือน\nถ้าเห็นข้อความนี้แสดงว่าตั้งค่าถูกต้อง';
  const msg = { text, payload: { kind: 'test', text }, severity: 'high' };
  const results = {};
  for (const [name, ch] of Object.entries(CHANNELS)) {
    if (channel && name !== channel) continue;
    if (!ch.ready(chanCfg(name))) {
      if (channel) results[name] = 'ยังกรอกข้อมูลไม่ครบ';
      continue;
    }
    try {
      await ch.send(chanCfg(name), msg);
      results[name] = 'ok';
    } catch (err) {
      results[name] = err.message;
    }
  }
  return results;
}

/* ---------- ตั้งค่าจากแดชบอร์ด ----------
   ค่าลับ (token / secret / webhook URL) ไม่ส่งกลับไปหน้าเว็บ — ส่งแค่ว่าตั้งไว้แล้วหรือยัง พร้อมตัวท้ายให้จำได้ */
function mask(field, value) {
  if (!value) return { set: false };
  if (/^https?:\/\//i.test(value)) {
    try {
      return { set: true, masked: `${new URL(value).host}/…` };
    } catch {
      /* ไม่ใช่ URL ที่ถูกต้อง */
    }
  }
  return { set: true, masked: `••••${String(value).slice(-4)}` };
}

export function alertSettings() {
  const channels = {};
  for (const [name, ch] of Object.entries(CHANNELS)) {
    const c = chanCfg(name);
    const fields = {};
    for (const f of ch.fields) {
      if (ch.secrets.includes(f)) fields[f] = mask(f, c[f]);
      else if (f === 'to' && name === 'office365') fields[f] = toList(c[f]).join(', ');
      else fields[f] = c[f] ?? '';
    }
    channels[name] = { label: ch.label, ready: ch.ready(c), fields };
  }
  return { minSeverity: config.alerts.minSeverity, cooldownSec: config.alerts.cooldownSec, channels };
}

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const EMAIL = /^[^\s@<>(),;:"]+@[^\s@<>(),;:"]+\.[^\s@<>(),;:"]+$/;

function httpUrl(v, label, { httpsOnly = false } = {}) {
  let u;
  try {
    u = new URL(v);
  } catch {
    throw new Error(`${label}: URL ไม่ถูกต้อง`);
  }
  if (u.protocol !== 'https:' && (httpsOnly || u.protocol !== 'http:')) throw new Error(`${label}: ต้องขึ้นต้นด้วย ${httpsOnly ? 'https://' : 'http:// หรือ https://'}`);
  return u.toString();
}

const VALIDATE = {
  'office365.tenantId': (v) => {
    if (!GUID.test(v) && !/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(v)) throw new Error('Tenant ID: ใส่เป็น GUID หรือโดเมน เช่น contoso.onmicrosoft.com');
    return v;
  },
  'office365.clientId': (v) => {
    if (!GUID.test(v)) throw new Error('Client ID: ต้องเป็น GUID (Application (client) ID)');
    return v;
  },
  'office365.clientSecret': (v) => v,
  'office365.from': (v) => {
    if (!EMAIL.test(v)) throw new Error('อีเมลผู้ส่งไม่ถูกต้อง');
    return v;
  },
  'office365.to': (v) => {
    const list = toList(v);
    const bad = list.find((e) => !EMAIL.test(e));
    if (bad) throw new Error(`อีเมลผู้รับไม่ถูกต้อง: ${bad}`);
    if (list.length > 20) throw new Error('ผู้รับได้ไม่เกิน 20 อีเมล (ใช้อีเมลกลุ่ม/Distribution list แทนได้)');
    return list;
  },
  'discord.webhookUrl': (v) => httpUrl(v, 'Discord webhook', { httpsOnly: true }),
  'telegram.botToken': (v) => {
    if (!/^\d+:[\w-]{20,}$/.test(v)) throw new Error('Telegram bot token ไม่ถูกต้อง (รูปแบบ 123456:ABC…)');
    return v;
  },
  'telegram.chatId': (v) => {
    if (!/^(-?\d+|@\w{4,})$/.test(v)) throw new Error('Telegram chat ID ไม่ถูกต้อง');
    return v;
  },
  'line.channelAccessToken': (v) => v,
  'line.to': (v) => {
    if (!/^[UCR][0-9a-f]{32}$/.test(v)) throw new Error('LINE: userId/groupId ต้องขึ้นต้นด้วย U, C หรือ R ตามด้วยตัวอักษร 32 ตัว');
    return v;
  },
  'webhook.url': (v) => httpUrl(v, 'Webhook'),
};

/**
 * บันทึกค่าตั้งการแจ้งเตือนจากแดชบอร์ด
 * body = { minSeverity?, cooldownSec?, channels?: { [name]: { field: value } }, clear?: [name] }
 * ค่าลับที่ส่งมาเป็นค่าว่าง = ไม่เปลี่ยน (หน้าเว็บไม่รู้ค่าเดิม) · ลบทั้งช่องทางด้วย clear
 */
export function saveAlertSettings(body = {}) {
  const updates = [];
  if (body.minSeverity !== undefined) {
    if (!SEVERITIES.includes(body.minSeverity)) throw new Error('ระดับการแจ้งเตือนไม่ถูกต้อง');
    updates.push([['alerts', 'minSeverity'], body.minSeverity]);
  }
  if (body.cooldownSec !== undefined) {
    const n = Number(body.cooldownSec);
    if (!Number.isInteger(n) || n < 0 || n > 86400) throw new Error('ระยะกันแจ้งซ้ำต้องเป็น 0–86400 วินาที');
    updates.push([['alerts', 'cooldownSec'], n]);
  }
  if (body.channels != null && (typeof body.channels !== 'object' || Array.isArray(body.channels))) throw new Error('channels ต้องเป็น object');
  if (body.clear != null && !Array.isArray(body.clear)) throw new Error('clear ต้องเป็นรายการชื่อช่องทาง');
  for (const [name, values] of Object.entries(body.channels || {})) {
    const ch = CHANNELS[name];
    if (!ch) throw new Error(`ไม่รู้จักช่องทาง ${name}`);
    if (typeof values !== 'object' || !values || Array.isArray(values)) throw new Error(`${ch.label}: ข้อมูลที่ส่งมาไม่ถูกต้อง`);
    for (const [f, raw] of Object.entries(values)) {
      if (!ch.fields.includes(f)) throw new Error(`ไม่รู้จักค่า ${name}.${f}`);
      const v = typeof raw === 'string' ? raw.trim() : raw;
      if (f === 'minSeverity') {
        if (v !== '' && !SEVERITIES.includes(v)) throw new Error('ระดับการแจ้งเตือนไม่ถูกต้อง');
        updates.push([['alerts', name, f], v]);
        continue;
      }
      if (typeof v !== 'string' || v.length > 2000) throw new Error(`${ch.label}: ค่า ${f} ไม่ถูกต้อง`);
      if (v === '') {
        if (!ch.secrets.includes(f)) updates.push([['alerts', name, f], f === 'to' && name === 'office365' ? [] : '']);
        continue; // ค่าลับว่าง = คงค่าเดิม
      }
      updates.push([['alerts', name, f], VALIDATE[`${name}.${f}`] ? VALIDATE[`${name}.${f}`](v) : v]);
    }
  }
  for (const name of body.clear || []) {
    const ch = CHANNELS[name];
    if (!ch) throw new Error(`ไม่รู้จักช่องทาง ${name}`);
    for (const f of ch.fields) if (f !== 'minSeverity') updates.push([['alerts', name, f], f === 'to' && name === 'office365' ? [] : '']);
  }
  // ตรวจครบทุกค่าก่อน แล้วค่อยเขียน — ไม่ให้ไฟล์ตั้งค่าค้างครึ่ง ๆ เมื่อมีค่าผิด
  for (const [keyPath, value] of updates) updateConfig(keyPath, value);
  tokenCache.clear();
  return alertSettings();
}
