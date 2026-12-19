// เหตุการณ์ระดับเครื่องจาก agent (ไฟล์บนเว็บ + Windows Event Log) และการเชื่อมโยงกับการโจมตีเว็บ
//
// สิ่งที่ Sentinel เห็นเองจาก log เว็บคือ "มีคนพยายามเจาะ" — ส่วนนี้ตอบว่า "เจาะสำเร็จหรือยัง":
//   1) โจมตีเว็บ (ระดับสูงขึ้นไป) แล้วภายใน 30 นาทีมีไฟล์สคริปต์ใหม่/web.config ถูกแก้บนเครื่องเดียวกัน
//   2) มีคนเรียกไฟล์ที่สงสัยว่าเป็น web shell ผ่านเว็บ -> ได้ IP ของผู้ที่กำลังใช้ web shell
import { record } from './pipeline.js';
import * as store from './db.js';
import { SEV_RANK } from './detector.js';
import { labelOf } from './defense.js';

const AGENT_TYPES = new Set([
  'webshell_file',
  'web_config_change',
  'web_file_change',
  'win_logon_fail',
  'win_user_created',
  'win_admin_added',
  'win_service_installed',
  'win_task_created',
  'win_log_cleared',
  'win_defender_off',
  'win_malware',
  'win_ps_suspicious',
  'ransom_shadow',
  'ransom_files',
  'ransom_note',
]);
// การโจมตีเว็บที่อาจนำไปสู่การวางไฟล์บน server
const ATTACK_TYPES = ['sqli', 'nosqli', 'cmd_injection', 'rce', 'log4shell', 'ssti', 'deserialization', 'json_nesting', 'exploit_probe', 'path_traversal', 'powershell', 'xxe', 'ssrf', 'nextjs_bypass'];
// การโจมตีที่รันโค้ดได้โดยตรง — ใช้กับไฟล์ใหม่ที่ยังไม่มีสัญญาณอื่น (เว็บที่เปิดสู่อินเทอร์เน็ตโดนสแกนทั้งวัน
// ถ้าเชื่อมกับการโจมตีทุกแบบ ไฟล์ที่ทีม deploy เองจะถูกแจ้งว่า "ถูกเจาะ" ตลอด)
const RCE_TYPES = ['cmd_injection', 'rce', 'log4shell', 'ssti', 'deserialization', 'json_nesting', 'powershell', 'nextjs_bypass', 'exploit_probe'];
const CHAIN_WINDOW = 30 * 60_000;
const WATCH_FOR = 7 * 24 * 3600_000; // เฝ้าการเรียกไฟล์ที่สงสัยนาน 7 วัน
const MAX_WATCH = 500;

const IP_RE = /^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]{2,45})$/i;
const time = (ts) => new Date(ts).toLocaleString('th-TH', { hour12: false });

/* ---------- ไฟล์ที่เฝ้าว่าจะมีคนเรียกผ่านเว็บไหม ---------- */
// key = `${source}|${url path ตัวเล็ก}` -> { file, ts, until, hits: { ip: lastAlertTs } }
const watched = new Map();
try {
  for (const [k, v] of JSON.parse(store.getMeta('fim-watch') || '[]')) if (v.until > Date.now()) watched.set(k, v);
} catch {
  /* ข้อมูลเสีย -> เริ่มใหม่ */
}
let saveTimer = null;
function saveWatch() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    store.setMeta('fim-watch', JSON.stringify([...watched]));
  }, 2000);
}

function normPath(p) {
  let s = String(p || '');
  try {
    s = decodeURIComponent(s);
  } catch {
    /* ใช้ค่าเดิม */
  }
  s = s.replace(/\\/g, '/').replace(/\/{2,}/g, '/');
  if (!s.startsWith('/')) s = '/' + s;
  return s.toLowerCase();
}

function watchFile(source, url, file, ts) {
  if (!url) return;
  if (watched.size >= MAX_WATCH) {
    const oldest = [...watched].sort((a, b) => a[1].ts - b[1].ts)[0];
    if (oldest) watched.delete(oldest[0]);
  }
  watched.set(`${source}|${normPath(url)}`, { file, url, ts, until: ts + WATCH_FOR, hits: {} });
  saveWatch();
}

/** เรียกทุกบรรทัด log ของเว็บ (จาก logwatch) — ตรวจว่ามีคนเรียกไฟล์ที่สงสัยหรือไม่ */
export function onWebRequest(r, source) {
  if (!watched.size || !r.path) return;
  const key = `${source}|${normPath(r.path)}`;
  const w = watched.get(key);
  if (!w) return;
  if (w.until < Date.now()) {
    watched.delete(key);
    saveWatch();
    return;
  }
  if (r.status === 404) return; // ไฟล์ถูกลบไปแล้ว
  const last = w.hits[r.ip] || 0;
  if (Date.now() - last < 3600_000 || Object.keys(w.hits).length >= 20) return; // ไม่แจ้งซ้ำ IP เดิมภายใน 1 ชม.
  w.hits[r.ip] = Date.now();
  saveWatch();
  record({
    ip: r.ip,
    ts: r.ts,
    method: r.method,
    path: r.path,
    query: r.query,
    ua: r.ua,
    status: r.status,
    headers: { 'user-agent': r.ua, referer: r.referer },
    source,
    action: 'logged',
    type: 'compromise_chain',
    severity: 'critical',
    score: 120,
    rules: [{ rule: 'chain-webshell-access', type: 'compromise_chain', severity: 'critical', target: 'url' }],
    evidence: `มีการเรียกไฟล์ที่สงสัยว่าเป็น web shell ผ่านเว็บ: ${w.url} (HTTP ${r.status})\nไฟล์ ${w.file} ถูกสร้าง/แก้เมื่อ ${time(w.ts)}\nIP ${r.ip} น่าจะเป็นผู้ที่กำลังใช้ web shell นี้`,
  });
}

/* ---------- โจมตีเว็บ -> ไฟล์ใหม่บนเครื่องเดียวกัน ---------- */
const chained = new Map(); // `${source}|${file}` -> ts (กันแจ้งซ้ำ)

function correlate(fileEv, item, source) {
  const key = `${source}|${item.file || fileEv.evidence}`;
  if (Date.now() - (chained.get(key) || 0) < CHAIN_WINDOW) return null;
  // ไฟล์ที่น่าสงสัยอยู่แล้ว (มีรูปแบบ web shell / อยู่ในโฟลเดอร์อัปโหลด) -> เชื่อมกับการโจมตีระดับสูงแบบใดก็ได้
  // ไฟล์ใหม่ธรรมดา -> เชื่อมเฉพาะการโจมตีที่รันโค้ดได้
  const suspicious = fileEv.severity === 'critical';
  const attacks = store.recentEvents({ source, since: fileEv.ts - CHAIN_WINDOW, until: fileEv.ts + 60_000, types: suspicious ? ATTACK_TYPES : RCE_TYPES, minSeverity: 'high', limit: 50 });
  // เฉพาะการโจมตีที่เซิร์ฟเวอร์ "ตอบรับ" (2xx/3xx หรือ 5xx = แอปพังระหว่างประมวลผล) — 4xx แปลว่าไม่สำเร็จ
  const accepted = attacks.filter((a) => !a.status || a.status < 400 || a.status >= 500);
  if (!accepted.length) return null;
  const a = accepted[0];
  chained.set(key, Date.now());
  if (chained.size > 2000) for (const [k, t] of chained) if (Date.now() - t > CHAIN_WINDOW) chained.delete(k);
  const req = `${a.method || ''} ${a.path || ''}`.trim();
  return record({
    ip: a.ip,
    ts: fileEv.ts,
    method: a.method,
    path: a.path,
    query: a.query,
    status: a.status,
    source,
    action: 'logged',
    type: 'compromise_chain',
    severity: 'critical',
    score: 120,
    rules: [{ rule: 'chain-attack-then-file', type: 'compromise_chain', severity: 'critical', target: 'host' }, ...(a.rules || [])],
    evidence: [
      `1) ${time(a.ts)}  ${labelOf(a.type)} จาก ${a.ip}${a.status ? ` (HTTP ${a.status})` : ''}  ${req}`,
      `2) ${time(fileEv.ts)}  ${labelOf(fileEv.type)}: ${item.file || '-'}`,
      accepted.length > 1 ? `(ช่วง 30 นาทีก่อนหน้ามีการโจมตีที่เซิร์ฟเวอร์ตอบรับบนเครื่องนี้ ${accepted.length} ครั้ง)` : '',
    ]
      .filter(Boolean)
      .join('\n'),
  });
}

/**
 * รับเหตุการณ์ระดับเครื่องจาก agent
 * item = { type, severity, ts, ip?, message, file?, url?, rule?, details? }
 */
export function ingestAgentEvents(items, agentName) {
  const source = `agent:${agentName}`;
  const now = Date.now();
  const out = [];
  for (const item of items) {
    if (!item || !AGENT_TYPES.has(item.type) || !SEV_RANK[item.severity]) {
      out.push({ ok: false, error: 'invalid type/severity' });
      continue;
    }
    let ts = Number(item.ts);
    if (!Number.isFinite(ts) || ts < now - 30 * 86400_000 || ts > now + 5 * 60_000) ts = now;
    const ip = typeof item.ip === 'string' && IP_RE.test(item.ip.trim()) ? item.ip.trim() : '-';
    const file = item.file ? String(item.file).slice(0, 400) : '';
    const e = record({
      ip,
      ts,
      source,
      action: 'logged',
      type: item.type,
      severity: item.severity,
      rules: [{ rule: String(item.rule || item.type).slice(0, 40), type: item.type, severity: item.severity, target: 'host' }],
      evidence: String(item.message || labelOf(item.type)).slice(0, 2000),
      body: item.details ? JSON.stringify(item.details) : null,
    });
    const res = { ok: true, id: e.id };
    if (item.type === 'webshell_file' || item.type === 'web_config_change') {
      const chain = correlate(e, { ...item, file }, source);
      if (chain) res.chain = chain.id;
      // เฝ้าการเรียกไฟล์ผ่านเว็บ เฉพาะไฟล์ที่น่าสงสัยจริง (มีรูปแบบ web shell / อยู่ในโฟลเดอร์อัปโหลด)
      // ไม่เฝ้าไฟล์ใหม่ธรรมดา เพราะถ้าเป็นหน้าที่ทีมเพิ่มเอง ผู้ใช้ทุกคนที่เปิดหน้านั้นจะถูกแจ้งว่าใช้ web shell
      if (item.url && item.severity === 'critical') watchFile(source, item.url, file, ts);
    }
    out.push(res);
  }
  return out;
}
