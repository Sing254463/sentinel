// ดึง "ลายเซ็นตรวจจับ" ของช่องโหว่ใหม่มาอัปเดตตัวตรวจจับ (detector.js) อัตโนมัติ
//   - เลือกเฉพาะ CVE ที่ (ก) ถูกโจมตีจริง/วิกฤต และ (ข) ตรงกับซอฟต์แวร์ที่เฝ้า — จากฟีดข่าว (vulnfeed.js)
//   - ดึง template ของ nuclei (ProjectDiscovery) ซึ่งเป็นฐานข้อมูลลายเซ็นช่องโหว่สาธารณะ (ไม่ต้องใช้ key)
//     https://github.com/projectdiscovery/nuclei-templates  (ลิขสิทธิ์ MIT)
//   - สกัด "เส้นทาง URL ของการโจมตี" จาก template แปลงเป็น regex แล้วลงทะเบียนเป็นกฎตรวจจับตอนรันไทม์
//   - เก็บลง data/sig-rules.json — เปิดโปรแกรมครั้งหน้าก็ใช้ได้ทันทีแม้ออฟไลน์
//
// กฎที่ดึงมาถูกจำกัดให้ตรวจเฉพาะ url/path เท่านั้น และผ่านการตรวจความปลอดภัยของ regex ก่อนใช้
// (กัน regex ที่ยาว/ซับซ้อนเกินจนทำให้ระบบช้า) — ถ้าสกัดไม่ได้หรือ regex ไม่ปลอดภัย จะข้ามไป
import fs from 'node:fs';
import path from 'node:path';
import { HOME, config } from './config.js';
import { bus } from './bus.js';
import { setDynamicRules } from './detector.js';

const CACHE = path.join(path.dirname(path.resolve(HOME, config.storage.dbPath)), 'sig-rules.json');
const HOUR = 3600_000;
const UA = 'Sentinel-SigFeed/1.0';
const RAW = 'https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main';

let state = { rules: {}, tried: {}, fetchedAt: 0 };
let inflight = null;

try {
  const c = JSON.parse(fs.readFileSync(CACHE, 'utf8'));
  if (c && c.rules) state = c;
} catch {
  // ยังไม่เคยดึง
}
applyRules();

const opts = () => config.sigFeed || {};
const enabled = () => opts().enabled !== false;

function save() {
  fs.mkdirSync(path.dirname(CACHE), { recursive: true });
  fs.writeFileSync(CACHE + '.tmp', JSON.stringify(state));
  fs.renameSync(CACHE + '.tmp', CACHE);
}

// ส่งกฎที่ดึงมาให้ detector ใช้ (คืนค่า regex จากข้อความที่เก็บไว้)
function applyRules() {
  const rules = [];
  for (const r of Object.values(state.rules)) {
    try {
      rules.push({ id: r.id, type: r.type || 'exploit_probe', severity: r.severity || 'high', re: new RegExp(r.source, r.flags || 'i'), targets: ['url'], cves: r.cves });
    } catch {
      // regex เสีย -> ข้าม
    }
  }
  setDynamicRules(rules);
}

/* ---------- สกัดลายเซ็นจาก template ของ nuclei ---------- */

// ดึงเส้นทาง request จาก YAML แบบง่าย (ไม่พึ่ง library): รองรับทั้ง raw: และ path:
export function extractPaths(yaml) {
  const paths = [];
  // path: [ "{{BaseURL}}/....", ... ]  หรือ  - "{{BaseURL}}/...."
  for (const m of yaml.matchAll(/^\s*-?\s*(?:path:\s*)?["']?\{\{BaseURL\}\}([^"'\s]+)/gim)) paths.push(m[1]);
  // raw: บล็อก -> บรรทัดแรกของแต่ละ request:  GET /xxx HTTP/1.1
  for (const m of yaml.matchAll(/^\s*(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\/\S*)\s+HTTP\/[\d.]+/gim)) paths.push(m[1]);
  return [...new Set(paths)];
}

// แปลงเส้นทางที่มี {{...}} และ payload เป็น regex ที่จับ "ส่วนที่คงที่และโดดเด่น" ตามลำดับ
// คืน null ถ้าไม่มีส่วนคงที่ที่ยาวพอ (จะเตือนพร่ำเพรื่อ)
export function pathToRegex(p) {
  let decoded = p;
  for (let i = 0; i < 2; i++) {
    try {
      const n = decodeURIComponent(decoded);
      if (n === decoded) break;
      decoded = n;
    } catch {
      break;
    }
  }
  // ตัด query ที่เป็น payload ทิ้ง เหลือไว้ช่วยระบุเฉพาะถ้ามีคีย์คงที่
  // แทนที่ตัวแปร {{...}} และ §...§ ของ nuclei ด้วยตัวคั่น แล้วเก็บชิ้นส่วนคงที่
  const literals = decoded
    .replace(/\{\{[^}]*\}\}/g, '\x00')
    .replace(/§[^§]*§/g, '\x00')
    .split(/[\x00\s]+/)
    .map((s) => s.trim())
    .filter((s) => s.length >= 4 && /[/._-]/.test(s) && /[A-Za-z0-9]/.test(s));

  // เลือกชิ้นที่โดดเด่นสุด (ยาวสุด) ไม่เกิน 3 ชิ้น ตามลำดับที่ปรากฏ
  const ranked = [...new Set(literals)].sort((a, b) => b.length - a.length).slice(0, 3);
  const chosen = literals.filter((s) => ranked.includes(s));
  const seen = new Set();
  const seq = chosen.filter((s) => !seen.has(s) && seen.add(s));
  if (!seq.length || seq.join('').length < 6) return null;

  const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const source = seq.map(esc).join('[\\s\\S]{0,120}?');
  // ความปลอดภัย: ความยาวจำกัด และต้องคอมไพล์ได้
  if (source.length > 400) return null;
  try {
    new RegExp(source, 'i');
  } catch {
    return null;
  }
  return source;
}

const YEAR_RE = /^CVE-(\d{4})-/i;

async function fetchTemplate(cve) {
  const year = YEAR_RE.exec(cve)?.[1];
  if (!year) return null;
  const url = `${RAW}/http/cves/${year}/${cve.toUpperCase()}.yaml`;
  const res = await fetch(url, { headers: { 'user-agent': UA, accept: 'text/plain' }, signal: AbortSignal.timeout(20_000) });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.text();
}

const sevOf = (yaml) => /^\s*severity:\s*(critical|high|medium|low)/im.exec(yaml)?.[1] || 'high';

/** candidates = [{ cve, exploited }] จาก vulnfeed — ดึงลายเซ็นของ CVE ที่ยังไม่มีกฎ */
export async function refreshSignatures(candidates = [], { force = false } = {}) {
  if (!enabled()) return sigStatus();
  const maxAge = (Number(opts().refreshHours) || 6) * HOUR;
  if (!force && Date.now() - state.fetchedAt < maxAge && !candidates.some((c) => !state.rules[c.cve] && !state.tried[c.cve])) {
    return sigStatus();
  }
  if (inflight) return inflight;
  inflight = (async () => {
    const retryAfter = 7 * 24 * HOUR; // CVE ที่ nuclei ยังไม่มี template -> ลองใหม่สัปดาห์ละครั้ง
    const todo = candidates
      .filter((c) => YEAR_RE.test(c.cve))
      .filter((c) => !state.rules[c.cve] && Date.now() - (state.tried[c.cve] || 0) > retryAfter)
      .slice(0, Number(opts().maxPerRun) || 12);
    let added = 0;
    for (const c of todo) {
      state.tried[c.cve] = Date.now();
      let yaml;
      try {
        yaml = await fetchTemplate(c.cve);
      } catch (err) {
        console.warn(`[sigfeed] ดึง template ${c.cve} ไม่สำเร็จ: ${err.message}`);
        continue;
      }
      if (!yaml) continue; // nuclei ยังไม่มีลายเซ็นของ CVE นี้
      const source = extractPaths(yaml).map(pathToRegex).find(Boolean);
      if (!source) continue; // สกัดลายเซ็นที่เชื่อถือได้ไม่ได้
      state.rules[c.cve] = {
        id: `nuclei-${c.cve.toLowerCase()}`,
        type: 'exploit_probe',
        // ถูกโจมตีจริง -> วิกฤต, อื่น ๆ ตามระดับใน template (อย่างน้อย high)
        severity: c.exploited ? 'critical' : sevOf(yaml) === 'low' ? 'medium' : sevOf(yaml),
        source,
        flags: 'i',
        cves: [c.cve.toUpperCase()],
        name: /^\s*name:\s*(.+)$/im.exec(yaml)?.[1]?.trim().slice(0, 160) || '',
        addedAt: Date.now(),
      };
      added++;
      console.log(`[sigfeed] + ลายเซ็นตรวจจับ ${c.cve} (${state.rules[c.cve].severity})`);
    }
    state.fetchedAt = Date.now();
    save();
    applyRules();
    inflight = null;
    if (added) bus.emit('sigfeed', sigStatus());
    return sigStatus();
  })().catch((err) => {
    inflight = null;
    console.warn(`[sigfeed] ${err.message}`);
    return sigStatus();
  });
  return inflight;
}

export function sigStatus() {
  return {
    enabled: enabled(),
    count: Object.keys(state.rules).length,
    cves: Object.values(state.rules).map((r) => ({ cve: r.cves[0], severity: r.severity, name: r.name, addedAt: r.addedAt })),
    updating: Boolean(inflight),
    fetchedAt: state.fetchedAt || null,
  };
}
