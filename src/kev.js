// รายการ CISA KEV (Known Exploited Vulnerabilities) — CVE ที่หน่วยงาน CISA ของสหรัฐฯ ยืนยันว่ามีคนเอาไปโจมตีจริงแล้ว
// ดาวน์โหลดรายการทั้งหมด (JSON สาธารณะ ไม่ต้องใช้ key) มาเก็บในเครื่อง อัปเดตวันละครั้ง แล้วใช้เทียบแบบออฟไลน์
// ไม่มีอินเทอร์เน็ต = ใช้ไฟล์ที่เคยโหลดไว้ ถ้ายังไม่เคยโหลดเลย ระบบทำงานปกติแค่ไม่มีป้าย KEV
import fs from 'node:fs';
import path from 'node:path';
import { HOME, config } from './config.js';

export const KEV_FEED = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
export const KEV_PAGE = 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog';
export const kevLink = (cve) => `${KEV_PAGE}?search_api_fulltext=${encodeURIComponent(cve)}`;
export const nvdLink = (cve) => `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`;

const CACHE = path.join(path.dirname(path.resolve(HOME, config.storage.dbPath)), 'cisa-kev.json');
const HOUR = 3600_000;
const CVE_RE = /\bCVE-\d{4}-\d{4,7}\b/gi;

let catalog = { version: '', released: '', fetchedAt: 0, vulns: {} };
let lastError = '';
let inflight = null;

function load() {
  try {
    const c = JSON.parse(fs.readFileSync(CACHE, 'utf8'));
    if (c && c.vulns) catalog = c;
  } catch {
    // ยังไม่เคยโหลด / ไฟล์เสีย -> รอโหลดใหม่
  }
}
load();

const enabled = () => config.kev?.enabled !== false;

/** ดาวน์โหลดรายการล่าสุดจาก CISA (ข้ามถ้าเพิ่งโหลดไปไม่ถึง refreshHours เว้นแต่ force) */
export function refreshKev({ force = false } = {}) {
  if (!enabled()) return Promise.resolve(kevStatus());
  const maxAge = (Number(config.kev?.refreshHours) || 24) * HOUR;
  if (!force && Date.now() - catalog.fetchedAt < maxAge) return Promise.resolve(kevStatus());
  inflight ??= (async () => {
    try {
      const res = await fetch(KEV_FEED, { headers: { 'user-agent': 'Sentinel-KEV-Sync/1.0', accept: 'application/json' }, signal: AbortSignal.timeout(30_000) });
      if (!res.ok) throw new Error(`CISA ตอบ HTTP ${res.status}`);
      const j = await res.json();
      if (!Array.isArray(j.vulnerabilities)) throw new Error('รูปแบบไฟล์จาก CISA ไม่ถูกต้อง');
      const vulns = {};
      for (const v of j.vulnerabilities) {
        if (!v.cveID) continue;
        vulns[String(v.cveID).toUpperCase()] = {
          vendor: v.vendorProject || '',
          product: v.product || '',
          name: v.vulnerabilityName || '',
          desc: v.shortDescription || '',
          action: v.requiredAction || '',
          dateAdded: v.dateAdded || '',
          ransomware: String(v.knownRansomwareCampaignUse || '').toLowerCase() === 'known',
        };
      }
      catalog = { version: j.catalogVersion || '', released: j.dateReleased || '', fetchedAt: Date.now(), vulns };
      fs.mkdirSync(path.dirname(CACHE), { recursive: true });
      fs.writeFileSync(CACHE + '.tmp', JSON.stringify(catalog));
      fs.renameSync(CACHE + '.tmp', CACHE);
      lastError = '';
      console.log(`[kev] อัปเดตรายการ CISA KEV แล้ว (${Object.keys(vulns).length} รายการ, เวอร์ชัน ${catalog.version})`);
    } catch (err) {
      const msg = err.name === 'TimeoutError' ? 'หมดเวลาเชื่อมต่อ cisa.gov' : err.message;
      if (msg !== lastError) console.warn(`[kev] โหลดรายการ CISA KEV ไม่สำเร็จ: ${msg}${kevLoaded() ? ' (ใช้รายการเดิมที่เก็บไว้)' : ''}`);
      lastError = msg;
    } finally {
      inflight = null;
    }
    return kevStatus();
  })();
  return inflight;
}

/** โหลดครั้งแรกตอนเปิดโปรแกรม แล้วเช็กทุก 6 ชั่วโมงว่าถึงรอบอัปเดตหรือยัง */
export function startKevUpdates() {
  if (!enabled()) return;
  refreshKev();
  setInterval(() => refreshKev(), 6 * HOUR).unref();
}

export const kevLoaded = () => catalog.fetchedAt > 0;

export function kevStatus() {
  return {
    enabled: enabled(),
    loaded: kevLoaded(),
    count: Object.keys(catalog.vulns).length,
    version: catalog.version,
    released: catalog.released,
    fetchedAt: catalog.fetchedAt || null,
    updating: Boolean(inflight),
    error: lastError,
  };
}

export const kevEntry = (cve) => catalog.vulns[String(cve).toUpperCase()] || null;

/** CVE ที่ CISA เพิ่มเข้ารายการภายใน days วันที่ผ่านมา (ใช้ในฟีดข่าวช่องโหว่) */
export function kevRecent(days) {
  if (!enabled()) return [];
  const cutoff = new Date(Date.now() - days * 24 * HOUR).toISOString().slice(0, 10);
  return Object.entries(catalog.vulns)
    .filter(([, v]) => v.dateAdded >= cutoff)
    .map(([id, v]) => ({ id, ...v }));
}

/** ['CVE-…'] -> [{ id, kev: ข้อมูลจาก CISA | null }] — ที่อยู่ใน KEV ขึ้นก่อน */
export function cveReport(cves) {
  const ids = [...new Set((cves || []).map((c) => String(c).toUpperCase()))];
  return ids.map((id) => ({ id, kev: enabled() ? kevEntry(id) : null })).sort((a, b) => Boolean(b.kev) - Boolean(a.kev));
}

/** หา CVE ID ทั้งหมดในข้อความ (เช่น รายงานของ ZAP) */
export function findCves(text) {
  return [...new Set(String(text || '').match(CVE_RE) || [])].map((c) => c.toUpperCase());
}
