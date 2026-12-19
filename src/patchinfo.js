// ข้อมูลว่า "รุ่นไหนแก้ช่องโหว่อะไรแล้ว" จากแหล่งทางการ ใช้เทียบกับรุ่นที่ agent รายงานมา (inventory.js)
//   - Node.js   ทะเบียนช่องโหว่ของ Node.js (nodejs/security-wg) + NVD (ตัวที่เพิ่งประกาศ ทะเบียนมักยังไม่มี) + กำหนดหมดการสนับสนุน
//   - .NET      release-metadata ของ Microsoft (รุ่นย่อยไหนเป็นอัปเดตความปลอดภัย แก้ CVE อะไร)
//   - Windows / .NET Framework   MSRC Security Update Guide (เลข build ที่แก้แล้วของแต่ละ CVE)
// เป็นการดาวน์โหลดอย่างเดียว ไม่ส่งรุ่นซอฟต์แวร์หรือชื่อเครื่องของลูกค้าออกไป
// โหลดเฉพาะส่วนที่มีเครื่องใช้อยู่ · เก็บแบบย่อไว้ที่ data/patch-info.json — ออฟไลน์ก็ยังใช้ของเดิมได้
import fs from 'node:fs';
import path from 'node:path';
import { HOME, config } from './config.js';

const CACHE = path.join(path.dirname(path.resolve(HOME, config.storage.dbPath)), 'patch-info.json');
const HOUR = 3600_000;
const DAY = 24 * HOUR;
const UA = 'Sentinel-PatchInfo/1.0';

const NODE_CORE = 'https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json';
const NODE_SCHEDULE = 'https://raw.githubusercontent.com/nodejs/Release/main/schedule.json';
const NODE_DIST = 'https://nodejs.org/dist/index.json';
const NVD = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const DOTNET = 'https://builds.dotnet.microsoft.com/dotnet/release-metadata';
const MSRC = 'https://api.msrc.microsoft.com/cvrf/v3.0';

// node: { vulns: [{ cve, sev, title, vulnerable, patched } | { cve, sev, title, ranges }], eol: { '22': 'YYYY-MM-DD' }, latest: { '22': '22.x.y' } }
// dotnet: { '8.0': { latest, eol, releases: [{ v, aspnet, cves }] } }
// windows: { months: { '2026-Dec': { rev, os: { '20348|server': { '10.0.20348.1': { kb, cves: { id: sev } } } }, netfx, core, exploited } } }
let cache = { node: null, dotnet: {}, windows: { months: {} }, synced: {}, errors: {} };
try {
  const c = JSON.parse(fs.readFileSync(CACHE, 'utf8'));
  if (c && c.synced) cache = { ...cache, ...c };
} catch {
  // ยังไม่เคยโหลด
}
export const patchData = () => cache;

function save() {
  fs.mkdirSync(path.dirname(CACHE), { recursive: true });
  fs.writeFileSync(CACHE + '.tmp', JSON.stringify(cache));
  fs.renameSync(CACHE + '.tmp', CACHE);
}

async function getJson(url, headers = {}, timeout = 60_000) {
  const res = await fetch(url, { headers: { 'user-agent': UA, accept: 'application/json', ...headers }, signal: AbortSignal.timeout(timeout) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

/* ---------- Node.js ---------- */
const sevOfScore = (n) => (n >= 9 ? 'critical' : n >= 7 ? 'high' : n >= 4 ? 'medium' : 'low');

async function syncNode() {
  const [core, schedule, dist] = await Promise.all([getJson(NODE_CORE), getJson(NODE_SCHEDULE), getJson(NODE_DIST)]);
  const vulns = [];
  for (const v of Object.values(core)) {
    const env = v.affectedEnvironments || ['all'];
    if (!env.includes('all') && !env.includes('win32')) continue;
    for (const cve of v.cve || []) vulns.push({ cve, sev: ['critical', 'high', 'medium', 'low'].includes(v.severity) ? v.severity : 'medium', title: String(v.description || '').slice(0, 160), vulnerable: String(v.vulnerable || ''), patched: String(v.patched || '') });
  }
  // NVD: ค้นได้ครั้งละไม่เกิน 120 วัน — พอสำหรับตัวใหม่ที่ทะเบียนของ Node.js ยังไม่ได้เพิ่ม · ของเดิมที่เคยเจอเก็บไว้ต่อ
  const key = config.vulnFeed?.nvdApiKey;
  const t = (ms) => new Date(ms).toISOString().replace('Z', '');
  const old = (cache.node?.vulns || []).filter((v) => v.ranges);
  const found = new Map(old.map((v) => [v.cve, v]));
  const nvd = await getJson(`${NVD}?keywordSearch=Node.js&pubStartDate=${t(Date.now() - 119 * DAY)}&pubEndDate=${t(Date.now())}&noRejected&resultsPerPage=2000`, key ? { apiKey: key } : {});
  for (const { cve: c } of nvd.vulnerabilities || []) {
    const ranges = [];
    for (const a of (c.affected || []).flatMap((x) => x.affectedData || [])) {
      if (!/^node(?:\.?js)?$/i.test(a.vendor || '') || !/^node(?:\.?js)?$/i.test(a.product || '')) continue;
      for (const r of a.versions || []) if (r.status === 'affected') ranges.push({ from: r.version, lt: r.lessThan, lte: r.lessThanOrEqual });
    }
    if (!ranges.length) continue;
    const score = Math.max(0, ...Object.values(c.metrics || {}).flat().map((m) => m.cvssData?.baseScore || 0));
    const desc = (c.descriptions || []).find((d) => d.lang === 'en')?.value || '';
    found.set(c.id, { cve: c.id, sev: score ? sevOfScore(score) : 'high', title: desc.slice(0, 160), ranges });
  }
  vulns.push(...found.values());
  const eol = {};
  for (const [k, v] of Object.entries(schedule)) if (/^v\d+$/.test(k) && v.end) eol[k.slice(1)] = v.end;
  const latest = {};
  for (const r of dist) {
    const m = /^v(\d+)\.\d+\.\d+$/.exec(r.version);
    if (m && !latest[m[1]]) latest[m[1]] = r.version.slice(1); // รายการเรียงใหม่สุดก่อน
  }
  cache.node = { vulns, eol, latest };
}

/* ---------- .NET (Core / 5+) ---------- */
async function syncDotnet(channels) {
  const index = (await getJson(`${DOTNET}/releases-index.json`))['releases-index'] || [];
  for (const c of index) {
    const ch = c['channel-version'];
    const base = { latest: c['latest-runtime'] || c['latest-release'], eol: c['eol-date'] || '', releases: cache.dotnet[ch]?.releases || [] };
    if (channels.has(ch)) {
      const d = await getJson(`${DOTNET}/${ch}/releases.json`);
      base.releases = (d.releases || [])
        .filter((r) => r.security && !/-/.test(r['release-version']))
        .map((r) => ({ v: r.runtime?.version || r['release-version'], cves: (r['cve-list'] || []).map((x) => x['cve-id']).filter(Boolean) }));
    }
    cache.dotnet[ch] = base;
  }
}

/* ---------- Windows + .NET Framework ---------- */
const MSRC_SEV = { Critical: 'critical', Important: 'high', Moderate: 'medium', Low: 'low' };

/** ย่อเอกสารรายเดือนของ MSRC (~25 MB) เหลือเฉพาะเลข build ที่แก้แล้วของแต่ละ CVE */
export function reduceMsrc(doc) {
  const names = new Map((doc.ProductTree?.FullProductName || []).map((p) => [p.ProductID, p.Value]));
  const os = {};
  const netfx = {};
  const core = {}; // ระดับของ CVE ใน .NET รุ่นใหม่ (release-metadata ไม่บอกระดับ)
  const exploited = {};
  for (const v of doc.Vulnerability || []) {
    if (!/^CVE-/.test(v.CVE || '')) continue;
    const threats = v.Threats || [];
    if (threats.some((t) => /Exploited:Yes/i.test(t.Description?.Value || ''))) exploited[v.CVE] = v.Title?.Value || '';
    const sev = MSRC_SEV[threats.find((t) => t.Type === 3 && MSRC_SEV[t.Description?.Value])?.Description.Value] || 'high';
    for (const r of v.Remediations || []) {
      if (!r.FixedBuild || r.Type !== 2) continue;
      const kb = /^\d+$/.test(r.Description?.Value || '') ? r.Description.Value : '';
      for (const id of r.ProductID || []) {
        const name = names.get(id) || '';
        if (/^(?:Microsoft )?(?:ASP)?\.NET (?:Core )?\d/.test(name)) core[v.CVE] = sev;
        const fx = /^Microsoft \.NET Framework .* on (Windows .+)$/.exec(name);
        if (fx) {
          const fixed = r.FixedBuild.split(/\s+AND\s+/).find((b) => /^4\.\d+\.\d+/.test(b));
          if (fixed) put(netfx, name, fixed, kb, v.CVE, sev);
          continue;
        }
        const b = /^(?:10\.0|6\.[23])\.(\d+)\.\d+$/.exec(r.FixedBuild);
        // แยก server / client: Windows Server 2025 กับ Windows 11 24H2 เป็น build 26100 เหมือนกัน แต่เลขอัปเดตคนละชุด
        if (b && /^Windows (?:Server|1[01]\b)/.test(name)) put(os, `${b[1]}|${/Server/.test(name) ? 'server' : 'client'}`, r.FixedBuild, kb, v.CVE, sev);
      }
    }
  }
  return { os, netfx, core, exploited };
}
function put(map, key, build, kb, cve, sev) {
  const e = ((map[key] ??= {})[build] ??= { kb, cves: {} });
  if (kb) e.kb = kb;
  e.cves[cve] = sev;
}

async function syncWindows() {
  const list = ((await getJson(`${MSRC}/updates`)).value || [])
    .filter((x) => /^\d{4}-[A-Z][a-z]{2}$/.test(x.ID) && Date.parse(x.InitialReleaseDate) <= Date.now())
    .sort((a, b) => Date.parse(b.InitialReleaseDate) - Date.parse(a.InitialReleaseDate))
    .slice(0, 2); // อัปเดตของ Windows เป็นแบบสะสม — สองเดือนล่าสุดพอบอกได้ว่าเครื่องตามทันหรือไม่
  if (!list.length) throw new Error('ไม่พบรายการอัปเดตของ Microsoft');
  const months = {};
  for (const m of list) {
    const had = cache.windows.months[m.ID];
    months[m.ID] = had?.rev === m.CurrentReleaseDate ? had : { rev: m.CurrentReleaseDate, ...reduceMsrc(await getJson(`${MSRC}/cvrf/${m.ID}`, {}, 180_000)) };
  }
  cache.windows = { months };
}

/* ---------- อัปเดต ---------- */
let inflight = null;

/**
 * @param {{ node?: boolean, dotnet?: Set<string>, windows?: boolean }} need มีเครื่องที่ใช้อะไรอยู่บ้าง
 * @returns {Promise<boolean>} มีข้อมูลใหม่หรือไม่
 */
export function refreshPatchInfo(need, force = false) {
  inflight ??= (async () => {
    const every = Math.max(Number(config.inventory?.refreshHours) || 12, 1) * HOUR;
    const missing = [...(need.dotnet || [])].some((ch) => !cache.dotnet[ch]);
    const jobs = [
      ['node', need.node, syncNode],
      ['dotnet', need.dotnet?.size, () => syncDotnet(need.dotnet), missing && !(Date.now() - (cache.synced.dotnet || 0) < HOUR)],
      ['windows', need.windows, syncWindows],
    ];
    let changed = false;
    for (const [name, wanted, run, now] of jobs) {
      const last = Math.max(cache.synced[name] || 0, (cache.errors[name]?.at || 0) - every + HOUR); // โหลดไม่สำเร็จ -> ลองใหม่ใน 1 ชม.
      if (!wanted || (!force && !now && Date.now() - last < every)) continue;
      try {
        await run();
        cache.synced[name] = Date.now();
        delete cache.errors[name];
        console.log(`[inventory] อัปเดตข้อมูลแพตช์ของ ${name} แล้ว`);
      } catch (err) {
        cache.errors[name] = { at: Date.now(), message: err.name === 'TimeoutError' ? 'หมดเวลาเชื่อมต่อ' : err.message };
        console.warn(`[inventory] โหลดข้อมูลแพตช์ของ ${name} ไม่สำเร็จ: ${cache.errors[name].message}`);
      }
      changed = true;
    }
    if (changed) save();
    return changed;
  })().finally(() => (inflight = null));
  return inflight;
}
