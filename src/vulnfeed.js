// ข่าวช่องโหว่ใหม่ — รวมจากหลายแหล่ง แล้วบอกว่าตัวไหนเกี่ยวกับซอฟต์แวร์ที่เราใช้อยู่
//   - NVD (nvd.nist.gov)          CVE ที่เพิ่งประกาศ ระดับสูง/วิกฤต
//   - CISA KEV                    CVE ที่ยืนยันแล้วว่าถูกโจมตีจริง (ใช้รายการเดียวกับ kev.js)
//   - GitHub Advisory Database    ช่องโหว่ในไลบรารี (npm, NuGet, pip, …)
//   - ข่าว RSS                     เช่น CISA, BleepingComputer — มักมีชื่อเล่นของช่องโหว่ (เช่น NemesIIS) ก่อนฐานข้อมูลอื่น
// ทุกแหล่งเป็นข้อมูลสาธารณะ ไม่ต้องใช้ key และไม่ส่งข้อมูลของเราออกไป (เป็นการดาวน์โหลดอย่างเดียว)
// เก็บไว้ที่ data/vuln-feed.json — ไม่มีอินเทอร์เน็ตก็ยังเห็นรายการเดิม
import fs from 'node:fs';
import path from 'node:path';
import { HOME, config } from './config.js';
import { bus } from './bus.js';
import { refreshKev, kevRecent, kevLink, nvdLink, findCves } from './kev.js';
import { scanTech } from './scans.js';
import { listAgents } from './agents.js';
import { alertVulns } from './alerts.js';
import { detectableCves } from './detector.js';
import { refreshSignatures, sigStatus } from './sigfeed.js';

const CACHE = path.join(path.dirname(path.resolve(HOME, config.storage.dbPath)), 'vuln-feed.json');
const HOUR = 3600_000;
const DAY = 24 * HOUR;
const UA = 'Sentinel-VulnFeed/1.0';
const SEV_RANK = { unknown: 0, low: 1, medium: 2, high: 3, critical: 4 };

let cache = { items: {}, synced: {}, errors: {}, baselined: false, lastRead: 0, lastRun: 0 };
let inflight = null;

try {
  const c = JSON.parse(fs.readFileSync(CACHE, 'utf8'));
  if (c && c.items) cache = { ...cache, ...c };
} catch {
  // ยังไม่เคยโหลด
}

const opts = () => config.vulnFeed || {};
const enabled = () => opts().enabled !== false;
const days = () => Math.min(Math.max(Number(opts().days) || 14, 1), 90);

function save() {
  fs.mkdirSync(path.dirname(CACHE), { recursive: true });
  fs.writeFileSync(CACHE + '.tmp', JSON.stringify(cache));
  fs.renameSync(CACHE + '.tmp', CACHE);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function getJson(url, headers = {}) {
  const res = await fetch(url, { headers: { 'user-agent': UA, accept: 'application/json', ...headers }, signal: AbortSignal.timeout(60_000) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return { body: await res.json(), headers: res.headers };
}

/* ---------- รวมข้อมูลเป็นรายการเดียวต่อ CVE ---------- */

// ระหว่างอัปเดตหนึ่งรอบ: จำว่าตัวไหนเพิ่งเห็นครั้งแรก / เพิ่งถูกยืนยันว่าถูกโจมตีจริง (ใช้ตัดสินว่าจะแจ้งเตือนไหม)
let fresh = new Set();
let nowExploited = new Set();

function upsert(id, src, patch) {
  let it = cache.items[id];
  if (!it) {
    it = cache.items[id] = { id, cve: /^CVE-/.test(id) ? id : '', firstSeen: Date.now(), sources: [], products: [], news: [], refs: [] };
    fresh.add(id);
  }
  const wasExploited = it.exploited;
  for (const [k, v] of Object.entries(patch)) {
    if (v === undefined || v === '' || v === null) continue;
    if (Array.isArray(v)) it[k] = [...new Set([...(it[k] || []), ...v])];
    else it[k] = v;
  }
  if (!it.sources.includes(src)) it.sources.push(src);
  if (it.exploited && !wasExploited && !fresh.has(id)) nowExploited.add(id);
  return it;
}

/* ---------- NVD ---------- */

function nvdTime(ms) {
  return new Date(ms).toISOString().replace('Z', '');
}

function cvssOf(metrics = {}) {
  for (const k of ['cvssMetricV31', 'cvssMetricV40', 'cvssMetricV30']) {
    const list = metrics[k] || [];
    const m = list.find((x) => x.type === 'Primary') || list[0];
    if (m?.cvssData?.baseScore != null) return { score: m.cvssData.baseScore, severity: String(m.cvssData.baseSeverity || '').toLowerCase() };
  }
  return null;
}

function cpeProducts(configurations = []) {
  const out = new Set();
  for (const m of JSON.stringify(configurations).matchAll(/cpe:2\.3:[aoh]:([^:"]+):([^:"]+)/g)) {
    out.add(`${m[1]} ${m[2]}`.replace(/_/g, ' ').replace(/\\/g, ''));
    if (out.size >= 10) break;
  }
  return [...out];
}

function nvdPatch(v) {
  const cvss = cvssOf(v.metrics);
  return {
    desc: (v.descriptions || []).find((d) => d.lang === 'en')?.value,
    published: v.published ? new Date(v.published + (v.published.endsWith('Z') ? '' : 'Z')).getTime() : undefined,
    cvss: cvss?.score,
    severity: cvss?.severity,
    exploited: v.cisaExploitAdd ? true : undefined,
    products: cpeProducts(v.configurations),
    refs: (v.references || []).slice(0, 4).map((r) => r.url),
  };
}

// CVE ที่รู้จักจากข่าว / KEV / GitHub ก่อน แต่ประกาศใน NVD นอกช่วงที่ดึง (หรือ NVD เพิ่งมีข้อมูล)
// -> ถาม NVD ทีละตัวเพื่อเอาคะแนน CVSS และรายละเอียด · เฉพาะตัวที่ตรงกับคำที่เฝ้า ถูกโจมตีจริง หรือมีข่าว จำกัดรอบละ 10 ตัว
async function enrichFromNvd() {
  const { manual, auto } = watchWords();
  const words = [...manual, ...auto];
  const key = opts().nvdApiKey;
  const gap = key ? 700 : 6500;
  const todo = Object.values(cache.items)
    .filter((it) => it.cve && !it.sources.includes('nvd') && Date.now() - (it.nvdTried || 0) > 12 * HOUR)
    .filter((it) => it.exploited || it.news?.length || matchesOf(it, words).length)
    .sort((a, b) => matchesOf(b, words).length - matchesOf(a, words).length)
    .slice(0, 10);
  let n = 0;
  for (const it of todo) {
    await sleep(gap);
    it.nvdTried = Date.now();
    const { body } = await getJson(`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(it.cve)}`, key ? { apiKey: key } : {});
    const v = body.vulnerabilities?.[0]?.cve;
    if (!v || v.vulnStatus === 'Rejected') continue;
    const p = nvdPatch(v);
    if (it.desc && it.sources.includes('kev')) delete p.desc; // คำอธิบายจาก CISA อ่านง่ายกว่า
    upsert(it.id, 'nvd', p);
    n++;
  }
  return n;
}

async function syncNvd() {
  const now = Date.now();
  const from = Math.max(now - days() * DAY, (cache.synced.nvd || 0) - DAY);
  const key = opts().nvdApiKey;
  const headers = key ? { apiKey: key } : {};
  const gap = key ? 700 : 6500; // ไม่มี key: NVD ให้ 5 คำขอต่อ 30 วินาที
  const { manual, auto } = watchWords();
  const words = [...manual, ...auto];
  // ไม่ใช้ตัวกรอง cvssV3Severity ของ NVD: มันนับแค่คะแนนที่ NVD ประเมินเองเสร็จแล้ว ซึ่งค้างอยู่มาก
  // (เช่น NemesIIS มีแค่คะแนนจาก Microsoft) -> ดึงทั้งหมดในช่วงเวลา แล้วคัดเอง:
  // เก็บตัวที่คะแนน 7.0+ (จากแหล่งใดก็ได้), ถูกโจมตีจริง, ตรงกับคำที่เฝ้า หรือมีอยู่แล้วจากแหล่งอื่น
  let n = 0;
  for (let start = 0, page = 0; page < 20; page++) {
    if (page) await sleep(gap);
    const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=${nvdTime(from)}&pubEndDate=${nvdTime(now)}&noRejected&resultsPerPage=2000&startIndex=${start}`;
    const { body } = await getJson(url, headers);
    for (const { cve: v } of body.vulnerabilities || []) {
      if (!v?.id || v.vulnStatus === 'Rejected') continue;
      const id = v.id.toUpperCase();
      const patch = nvdPatch(v);
      const keep = cache.items[id] || (patch.cvss ?? 0) >= 7 || patch.exploited || matchesOf(patch, words).length;
      if (!keep) continue;
      upsert(id, 'nvd', patch);
      n++;
    }
    start += body.resultsPerPage || 0;
    if (!body.resultsPerPage || start >= body.totalResults) break;
  }
  return n + (await enrichFromNvd());
}

/* ---------- CISA KEV ---------- */

async function syncKev() {
  await refreshKev();
  const list = kevRecent(days());
  for (const k of list) {
    upsert(k.id, 'kev', {
      exploited: true,
      kev: { dateAdded: k.dateAdded, ransomware: k.ransomware, action: k.action },
      kevName: k.name,
      desc: cache.items[k.id]?.desc ? undefined : k.desc,
      products: [`${k.vendor} ${k.product}`.trim()],
    });
  }
  return list.length;
}

/* ---------- GitHub Advisory Database ---------- */

const GH_SEV = { critical: 'critical', high: 'high', moderate: 'medium', medium: 'medium', low: 'low' };

async function syncGithub() {
  const since = new Date(Math.max(Date.now() - days() * DAY, (cache.synced.github || 0) - DAY)).toISOString().slice(0, 10);
  const token = opts().githubToken;
  const headers = { accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28', ...(token ? { authorization: `Bearer ${token}` } : {}) };
  let n = 0;
  for (const sev of ['critical', 'high']) {
    let url = `https://api.github.com/advisories?type=reviewed&severity=${sev}&published=${encodeURIComponent('>=' + since)}&per_page=100&sort=published&direction=desc`;
    for (let page = 0; url && page < 5; page++) {
      const { body, headers: h } = await getJson(url, headers);
      for (const a of body) {
        // "Duplicate Advisory" = ซ้ำกับประกาศที่มีเลข CVE อยู่แล้ว / withdrawn = ถูกถอนแล้ว
        if (a.withdrawn_at || /^duplicate advisory/i.test(a.summary || '')) continue;
        const id = (a.cve_id || a.ghsa_id || '').toUpperCase();
        if (!id) continue;
        upsert(id, 'github', {
          ghsa: a.ghsa_id,
          ghSummary: a.summary,
          desc: cache.items[id]?.desc ? undefined : a.summary,
          published: a.published_at ? Date.parse(a.published_at) : undefined,
          cvss: cache.items[id]?.cvss ?? a.cvss?.score ?? undefined,
          severity: cache.items[id]?.severity || GH_SEV[a.severity],
          products: (a.vulnerabilities || []).map((v) => v.package && `${v.package.name} (${v.package.ecosystem})`).filter(Boolean),
          refs: a.html_url ? [a.html_url] : [],
        });
        n++;
      }
      url = /<([^>]+)>;\s*rel="next"/.exec(h.get('link') || '')?.[1] || null;
    }
  }
  return n;
}

/* ---------- ข่าว RSS ---------- */

const ENT = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', '#39': "'" };
function decode(s) {
  return String(s || '')
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&(#x[0-9a-f]+|#\d+|\w+);/gi, (m, e) =>
      e[0] === '#' ? String.fromCodePoint(e[1].toLowerCase() === 'x' ? parseInt(e.slice(2), 16) : Number(e.slice(1))) : (ENT[e.toLowerCase()] ?? m),
    );
}
const text = (html) => decode(decode(html).replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();
const tag = (xml, name) => new RegExp(`<${name}\\b[^>]*>([\\s\\S]*?)</${name}>`, 'i').exec(xml)?.[1] || '';

export function parseRss(xml) {
  const out = [];
  for (const [, it] of String(xml).matchAll(/<(?:item|entry)\b[^>]*>([\s\S]*?)<\/(?:item|entry)>/gi)) {
    const link = text(tag(it, 'link')) || /<link\b[^>]*href="([^"]+)"/i.exec(it)?.[1] || '';
    const date = Date.parse(text(tag(it, 'pubDate') || tag(it, 'published') || tag(it, 'updated') || tag(it, 'dc:date')));
    out.push({ title: text(tag(it, 'title')), link: decode(link), date: Number.isFinite(date) ? date : 0, body: text(tag(it, 'description') || tag(it, 'summary') || tag(it, 'content')) });
  }
  return out;
}

async function syncRss() {
  const cutoff = Date.now() - days() * DAY;
  const errors = [];
  let n = 0;
  for (const feed of opts().rss || []) {
    if (!feed?.url) continue;
    const name = feed.name || new URL(feed.url).hostname;
    try {
      const res = await fetch(feed.url, { headers: { 'user-agent': UA, accept: 'application/rss+xml, application/atom+xml, application/xml, text/xml' }, signal: AbortSignal.timeout(30_000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      for (const it of parseRss(await res.text())) {
        if (!it.title || (it.date && it.date < cutoff)) continue;
        const mention = { feed: name, title: it.title.slice(0, 300), link: it.link, date: it.date || Date.now() };
        const cves = findCves(`${it.title} ${it.body}`).slice(0, 20);
        // ข่าวที่ไม่มีเลข CVE เก็บเป็นข่าวเดี่ยว (เช่น ข่าวการโจมตี) — ใช้ลิงก์เป็นตัวระบุ
        for (const id of cves.length ? cves : [`NEWS:${it.link || it.title}`]) {
          const prev = cache.items[id];
          if (prev?.news.some((x) => x.link === mention.link && x.title === mention.title)) continue;
          upsert(id, 'rss', { news: [mention], published: prev?.published ? undefined : mention.date, desc: !prev && !cves.length ? it.body.slice(0, 600) : undefined });
          n++;
        }
      }
    } catch (err) {
      errors.push(`${name}: ${err.name === 'TimeoutError' ? 'หมดเวลาเชื่อมต่อ' : err.message}`);
    }
  }
  if (errors.length) throw new Error(errors.join(' · '));
  return n;
}

/* ---------- เกี่ยวกับระบบของเราไหม ---------- */

export function watchWords() {
  const manual = (opts().watch || []).map((w) => String(w).trim()).filter(Boolean);
  const auto = new Set();
  try {
    scanTech().forEach((w) => auto.add(w));
  } catch {
    // ฐานข้อมูลยังไม่พร้อม
  }
  if (listAgents().length) ['IIS', 'HTTP.sys'].forEach((w) => auto.add(w)); // agent ส่ง log ของ IIS มา = มี server IIS
  const lower = new Set(manual.map((w) => w.toLowerCase()));
  return { manual, auto: [...auto].filter((w) => !lower.has(w.toLowerCase())) };
}

const reCache = new Map();
function wordRe(w) {
  if (!reCache.has(w)) {
    if (reCache.size > 500) reCache.clear();
    reCache.set(w, new RegExp(`(?<![\\w.])${w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\w])`, 'i'));
  }
  return reCache.get(w);
}

function haystack(it) {
  return [it.kevName, it.ghSummary, it.desc, ...(it.products || []), ...(it.news || []).map((n) => n.title)].filter(Boolean).join('\n');
}

// คำตัวพิมพ์ใหญ่ล้วน (เช่น IIS) จับในชื่อเล่นที่เขียนติดกันด้วย เช่น NemesIIS, IIS2Bleed
const matchesOf = (it, words) => {
  const h = haystack(it);
  return words.filter((w) => wordRe(w).test(h) || (/^[A-Z0-9]{3,}$/.test(w) && h.includes(w)));
};

/* ---------- ส่งออกให้หน้าเว็บ ---------- */

function severityOf(it) {
  if (SEV_RANK[it.severity]) return it.severity;
  return it.exploited ? 'high' : 'unknown';
}

const activity = (it) => Math.max(it.published || 0, it.kev ? Date.parse(it.kev.dateAdded) || 0 : 0, ...(it.news || []).map((n) => n.date || 0));

function title(it) {
  if (it.kevName) return it.kevName;
  if (it.ghSummary) return it.ghSummary;
  const news = [...(it.news || [])].sort((a, b) => a.date - b.date)[0];
  if (news) return news.title;
  const d = it.desc || '';
  return d.length > 140 ? d.slice(0, 137).replace(/\s+\S*$/, '') + '…' : d;
}

function links(it) {
  const out = [];
  if (it.cve) out.push({ label: 'NVD', url: nvdLink(it.cve) });
  if (it.kev && it.cve) out.push({ label: 'CISA KEV', url: kevLink(it.cve) });
  if (it.ghsa) out.push({ label: 'GitHub Advisory', url: `https://github.com/advisories/${it.ghsa}` });
  for (const u of it.refs || []) if (!out.some((l) => l.url === u)) out.push({ label: hostOf(u), url: u });
  return out.slice(0, 8);
}

function hostOf(u) {
  try {
    return new URL(u).hostname.replace(/^www\./, '');
  } catch {
    return 'ลิงก์';
  }
}

// "มีการประกาศอัพเดส/แพตช์แล้ว" — จับจากแหล่งที่บ่งบอกว่ามีตัวแก้ออกแล้ว
const PATCH_RE = /\b(?:patch(?:ed)?|hotfix|security update|fixed in|update available|emergency (?:patch|update)|advisory)\b|แพตช์|ออกตัวอัปเดต|อัปเดตแก้/i;
function isPatched(it) {
  if (it.sources?.includes('github')) return true; // GHSA ที่ reviewed มีเวอร์ชันที่แก้แล้วเสมอ
  if (it.kev?.action) return true; // CISA ระบุสิ่งที่ต้องทำ (มักคือให้อัปเดต)
  const text = [it.kevName, it.ghSummary, it.desc, ...(it.news || []).map((n) => n.title)].filter(Boolean).join('\n');
  if (PATCH_RE.test(text)) return true;
  return (it.refs || []).some((u) => /msrc\.microsoft\.com|portal\.msrc|security\.(?:microsoft|apache|paloaltonetworks)|\/advisor(?:y|ies)\//i.test(u));
}

// "สำคัญ / ที่ต้องรู้" — มีอย่างน้อยหนึ่งสัญญาณที่ยืนยันได้ว่าควรสนใจ
function significance(it, patched) {
  const sev = severityOf(it);
  return {
    exploited: Boolean(it.exploited), // ถูกโจมตีจริง (CISA KEV)
    ransomware: Boolean(it.kev?.ransomware),
    critical: sev === 'critical', // ระดับวิกฤต
    news: (it.news || []).length > 0, // เป็นข่าว/ถูกพูดถึงจริง
    patched, // มีการประกาศอัพเดส/แพตช์
  };
}

function publicItem(it, words, detectable = detectableCves()) {
  const patched = isPatched(it);
  const sig = significance(it, patched);
  return {
    id: it.id,
    cve: it.cve,
    detectable: Boolean(it.cve && detectable.has(it.cve)),
    patched,
    // "สำคัญ / ที่ต้องรู้": ถูกโจมตีจริง / ใช้ใน ransomware / เป็นข่าว / วิกฤตที่มีแพตช์แล้ว (แก้ได้ทันที)
    // ไม่นับวิกฤตลอย ๆ หรือ GHSA ไลบรารีเล็ก ๆ ที่ยังไม่มีสัญญาณว่าสำคัญจริง
    notable: sig.exploited || sig.ransomware || sig.news || (sig.critical && sig.patched),
    title: title(it),
    desc: it.desc || '',
    severity: severityOf(it),
    cvss: it.cvss ?? null,
    published: it.published || null,
    ts: activity(it) || it.firstSeen,
    firstSeen: it.firstSeen,
    unread: it.firstSeen > cache.lastRead,
    exploited: Boolean(it.exploited),
    kev: it.kev || null,
    products: (it.products || []).slice(0, 10),
    sources: it.sources,
    news: [...(it.news || [])].sort((a, b) => b.date - a.date).slice(0, 6),
    links: links(it),
    matches: matchesOf(it, words),
  };
}

/** view: mine = ตรงกับคำที่เฝ้า · exploited = ถูกโจมตีจริง · all = ทั้งหมด
 *  sort: 'risk' = ถูกโจมตีจริงก่อนแล้วค่อยล่าสุด (ค่าเริ่มต้น) · 'latest' = ล่าสุดก่อนล้วน ๆ
 *  offset/limit = แบ่งหน้า (ใช้กับ grid ของแท็บ "ทั้งหมด") */
export function listVulns({ view = 'mine', q = '', limit = 200, offset = 0, sort = 'risk' } = {}) {
  const { manual, auto } = watchWords();
  const words = [...manual, ...auto];
  const det = detectableCves();
  const all = Object.values(cache.items).map((it) => publicItem(it, words, det));
  const counts = { mine: 0, exploited: 0, notable: 0, all: all.length, unreadMine: 0, detectable: 0 };
  for (const v of all) {
    if (v.matches.length) counts.mine++;
    if (v.exploited) counts.exploited++;
    if (v.notable) counts.notable++;
    if (v.matches.length && v.unread) counts.unreadMine++;
    if (v.detectable) counts.detectable++;
  }
  const needle = String(q).trim().toLowerCase();
  const byLatest = (a, b) => b.ts - a.ts;
  const match = { mine: (v) => v.matches.length, exploited: (v) => v.exploited, notable: (v) => v.notable, all: () => true };
  const rows = all
    .filter(match[view] || match.notable)
    .filter((v) => !needle || `${v.id} ${v.title} ${v.desc} ${v.products.join(' ')} ${v.news.map((n) => n.title).join(' ')}`.toLowerCase().includes(needle))
    .sort(sort === 'latest' ? byLatest : (a, b) => b.exploited - a.exploited || b.ts - a.ts);
  const start = Math.max(0, offset);
  return { status: vulnStatus(), watch: manual, autoWatch: auto, counts, total: rows.length, offset: start, items: rows.slice(start, start + limit) };
}

export function vulnStatus() {
  return {
    enabled: enabled(),
    updating: Boolean(inflight),
    lastRun: cache.lastRun || null,
    days: days(),
    synced: cache.synced,
    errors: cache.errors,
    rss: (opts().rss || []).map((f) => f.name || f.url),
    sig: sigStatus(),
  };
}

export function markVulnsRead() {
  cache.lastRead = Date.now();
  save();
  return { ok: true };
}

/* ---------- แจ้งเตือน ---------- */

const SEV_TH = { critical: 'วิกฤต', high: 'สูง', medium: 'กลาง', low: 'ต่ำ', unknown: 'ยังไม่ประเมิน' };

export function formatVulnAlert(list) {
  const lines = [`🛡️ Sentinel: ช่องโหว่ใหม่ที่เกี่ยวกับระบบของคุณ (${list.length} รายการ)`];
  for (const v of list.slice(0, 5)) {
    const head = [v.cve || v.id.replace(/^NEWS:/, ''), `[${SEV_TH[v.severity]}${v.cvss ? ' ' + v.cvss : ''}]`, v.exploited ? '🚨 ถูกโจมตีจริงแล้ว' : ''].filter(Boolean).join(' ');
    lines.push(`• ${head}`, `  ${v.title.slice(0, 160)}`, `  ตรงกับ: ${v.matches.join(', ')}`);
    if (v.news[0]) lines.push(`  ข่าว: ${v.news[0].title.slice(0, 120)}`);
    if (v.links[0]) lines.push(`  ${v.links[0].url}`);
  }
  if (list.length > 5) lines.push(`และอีก ${list.length - 5} รายการ — ดูในแดชบอร์ด`);
  return lines.join('\n');
}

/* ---------- อัปเดต ---------- */

function prune() {
  const cutoff = Date.now() - days() * DAY;
  for (const [id, it] of Object.entries(cache.items)) {
    const dup = it.sources.length === 1 && /^duplicate advisory/i.test(it.ghSummary || '');
    if (dup || Math.max(activity(it), it.firstSeen) < cutoff) delete cache.items[id];
  }
}

const SYNC = { nvd: syncNvd, kev: syncKev, github: syncGithub, rss: syncRss };

/** ดึงทุกแหล่ง (ข้ามถ้าเพิ่งอัปเดตไม่ถึง refreshHours เว้นแต่ force) */
export function refreshVulnFeed({ force = false } = {}) {
  if (!enabled()) return Promise.resolve(vulnStatus());
  const maxAge = (Number(opts().refreshHours) || 3) * HOUR;
  if (!force && Date.now() - (cache.lastRun || 0) < maxAge) return Promise.resolve(vulnStatus());
  if (inflight) return inflight;
  inflight = (async () => {
    fresh = new Set();
    nowExploited = new Set();
    let ok = 0;
    // แหล่งที่เร็วก่อน (NVD ช้าที่สุดเพราะจำกัดจำนวนคำขอ)
    for (const src of ['kev', 'rss', 'github', 'nvd']) {
      const started = Date.now();
      try {
        const n = await SYNC[src]();
        cache.synced[src] = started;
        delete cache.errors[src];
        ok++;
        console.log(`[vulnfeed] ${src}: ${n} รายการ`);
      } catch (err) {
        cache.errors[src] = err.name === 'TimeoutError' ? 'หมดเวลาเชื่อมต่อ' : err.message;
        console.warn(`[vulnfeed] โหลด ${src} ไม่สำเร็จ: ${cache.errors[src]}`);
      }
    }
    prune();
    cache.lastRun = Date.now();

    // ดึงลายเซ็นตรวจจับของ CVE ที่ตรงกับซอฟต์แวร์ที่เฝ้า และถูกโจมตีจริง/วิกฤต มาอัปเดตตัวตรวจจับ
    try {
      const { manual, auto } = watchWords();
      const words = [...manual, ...auto];
      const candidates = Object.values(cache.items)
        .filter((it) => it.cve && (it.exploited || severityOf(it) === 'critical') && matchesOf(it, words).length)
        .map((it) => ({ cve: it.cve, exploited: Boolean(it.exploited) }));
      await refreshSignatures(candidates);
    } catch (err) {
      console.warn(`[sigfeed] ${err.message}`);
    }

    // รอบแรกที่โหลดได้ = ตั้งต้น ไม่แจ้งเตือนทั้งกอง (และถือว่าอ่านแล้ว)
    let alerts = [];
    if (!cache.baselined) {
      if (ok) {
        cache.baselined = true;
        cache.lastRead = Date.now();
      }
    } else {
      const { manual, auto } = watchWords();
      const words = [...manual, ...auto];
      alerts = [...new Set([...fresh, ...nowExploited])]
        .map((id) => cache.items[id])
        .filter(Boolean)
        .map((it) => publicItem(it, words))
        // ตรงกับคำที่เฝ้า และ (ถูกโจมตีจริง / ระดับวิกฤต / มีข่าวพูดถึง)
        .filter((v) => v.matches.length && (v.exploited || v.severity === 'critical' || v.news.length))
        .sort((a, b) => b.exploited - a.exploited || SEV_RANK[b.severity] - SEV_RANK[a.severity]);
    }
    save();
    if (alerts.length && opts().alert !== false) alertVulns(formatVulnAlert(alerts), alerts);
    return alerts;
  })()
    .catch((err) => {
      console.warn(`[vulnfeed] ${err.message}`);
      return [];
    })
    .then((alerts) => {
      inflight = null;
      bus.emit('vulnfeed', { status: vulnStatus(), alerts });
      return vulnStatus();
    });
  bus.emit('vulnfeed', { status: vulnStatus(), alerts: [] }); // บอกหน้าเว็บว่ากำลังอัปเดต
  return inflight;
}

export function startVulnFeed() {
  if (!enabled()) return;
  refreshVulnFeed();
  setInterval(() => refreshVulnFeed(), 30 * 60_000).unref();
}
