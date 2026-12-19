// เทียบรุ่นซอฟต์แวร์ที่ agent รายงาน (Node.js, .NET, .NET Framework, Windows) กับช่องโหว่ที่แก้แล้ว (patchinfo.js)
// agent แค่อ่านเลขรุ่น — ไม่ตัดสินอะไรเอง และ Sentinel ไม่สั่งอัปเดตเครื่องลูกค้า
import { config } from './config.js';
import { getMeta, setMeta } from './db.js';
import { listAgents } from './agents.js';
import { patchData, refreshPatchInfo } from './patchinfo.js';
import { kevEntry } from './kev.js';
import { record } from './pipeline.js';

const DAY = 86_400_000;
const SEV = { low: 1, medium: 2, high: 3, critical: 4 };
const SEV_TH = { critical: 'วิกฤต', high: 'สูง', medium: 'กลาง', low: 'ต่ำ' };

/* ---------- เลขรุ่น ---------- */
const parts = (v) => String(v || '').replace(/^v/, '').split('-')[0].split('.').map((x) => parseInt(x, 10) || 0);
export function cmp(a, b) {
  const [x, y] = [parts(a), parts(b)];
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) - (y[i] || 0);
  return 0;
}

/** รองรับเฉพาะรูปแบบที่ทะเบียนของ Node.js ใช้: "22.x || ^24.1.0 || >=6.0.0 <6.2.0" */
export function satisfies(v, range) {
  return String(range || '')
    .split('||')
    .some((alt) => {
      const terms = alt.trim().replace(/([<>=^~]+)\s+/g, '$1').split(/\s+/).filter(Boolean);
      return terms.length > 0 && terms.every((t) => {
        const m = /^(\^|~|>=|<=|>|<|=)?v?(\d+)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?$/.exec(t);
        if (!m) return t === '*';
        const [, op, maj, min, pat] = m;
        const wild = (s) => s === undefined || s === 'x' || s === '*';
        const base = [maj, wild(min) ? 0 : min, wild(pat) ? 0 : pat].join('.');
        const c = cmp(v, base);
        const [a, b] = parts(v);
        if (op === '>=') return c >= 0;
        if (op === '>') return c > 0;
        if (op === '<=') return c <= 0;
        if (op === '<') return c < 0;
        if (op === '^') return c >= 0 && a === Number(maj) && (Number(maj) > 0 || b === Number(wild(min) ? 0 : min));
        if (op === '~') return c >= 0 && a === Number(maj) && (wild(min) || b === Number(min));
        if (wild(min)) return a === Number(maj);
        if (wild(pat)) return a === Number(maj) && b === Number(min);
        return c === 0;
      });
    });
}

/* ---------- ข้อมูลจาก agent: เชื่อไม่ได้ทั้งหมด (ใครมี key ก็ส่งได้) -> คัดรูปแบบและจำกัดขนาด ---------- */
const str = (v, n) => String(v ?? '').replace(/[\u0000-\u001f]/g, ' ').slice(0, n);
const arr = (v) => (Array.isArray(v) ? v : v == null ? [] : [v]);
const VER = /^\d+(\.\d+){1,3}(-[\w.]+)?$/;
export function cleanSoftware(s) {
  if (!s || typeof s !== 'object') return undefined;
  if (s.off) return { off: true, at: Date.now() };
  const num = (v) => (Number.isInteger(Number(v)) && Number(v) > 0 ? Number(v) : 0);
  return {
    at: Date.now(),
    os: s.os ? { name: str(s.os.name, 80), display: str(s.os.display, 10), build: num(s.os.build), ubr: num(s.os.ubr), server: Boolean(s.os.server) } : undefined,
    netfx: s.netfx && num(s.netfx.release) ? { release: num(s.netfx.release), file: VER.test(s.netfx.file) ? s.netfx.file : '' } : undefined,
    kbs: arr(s.kbs).map((k) => String(k).replace(/^KB/i, '')).filter((k) => /^\d{5,8}$/.test(k)).slice(0, 300),
    dotnet: arr(s.dotnet).filter((d) => VER.test(d?.version)).map((d) => ({ fw: d.fw === 'aspnet' ? 'aspnet' : 'core', version: d.version })).slice(0, 60),
    node: arr(s.node).filter((d) => VER.test(d?.version)).map((d) => ({ version: d.version, path: str(d.path, 260), running: Boolean(d.running) })).slice(0, 30),
  };
}

/* ---------- ตัดสิน ---------- */
const isPast = (d) => Boolean(d) && Date.parse(d) < Date.now() - DAY;
const isSoon = (d) => Boolean(d) && !isPast(d) && Date.parse(d) < Date.now() + 90 * DAY;

/** cves = { 'CVE-…': ระดับ } · exploitedMap = ที่ผู้ผลิตยืนยันว่าถูกโจมตีจริง (นอกเหนือจาก CISA KEV) */
function finish(item, cves, { exploitedMap = {}, criticalCounts = true, eol = '' } = {}) {
  const ids = Object.keys(cves);
  const exploited = ids.filter((c) => c in exploitedMap || kevEntry(c));
  const critical = ids.filter((c) => cves[c] === 'critical');
  const order = (c) => (exploited.includes(c) ? 10 : 0) + (SEV[cves[c]] || 0);
  let state = ids.length ? ids.reduce((m, c) => (SEV[cves[c]] > SEV[m] ? cves[c] : m), 'low') : 'ok';
  if (state === 'critical' && !criticalCounts) state = 'high';
  if (exploited.length) state = 'critical';
  if (isPast(eol) && !(SEV[state] >= SEV.high)) state = 'high';
  return { ...item, state, total: ids.length, critical: critical.length, exploited, top: ids.sort((a, b) => order(b) - order(a)).slice(0, 5).map((id) => ({ id, sev: cves[id], exploited: exploited.includes(id) })), eol, ended: isPast(eol), ending: isSoon(eol) };
}

export function evaluateNode(version) {
  const d = patchData().node;
  const item = { kind: 'node', name: 'Node.js', version };
  if (!d) return { ...item, state: 'unknown', top: [], exploited: [], total: 0 };
  const cves = {};
  for (const v of d.vulns) {
    const hit = v.ranges
      ? v.ranges.some((r) => (r.from === '*' || cmp(version, r.from) >= 0) && (r.lt ? cmp(version, r.lt) < 0 : r.lte ? cmp(version, r.lte) <= 0 : cmp(version, r.from) === 0))
      : satisfies(version, v.vulnerable) && !satisfies(version, v.patched);
    if (hit && !(SEV[cves[v.cve]] >= SEV[v.sev])) cves[v.cve] = v.sev;
  }
  const major = String(parts(version)[0]);
  const eol = d.eol[major] || '';
  // สายนี้หมดการสนับสนุน -> แนะนำสายคู่ (LTS) ใหม่สุดที่ยังได้รับแพตช์
  const live = Object.keys(d.eol).filter((m) => m % 2 === 0 && d.latest[m] && !isPast(d.eol[m])).sort((a, b) => a - b);
  return finish({ ...item, fix: isPast(eol) || !d.latest[major] ? d.latest[live.at(-1)] || '' : d.latest[major] }, cves, { eol });
}

const months = () => Object.values(patchData().windows.months || {});
const msExploited = () => Object.assign({}, ...months().map((m) => m.exploited));

function evaluateDotnet(list) {
  const out = [];
  const channels = new Map();
  for (const d of list) {
    const ch = parts(d.version).slice(0, 2).join('.');
    const c = channels.get(ch) || {};
    // รุ่นย่อยเก่าที่ยังค้างในโฟลเดอร์ไม่ถูกใช้ — โปรแกรมใช้รุ่นย่อยใหม่สุดของสายนั้นเสมอ
    if (!c[d.fw] || cmp(d.version, c[d.fw]) > 0) c[d.fw] = d.version;
    channels.set(ch, c);
  }
  const core = Object.assign({}, ...months().map((m) => m.core));
  for (const [ch, c] of channels) {
    const version = [c.core, c.aspnet].filter(Boolean).sort(cmp)[0];
    const info = patchData().dotnet[ch];
    const item = { kind: 'dotnet', name: `.NET ${ch}`, version };
    if (!info) {
      out.push({ ...item, state: 'unknown', top: [], exploited: [], total: 0 });
      continue;
    }
    const cves = {};
    for (const r of info.releases) if (cmp(r.v, version) > 0) for (const id of r.cves) cves[id] = core[id] || 'high';
    const live = Object.entries(patchData().dotnet).filter(([, x]) => x.eol && !isPast(x.eol) && !/-/.test(x.latest)).map(([k]) => k).sort(cmp);
    out.push(finish({ ...item, fix: isPast(info.eol) ? (live.length ? `.NET ${live.join(' หรือ ')}` : '') : info.latest }, cves, { exploitedMap: msExploited(), eol: info.eol }));
  }
  return out;
}

// วันสิ้นสุดการสนับสนุนของ Windows Server (ไม่รวม ESU ที่ซื้อเพิ่ม)
const WIN_SERVER = { 9200: ['2012', '2023-10-10'], 9600: ['2012 R2', '2023-10-10'], 14393: ['2016', '2027-01-12'], 17763: ['2019', '2029-01-09'], 20348: ['2022', '2031-10-14'], 26100: ['2025', ''] };
const osLabel = (os) => (os.server ? `Windows Server ${WIN_SERVER[os.build]?.[0] || `(build ${os.build})`}` : `Windows ${os.build >= 22000 ? 11 : 10}${os.display ? ` ${os.display}` : ''}`);

function evaluateWindows(os) {
  const key = `${os.build}|${os.server ? 'server' : 'client'}`;
  const item = { kind: 'windows', name: osLabel(os), version: `${os.build}.${os.ubr || '?'}` };
  const eol = (os.server && WIN_SERVER[os.build]?.[1]) || '';
  const builds = months().flatMap((m) => Object.entries(m.os[key] || {}));
  if (!builds.length || !os.ubr) return isPast(eol) ? finish(item, {}, { eol }) : { ...item, state: 'unknown', top: [], exploited: [], total: 0, eol, ending: isSoon(eol) };
  const ubr = (b) => parts(b).at(-1);
  // CVE เดียวแก้ได้หลายเลข build (อัปเดตปกติ / hotpatch) — ถึงเลขต่ำสุดที่แก้แล้วก็พอ
  const need = {};
  for (const [b, x] of builds) for (const [c, sev] of Object.entries(x.cves)) if (!need[c] || ubr(b) < need[c].b) need[c] = { b: ubr(b), sev };
  const cves = Object.fromEntries(Object.entries(need).filter(([, n]) => os.ubr < n.b).map(([c, n]) => [c, n.sev]));
  const [top, x] = builds.sort((a, b) => ubr(b[0]) - ubr(a[0]))[0];
  // มีช่องโหว่ระดับวิกฤตของ Windows ทุกเดือน — นับเป็นวิกฤตเฉพาะตัวที่ถูกโจมตีจริง ไม่งั้นทุกเครื่องแดงทุกวันอังคารที่ออกแพตช์
  return finish({ ...item, fix: `build ${top.split('.').slice(-2).join('.')}${x.kb ? ` (KB${x.kb})` : ''}` }, cves, { exploitedMap: msExploited(), criticalCounts: false, eol });
}

const FX = [[533320, '4.8.1'], [528040, '4.8'], [461808, '4.7.2'], [461308, '4.7.1'], [460798, '4.7'], [394802, '4.6.2'], [394254, '4.6.1'], [393295, '4.6'], [379893, '4.5.2'], [378675, '4.5.1'], [378389, '4.5']];
function evaluateNetfx(fx, os, kbs) {
  const ver = FX.find(([r]) => fx.release >= r)?.[1] || '4';
  const item = { kind: 'netfx', name: '.NET Framework', version: ver, detail: fx.file };
  const unknown = { ...item, state: 'unknown', top: [], exploited: [], total: 0 };
  if (!os || !fx.file) return unknown;
  const on = (os.server ? osLabel(os) : `Windows ${os.build >= 22000 ? 11 : 10} version ${os.display}`).toLowerCase();
  const hasVer = new RegExp(`(?:^|[ /])${ver.replace(/\./g, '\\.')}(?![\\d.])`);
  const rows = months()
    .flatMap((m) => Object.entries(m.netfx || {}))
    .filter(([name]) => {
      const [fxName, osName] = name.split(' on Windows ');
      return hasVer.test(fxName) && `windows ${osName}`.toLowerCase().replace(/ (?:\(|for ).*$/, '') === on;
    })
    .flatMap(([, b]) => Object.entries(b));
  if (!rows.length) return unknown;
  const missing = rows.filter(([b, x]) => cmp(fx.file, b) < 0 && !kbs.includes(x.kb));
  const cves = Object.assign({}, ...missing.map(([, x]) => x.cves));
  const [, x] = rows.sort((a, b) => cmp(b[0], a[0]))[0];
  return finish({ ...item, fix: x.kb ? `KB${x.kb}` : 'Windows Update' }, cves, { exploitedMap: msExploited(), criticalCounts: false });
}

/** @returns รายการซอฟต์แวร์พร้อมผลตัดสิน เรียงจากร้ายแรงที่สุด */
export function evaluate(sw) {
  if (!sw || sw.off) return [];
  const out = [];
  const nodes = new Map();
  for (const n of sw.node || []) {
    const e = nodes.get(n.version) || { paths: [], running: false };
    e.paths.push(n.path);
    e.running ||= n.running;
    nodes.set(n.version, e);
  }
  for (const [v, n] of nodes) out.push({ ...evaluateNode(v), ...n });
  out.push(...evaluateDotnet(sw.dotnet || []));
  if (sw.netfx) out.push(evaluateNetfx(sw.netfx, sw.os, sw.kbs || []));
  if (sw.os?.build) out.push(evaluateWindows(sw.os));
  const rank = { critical: 5, high: 4, medium: 3, low: 2, unknown: 1, ok: 0 };
  return out.sort((a, b) => rank[b.state] - rank[a.state]);
}

/* ---------- แจ้งเตือน: เฉพาะวิกฤต ครั้งเดียวต่อปัญหา ---------- */
let alerted = {};
try {
  alerted = JSON.parse(getMeta('inventory_alerted') || '{}');
} catch {}

const describe = (f) => {
  const what = f.exploited.length ? `ถูกโจมตีจริงแล้ว ${f.exploited.slice(0, 3).join(', ')}` : f.top.filter((t) => t.sev === 'critical').slice(0, 3).map((t) => `${t.id} (${SEV_TH[t.sev]})`).join(', ');
  return `• ${f.name} ${f.version} — ${what}${f.fix ? ` → อัปเดตเป็น ${f.fix}${f.kind === 'windows' || f.kind === 'netfx' ? '' : ' ขึ้นไป'}` : ''}${f.paths?.[0] ? `\n  ${f.paths[0]}` : ''}`;
};

function checkAgent(a) {
  const all = evaluate(a.software);
  // Node.js หลายรุ่นในเครื่อง (nvm): แจ้งเฉพาะตัวที่ทำงานอยู่ ถ้าไม่มีตัวไหนทำงานเลยจึงแจ้งทุกตัว
  const anyRunning = all.some((f) => f.kind === 'node' && f.running);
  const bad = all.filter((f) => f.state === 'critical' && (f.kind !== 'node' || f.running || !anyRunning));
  const keyOf = (f) => `${f.kind}|${f.name}|${f.version}|${(f.exploited.length ? f.exploited : f.top.filter((t) => t.sev === 'critical').map((t) => t.id)).slice().sort().join()}`;
  const old = Array.isArray(alerted[a.name]) ? alerted[a.name] : [];
  const fresh = bad.filter((f) => !old.includes(keyOf(f)));
  const unknown = all.filter((f) => f.state === 'unknown').map((f) => `${f.kind}|`);
  const next = [...new Set([...bad.map(keyOf), ...old.filter((k) => unknown.some((u) => k.startsWith(u)))])];
  if (next.join('\n') !== old.join('\n')) alerted[a.name] = next;
  if (!fresh.length) return;
  record({
    ip: '-',
    source: `agent:${a.name}`,
    action: 'logged',
    type: 'vulnerable_software',
    severity: 'critical',
    score: 0, // ไม่ใช่การโจมตี — ไม่คิดเป็นคะแนนความเสี่ยงของ IP ใด
    rules: [{ rule: 'software-cve', type: 'vulnerable_software', severity: 'critical', target: 'host' }],
    evidence: `ซอฟต์แวร์บน server มีช่องโหว่ร้ายแรง: ${fresh.map((f) => `${f.name} ${f.version}`).join(', ')}\n${fresh.map(describe).join('\n')}`,
  });
}

const enabled = () => config.inventory?.enabled !== false;

function needs() {
  const list = listAgents().map((a) => a.software).filter((s) => s && !s.off);
  return {
    node: true, // Sentinel เองก็ทำงานบน Node.js
    dotnet: new Set(list.flatMap((s) => (s.dotnet || []).map((d) => parts(d.version).slice(0, 2).join('.')))),
    windows: list.some((s) => s.os),
  };
}

let timer = null;
/** เรียกหลัง agent ส่งรุ่นซอฟต์แวร์มา และเป็นรอบ — โหลดข้อมูลแพตช์ถ้าถึงเวลา แล้วตรวจทุกเครื่อง */
export async function checkInventory(force = false) {
  if (!enabled()) return;
  await refreshPatchInfo(needs(), force);
  const before = JSON.stringify(alerted);
  const agents = listAgents();
  for (const name of Object.keys(alerted)) if (!agents.some((a) => a.name === name)) delete alerted[name];
  for (const a of agents) if (a.software) checkAgent(a);
  const after = JSON.stringify(alerted);
  if (after !== before) setMeta('inventory_alerted', after);
}
export function softwareChanged() {
  clearTimeout(timer);
  timer = setTimeout(() => checkInventory().catch((err) => console.warn(`[inventory] ${err.message}`)), 1500); // หลายเครื่องส่งมาพร้อมกัน -> ตรวจครั้งเดียว
  timer.unref();
}

export function startInventory() {
  if (!enabled()) return;
  const run = () => checkInventory().catch((err) => console.warn(`[inventory] ${err.message}`));
  setTimeout(run, 5000).unref();
  setInterval(run, 3600_000).unref();
}
