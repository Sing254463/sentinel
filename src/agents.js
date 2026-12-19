// ทะเบียน agent (server ที่ส่ง log กลับมา) — ใช้แสดงสถานะในแดชบอร์ด และแจ้งเตือนเมื่อขาดการติดต่อ
import { bus } from './bus.js';
import { config } from './config.js';
import { getMeta, setMeta } from './db.js';
import { record } from './pipeline.js';
import { alertNotice } from './alerts.js';

const OFFLINE_AFTER = 3 * 60_000; // ไม่มี heartbeat เกิน 3 นาที = ขาดการติดต่อ
const TICK = 30_000;
const agents = new Map(); // name -> info
const time = (ts) => new Date(ts).toLocaleString('th-TH', { hour12: false });

try {
  for (const a of JSON.parse(getMeta('agents') || '[]')) {
    // อัปเดตมาจากรุ่นก่อน v0.8.0: เครื่องที่เงียบมาเกินวันหนึ่งแล้วถือว่ารู้อยู่แล้ว ไม่แจ้งพร้อมกันทั้งรายการตอนเปิดครั้งแรก
    const known = a.silent === undefined && Date.now() - a.lastSeen > 24 * 3600_000;
    agents.set(a.name, { ...a, online: false, running: a.running ?? a.fim != null, silent: a.silent ?? (known ? a.lastSeen : 0) });
  }
} catch {}

let saveTimer = null;
function write() {
  clearTimeout(saveTimer);
  saveTimer = null;
  setMeta('agents', JSON.stringify([...agents.values()].map(({ online, ...a }) => a)));
}
function save() {
  saveTimer ??= setTimeout(write, 2000);
}

const nameOf = (agent, remoteIp, customer) => {
  const base = String(agent?.name || remoteIp || 'unknown').replace(/\//g, '-').slice(0, 60);
  return customer ? `${customer}/${base}` : base;
};

/**
 * บันทึกว่า agent ติดต่อมา
 * customer มาจาก API key (ไม่ใช่จากที่ agent บอกเอง) — ชื่อที่แสดงจึงเป็น "ลูกค้า/ชื่อเครื่อง"
 * ทำให้เครื่องชื่อซ้ำกันของคนละลูกค้าไม่ปนกัน และลูกค้ารายหนึ่งปลอมเป็นเครื่องของอีกรายไม่ได้
 */
export function touchAgent(agent, remoteIp, { lines = 0, status, customer = '', software } = {}) {
  const name = nameOf(agent, remoteIp, customer);
  const now = Date.now();
  const prev = agents.get(name);
  // agent ที่ทำงานอยู่จริงบอกสถานะ fim มาด้วยเสมอ (รุ่น 1.2+) หรืออ่าน log อยู่ — คำสั่ง -Test / -Install ไม่ส่งสองอย่างนี้
  // ทดสอบการเชื่อมต่อครั้งเดียวแล้วไม่ติดตั้ง จึงไม่ถูกแจ้งว่า "เงียบ"
  const running = agent?.fim != null || Boolean(status?.file) || lines > 0;
  const info = {
    name,
    customer: customer || '',
    host: String(agent?.host || '').slice(0, 80),
    version: String(agent?.version || '').slice(0, 20),
    // ความสามารถของ agent รุ่น 1.2+ : เฝ้าไฟล์บนเว็บ (FIM) และ Windows Event Log · รุ่น 1.7+ : สัญญาณเรียกค่าไถ่
    fim: agent?.fim != null ? String(agent.fim).slice(0, 300) : prev?.fim,
    fimFiles: agent?.fimFiles != null ? Number(agent.fimFiles) || 0 : prev?.fimFiles,
    eventLog: agent?.eventLog != null ? Boolean(agent.eventLog) : prev?.eventLog,
    ransom: agent?.ransom != null ? Boolean(agent.ransom) : prev?.ransom,
    software: software || prev?.software, // รุ่น Node.js / .NET / Windows (agent 1.6+) — คัดแล้วใน inventory.cleanSoftware
    ip: remoteIp,
    firstSeen: prev?.firstSeen || now,
    lastSeen: now,
    linesTotal: (prev?.linesTotal || 0) + lines,
    status: status ? { file: String(status.file || '').slice(0, 300), backlogBytes: Number(status.backlogBytes) || 0, logDir: String(status.logDir || '').slice(0, 300) } : prev?.status,
    online: true,
    running: running || Boolean(prev?.running),
    silent: 0,
    removed: running ? 0 : prev?.removed || 0,
  };
  agents.set(name, info);
  if (!prev || !prev.online) bus.emit('agent', { kind: prev ? 'back' : 'new', agent: info });
  if (prev?.silent && running) agentBack(info, prev.lastSeen);
  save();
  return info;
}

export function listAgents() {
  return [...agents.values()].sort((a, b) => b.lastSeen - a.lastSeen);
}

export function removeAgent(name) {
  const ok = agents.delete(name);
  save();
  return ok;
}

/* ---------- แจ้งเตือนเมื่อ agent เงียบ / ถูกถอน ----------
   ผู้โจมตีที่ยึดเครื่องได้มักปิดตัวเฝ้าระวังก่อนลงมือ — ความเงียบจึงเป็นสัญญาณที่ต้องบอกคน ไม่ใช่แค่จุดสีเทาบนแดชบอร์ด */
const hostEvent = (a, type, severity, evidence) => record({ ip: '-', source: `agent:${a.name}`, type, severity, score: 0, action: 'logged', evidence });

const ago = (ms) => {
  const m = Math.max(1, Math.round(ms / 60_000));
  return m < 120 ? `${m} นาที` : m < 48 * 60 ? `${Math.round(m / 60)} ชั่วโมง` : `${Math.round(m / 1440)} วัน`;
};

function agentBack(a, since) {
  const e = hostEvent(a, 'agent_back', 'low', `${a.host || a.name} กลับมาส่งข้อมูลแล้ว หลังเงียบไป ${ago(a.lastSeen - since)} (ตั้งแต่ ${time(since)})`);
  // ระดับต่ำไม่ถึงเกณฑ์แจ้งเตือนปกติ แต่คนที่ได้รับแจ้งว่า "เงียบ" ต้องได้รู้ว่ากลับมาแล้วด้วย
  alertNotice(`✅ Sentinel: ${e.evidence}${a.customer ? `\nลูกค้า: ${a.customer}` : ''}\nระหว่างที่เงียบไม่มีการเฝ้าไฟล์และ Event Log แบบทันที — ตรวจประวัติของเครื่องนี้ช่วงนั้นด้วย`, { kind: 'agent', event: e }, 'high', a.customer);
}

/** agent แจ้งว่ากำลังถูกถอนการติดตั้ง (agent 1.7+) */
export function agentBye(agent, remoteIp, { customer = '', by = '' } = {}) {
  const name = nameOf(agent, remoteIp, customer);
  const a = agents.get(name);
  if (!a) return false; // ไม่เคยรู้จักเครื่องนี้
  Object.assign(a, { online: false, running: false, silent: 0, removed: Date.now() });
  write();
  const who = String(by || '').replace(/[\r\n]+/g, ' ').slice(0, 100);
  hostEvent(a, 'agent_removed', 'high', `agent บน ${a.host || name} ถูกถอนการติดตั้ง${who ? ` โดย ${who}` : ''} — เครื่องนี้ไม่ถูกเฝ้าแล้ว\nIP ที่ส่งมา: ${remoteIp}`);
  bus.emit('agent', { kind: 'removed', agent: a });
  return true;
}

// นับเวลาเงียบเฉพาะช่วงที่ Sentinel รอรับอยู่จริง — Sentinel ปิดไป, ปิดรับข้อมูล หรือเครื่อง sleep ไม่ใช่ความผิดของ agent
let listening = false;
let watchFrom = Date.now();
let lastTick = Date.now();
export function setListening(on) {
  if (on && !listening) watchFrom = Date.now();
  listening = on;
}

setInterval(() => {
  const now = Date.now();
  if (now - lastTick > TICK * 3) watchFrom = now; // ตื่นจาก sleep -> ให้เวลา agent ติดต่อกลับมาก่อน
  lastTick = now;
  for (const a of agents.values()) {
    if (a.online && now - a.lastSeen > OFFLINE_AFTER) {
      a.online = false;
      bus.emit('agent', { kind: 'offline', agent: a });
    }
  }
  const min = Number(config.alerts.agentSilentMin);
  if (!listening || !(min > 0)) return;
  const quiet = [...agents.values()].filter((a) => a.running && !a.silent && now - Math.max(a.lastSeen, watchFrom) > min * 60_000);
  for (const a of quiet) a.silent = now;
  if (!quiet.length) return;
  write(); // จำก่อนส่ง — เปิดโปรแกรมใหม่แล้วไม่แจ้งซ้ำ
  for (const a of quiet) {
    // หลายเครื่องเงียบในเวลาไล่เลี่ยกัน มักเป็นเครือข่าย ไม่ใช่ทุกเครื่องถูกปิดพร้อมกัน
    const same = quiet.filter((b) => b !== a && Math.abs(b.lastSeen - a.lastSeen) < 3 * 60_000);
    const own = same.filter((b) => b.customer === a.customer).length;
    hostEvent(
      a,
      'agent_silent',
      'high',
      [
        `${a.host || a.name} ไม่ส่งข้อมูลมา ${ago(now - a.lastSeen)} (ล่าสุด ${time(a.lastSeen)})`,
        'ระหว่างนี้ Sentinel มองไม่เห็นการโจมตีบนเครื่องนี้ — ตรวจว่าเครื่องเปิดอยู่และ agent ยังทำงาน ถ้าไม่มีใครปิดเครื่องหรือเน็ตไม่ได้ล่ม ให้สงสัยว่ามีคนปิด agent',
        own ? `เครื่องอื่นของลูกค้ารายเดียวกันเงียบพร้อมกัน ${own} เครื่อง — อาจเป็นเครือข่ายของลูกค้า` : '',
        same.length > own ? 'เครื่องของลูกค้ารายอื่นก็เงียบพร้อมกัน — ตรวจเครือข่ายของเครื่อง Sentinel ก่อน' : '',
      ]
        .filter(Boolean)
        .join('\n'),
    );
  }
}, TICK).unref();
