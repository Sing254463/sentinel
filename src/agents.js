// ทะเบียน agent (server ที่ส่ง log กลับมา) — ใช้แสดงสถานะในแดชบอร์ด และแจ้งเตือนเมื่อขาดการติดต่อ
import { bus } from './bus.js';
import { getMeta, setMeta } from './db.js';

const OFFLINE_AFTER = 3 * 60_000; // ไม่มี heartbeat เกิน 3 นาที = ขาดการติดต่อ
const agents = new Map(); // name -> info

try {
  for (const a of JSON.parse(getMeta('agents') || '[]')) agents.set(a.name, { ...a, online: false });
} catch {}

let saveTimer = null;
function save() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    setMeta('agents', JSON.stringify([...agents.values()].map(({ online, ...a }) => a)));
  }, 2000);
}

/**
 * บันทึกว่า agent ติดต่อมา
 * customer มาจาก API key (ไม่ใช่จากที่ agent บอกเอง) — ชื่อที่แสดงจึงเป็น "ลูกค้า/ชื่อเครื่อง"
 * ทำให้เครื่องชื่อซ้ำกันของคนละลูกค้าไม่ปนกัน และลูกค้ารายหนึ่งปลอมเป็นเครื่องของอีกรายไม่ได้
 */
export function touchAgent(agent, remoteIp, { lines = 0, status, customer = '', software } = {}) {
  const base = String(agent?.name || remoteIp || 'unknown').replace(/\//g, '-').slice(0, 60);
  const name = customer ? `${customer}/${base}` : base;
  const now = Date.now();
  const prev = agents.get(name);
  const info = {
    name,
    customer: customer || '',
    host: String(agent?.host || '').slice(0, 80),
    version: String(agent?.version || '').slice(0, 20),
    // ความสามารถของ agent รุ่น 1.2+ : เฝ้าไฟล์บนเว็บ (FIM) และ Windows Event Log
    fim: agent?.fim != null ? String(agent.fim).slice(0, 300) : prev?.fim,
    fimFiles: agent?.fimFiles != null ? Number(agent.fimFiles) || 0 : prev?.fimFiles,
    eventLog: agent?.eventLog != null ? Boolean(agent.eventLog) : prev?.eventLog,
    software: software || prev?.software, // รุ่น Node.js / .NET / Windows (agent 1.6+) — คัดแล้วใน inventory.cleanSoftware
    ip: remoteIp,
    firstSeen: prev?.firstSeen || now,
    lastSeen: now,
    linesTotal: (prev?.linesTotal || 0) + lines,
    status: status ? { file: String(status.file || '').slice(0, 300), backlogBytes: Number(status.backlogBytes) || 0, logDir: String(status.logDir || '').slice(0, 300) } : prev?.status,
    online: true,
  };
  agents.set(name, info);
  if (!prev || !prev.online) bus.emit('agent', { kind: prev ? 'back' : 'new', agent: info });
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

setInterval(() => {
  const now = Date.now();
  for (const a of agents.values()) {
    if (a.online && now - a.lastSeen > OFFLINE_AFTER) {
      a.online = false;
      bus.emit('agent', { kind: 'offline', agent: a });
    }
  }
}, 30_000).unref();
