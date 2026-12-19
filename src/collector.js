// ตัวรับข้อมูลจาก agent บน server — เปิดพอร์ตแยกจากแดชบอร์ด รับเฉพาะคำขอที่มี API key
// แดชบอร์ดจึงยังผูกกับ 127.0.0.1 ได้ (คนอื่นใน Wi-Fi เดียวกันมองไม่เห็นแดชบอร์ด)
import os from 'node:os';
import { config, updateConfig } from './config.js';
import { createWebServer, tlsEnabled } from './tls.js';
import { resolveKey } from './apikeys.js';
import { bus } from './bus.js';
import { ingestLines } from './logwatch.js';
import { agentBye, setListening, touchAgent } from './agents.js';
import { ingestOne } from './dashboard.js';
import { ingestAgentEvents } from './hostwatch.js';
import { cleanSoftware, softwareChanged } from './inventory.js';

let server = null;
let lastError = '';

function json(res, status, data) {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(data));
}

function readJson(req, limit = 8 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) {
        reject(Object.assign(new Error('body too large'), { status: 413 }));
        req.destroy();
      } else chunks.push(c);
    });
    req.on('end', () => {
      try {
        let s = Buffer.concat(chunks).toString('utf8');
        if (s.charCodeAt(0) === 0xfeff) s = s.slice(1); // BOM จาก PowerShell 5.1
        resolve(s ? JSON.parse(s) : {});
      } catch {
        reject(Object.assign(new Error('invalid JSON'), { status: 400 }));
      }
    });
  });
}

const remoteOf = (req) => String(req.socket.remoteAddress || '').replace(/^::ffff:/, '');

async function route(req, res) {
  const url = new URL(req.url, 'http://collector.local');
  if (url.pathname === '/' && req.method === 'GET') return json(res, 200, { service: 'sentinel-collector', ok: true });

  const ip = remoteOf(req);
  // key กลาง (customer = '') หรือ key ของลูกค้ารายใดรายหนึ่ง — ที่มาของข้อมูลยึดตาม key เสมอ
  const k = resolveKey(req.headers['x-api-key'], ip);
  if (!k) return json(res, 401, { error: 'invalid api key' });
  if (req.method !== 'POST') return json(res, 405, { error: 'POST only' });
  const body = await readJson(req);
  const customer = k.customer;

  if (url.pathname === '/api/agent/heartbeat') {
    const software = cleanSoftware(body.software);
    const a = touchAgent(body.agent, ip, { status: body.status, customer, software });
    if (software) softwareChanged();
    return json(res, 200, { ok: true, name: a.name, customer, serverTime: Date.now() });
  }

  // กำลังถูกถอนการติดตั้ง (agent 1.7+)
  if (url.pathname === '/api/agent/bye') return json(res, 200, { ok: agentBye(body.agent, ip, { customer, by: body.by }) });

  if (url.pathname === '/api/agent/logs') {
    const lines = Array.isArray(body.lines) ? body.lines.slice(0, 5000) : body.lines ? [body.lines] : [];
    const a = touchAgent(body.agent, ip, { status: body.status, customer });
    const parsed = ingestLines(lines, { format: body.format === 'combined' ? 'combined' : 'w3c', fields: body.fields, source: `agent:${a.name}` });
    touchAgent(body.agent, ip, { lines: parsed, status: body.status, customer });
    return json(res, 200, { ok: true, received: lines.length, parsed });
  }

  // เหตุการณ์ระดับเครื่อง: ไฟล์บนเว็บเปลี่ยน (FIM) และ Windows Event Log
  if (url.pathname === '/api/agent/events') {
    const items = Array.isArray(body.events) ? body.events.slice(0, 500) : [];
    const a = touchAgent(body.agent, ip, { status: body.status, customer });
    return json(res, 200, { ok: true, results: ingestAgentEvents(items, a.name) });
  }

  // แอปบน server ส่งเหตุการณ์ตรงมาได้ด้วย (รูปแบบเดียวกับ /api/ingest ของแดชบอร์ด)
  if (url.pathname === '/api/ingest') {
    const items = Array.isArray(body) ? body.slice(0, 500) : [body];
    return json(res, 200, { ok: true, results: items.map((it) => ingestOne(it, req.headers['x-app-name'], customer)) });
  }

  return json(res, 404, { error: 'not found' });
}

export function lanAddresses() {
  const out = [];
  for (const [name, list] of Object.entries(os.networkInterfaces())) {
    for (const a of list || []) {
      if (a.family === 'IPv4' && !a.internal && !a.address.startsWith('169.254.')) out.push({ address: a.address, iface: name });
    }
  }
  return out;
}

export function collectorStatus() {
  return {
    enabled: Boolean(config.collector.enabled),
    listening: Boolean(server?.listening),
    host: config.collector.host,
    port: config.collector.port,
    tls: tlsEnabled(),
    publicUrl: config.collector.publicUrl || '',
    addresses: lanAddresses(),
    error: lastError,
  };
}

export function startCollector() {
  if (server || !config.collector.enabled) return Promise.resolve(collectorStatus());
  return new Promise((resolve) => {
    lastError = '';
    try {
      server = createWebServer((req, res) =>
        route(req, res).catch((err) => {
          if (!res.headersSent) json(res, err.status || 500, { error: err.message });
        }),
      );
    } catch (err) {
      lastError = err.message;
      console.error(`[collector] เปิดไม่สำเร็จ: ${lastError}`);
      server = null;
      return resolve(collectorStatus());
    }
    server.once('error', (err) => {
      lastError = err.code === 'EADDRINUSE' ? `พอร์ต ${config.collector.port} ถูกใช้อยู่` : err.message;
      console.error(`[collector] เปิดไม่สำเร็จ: ${lastError}`);
      server = null;
      resolve(collectorStatus());
    });
    server.listen(config.collector.port, config.collector.host, () => {
      setListening(true);
      console.log(`[collector] รอรับข้อมูลจาก agent ที่พอร์ต ${config.collector.port}`);
      resolve(collectorStatus());
    });
  });
}

export async function setCollectorEnabled(enabled) {
  updateConfig(['collector', 'enabled'], Boolean(enabled));
  if (enabled) await startCollector();
  else if (server) {
    setListening(false);
    await new Promise((r) => server.close(r));
    server = null;
  }
  bus.emit('config', { collector: Boolean(enabled) });
  return collectorStatus();
}
