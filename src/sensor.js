// ตัวดักจับ: reverse proxy ที่วางไว้หน้าเว็บแอป ตรวจทุกคำขอก่อนส่งต่อ
import http from 'node:http';
import https from 'node:https';
import { config } from './config.js';
import { runtime } from './bus.js';
import * as store from './db.js';
import { inspect, SEV_RANK } from './detector.js';
import { checkFlood, checkResponse } from './behavior.js';
import { matchTrap, describeAttempt } from './honeypot.js';
import { record, pickHeaders } from './pipeline.js';

const LOOPBACK = new Set(['127.0.0.1', '::1']);

function cleanIp(ip) {
  return String(ip || '').replace(/^::ffff:/, '');
}

export function clientIp(req) {
  const remote = cleanIp(req.socket.remoteAddress);
  const sim = req.headers['x-sentinel-sim-ip'];
  if (sim && config.simulation.allowSpoofedIpFromLoopback && LOOPBACK.has(remote)) return String(sim).trim();
  if (config.sensor.trustProxy) {
    const xff = req.headers['x-forwarded-for'];
    if (xff) return cleanIp(String(xff).split(',')[0].trim());
  }
  return remote;
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) {
        reject(Object.assign(new Error('body too large'), { code: 413 }));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

const BLOCK_PAGE = (id) => `<!doctype html><html lang="th"><head><meta charset="utf-8"><title>403 ถูกปฏิเสธ</title></head>
<body style="font-family:system-ui,sans-serif;max-width:520px;margin:12vh auto;padding:0 16px;color:#222">
<h1 style="font-size:22px">คำขอนี้ถูกปฏิเสธ</h1>
<p>ระบบรักษาความปลอดภัยตรวจพบรูปแบบที่อาจเป็นอันตรายในคำขอของคุณ</p>
<p style="color:#666;font-size:13px">หากคุณคิดว่านี่เป็นความผิดพลาด โปรดแจ้งผู้ดูแลระบบพร้อมรหัสอ้างอิง: <code>${id ?? '-'}</code></p></body></html>`;

function send(res, status, type, body, extra = {}) {
  if (res.headersSent) return;
  res.writeHead(status, { 'content-type': `${type}; charset=utf-8`, 'cache-control': 'no-store', ...extra });
  res.end(body);
}

// ค่าของตัวดักจับแต่ละตัว: ตัวหลักใช้ config.sensor, ตัวที่เปิดตอน "เฝ้าขณะใช้งาน" ส่งค่าของตัวเองมา
const opt = (o, k) => o[k] ?? config.sensor[k];

function proxy(req, res, body, ip, o) {
  return new Promise((resolve) => {
    const target = new URL(opt(o, 'upstream'));
    const lib = target.protocol === 'https:' ? https : http;
    const headers = { ...req.headers };
    delete headers['x-sentinel-sim-ip'];
    delete headers['transfer-encoding'];
    const remote = cleanIp(req.socket.remoteAddress);
    headers['x-forwarded-for'] = headers['x-forwarded-for'] ? `${headers['x-forwarded-for']}, ${remote}` : remote;
    headers['x-real-ip'] = ip;
    headers['x-forwarded-proto'] ??= 'http';
    if (req.headers.host) headers['x-forwarded-host'] ??= req.headers.host;
    if (!config.sensor.preserveHost) headers.host = target.host;
    headers['content-length'] = String(body.length);
    if (!body.length && (req.method === 'GET' || req.method === 'HEAD')) delete headers['content-length'];

    const basePath = target.pathname.replace(/\/$/, '');
    let settled = false;
    const done = (status) => {
      if (!settled) {
        settled = true;
        resolve(status);
      }
    };

    const up = lib.request(
      {
        protocol: target.protocol,
        hostname: target.hostname,
        port: target.port,
        method: req.method,
        path: basePath + req.url,
        headers,
        timeout: config.sensor.upstreamTimeoutMs,
      },
      (upRes) => {
        let raw = upRes.rawHeaders;
        // redirect ไปที่ URL จริงของเว็บ -> เปลี่ยนให้กลับมาผ่านตัวดักจับ (ไม่หลุดออกไปตอนกำลังเฝ้า)
        if (o.publicOrigin && upRes.headers.location) {
          raw = raw.slice();
          for (let i = 0; i < raw.length; i += 2) {
            if (raw[i].toLowerCase() === 'location' && raw[i + 1].startsWith(target.origin)) raw[i + 1] = o.publicOrigin + raw[i + 1].slice(target.origin.length);
          }
        }
        try {
          o.onResponse?.({ method: req.method, url: req.url, status: upRes.statusCode, headers: upRes.headers });
        } catch (err) {
          console.error('[sensor] onResponse:', err);
        }
        res.writeHead(upRes.statusCode, raw);
        upRes.pipe(res);
        upRes.on('end', () => done(upRes.statusCode));
        upRes.on('error', () => done(upRes.statusCode));
      },
    );
    up.on('timeout', () => up.destroy(new Error('upstream timeout')));
    up.on('error', (err) => {
      send(res, 502, 'text/plain', `502 Bad Gateway (Sentinel: ติดต่อแอปปลายทางไม่ได้ — ${err.message})`);
      done(502);
    });
    up.end(body);
  });
}

async function handle(req, res, o) {
  const now = Date.now();
  const ip = clientIp(req);
  store.bumpTraffic(now);

  if (store.isBlocked(ip)) {
    runtime.blockedRequests++;
    return send(res, 403, 'text/html', BLOCK_PAGE('blocked-ip'));
  }

  let body;
  try {
    body = await readBody(req, config.sensor.maxBodyBytes);
  } catch (err) {
    return send(res, err.code === 413 ? 413 : 400, 'text/plain', err.code === 413 ? '413 Payload Too Large' : '400 Bad Request');
  }

  const url = new URL(req.url, 'http://sentinel.local');
  const info = {
    ip,
    method: req.method,
    host: req.headers.host,
    path: url.pathname,
    query: url.search.slice(1),
    ua: req.headers['user-agent'] || '',
    headers: pickHeaders(req.headers),
    source: o.source || 'sensor',
  };
  const bodyText = body.length ? body.subarray(0, config.sensor.inspectBodyBytes).toString('utf8') : '';

  // 1) พฤติกรรมยิงถี่
  const fl = o.flood === false ? null : checkFlood(ip, now);
  if (fl) record({ ...info, ...fl, action: 'logged' });
  if (store.isBlocked(ip)) {
    runtime.blockedRequests++;
    return send(res, 403, 'text/html', BLOCK_PAGE('blocked-ip'));
  }

  // 2) กับดัก
  const trap = o.honeypot === false ? null : matchTrap(url.pathname);
  if (trap) {
    const r = trap.respond({ method: req.method, body: bodyText });
    const also = inspect({ path: info.path, query: info.query, body: bodyText, headers: req.headers });
    record({
      ...info,
      type: 'honeypot',
      severity: 'critical',
      score: 60 + (also?.score || 0),
      rules: [{ rule: 'honeypot', type: 'honeypot', severity: 'critical', target: 'path' }, ...(also?.rules || [])],
      evidence: `เข้าถึงกับดัก: ${trap.label}${describeAttempt(bodyText)}${also ? '\n' + also.evidence : ''}`,
      body: bodyText,
      action: 'honeypot',
      status: r.status,
    });
    return send(res, r.status, r.type, r.body, { server: 'Apache/2.4.41 (Ubuntu)' });
  }

  // 3) ตรวจรูปแบบการโจมตี
  const found = inspect({ path: info.path, query: info.query, body: bodyText, rawBody: body, headers: req.headers });
  if (found && opt(o, 'mode') === 'block' && SEV_RANK[found.severity] >= SEV_RANK[config.sensor.blockSeverity]) {
    const ev = record({ ...info, ...found, body: bodyText, action: 'blocked', status: 403 });
    return send(res, 403, 'text/html', BLOCK_PAGE(ev.id));
  }

  // 4) ส่งต่อไปยังแอปจริง
  let status;
  if (opt(o, 'upstream')) {
    status = await proxy(req, res, body, ip, o);
  } else {
    status = url.pathname === '/' ? 200 : 404;
    send(res, status, 'text/plain', status === 200 ? 'Sentinel sensor is running.' : 'Not Found');
  }

  if (found) record({ ...info, ...found, body: bodyText, action: 'logged', status });
  for (const b of checkResponse({ ip, method: req.method, path: info.path, status }, Date.now())) {
    record({ ...info, ...b, action: 'logged', status });
  }
}

export function startSensor(o = {}) {
  const server = http.createServer((req, res) => {
    handle(req, res, o).catch((err) => {
      console.error('[sensor] error:', err);
      send(res, 500, 'text/plain', '500 Internal Error');
    });
  });
  server.on('clientError', (err, socket) => socket.destroy());
  server.listen(o.port ?? config.sensor.port, o.host ?? config.sensor.host);
  return server;
}
