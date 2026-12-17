// HTTPS สำหรับแดชบอร์ดและตัวรับข้อมูลจาก agent
// ใส่ใบรับรองใน config.tls แล้วทั้งสองพอร์ตจะเป็น HTTPS (TLS 1.2 ขึ้นไป) — ไม่ใส่ = HTTP เหมือนเดิม
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import https from 'node:https';
import { HOME, config } from './config.js';

const resolve = (f) => path.resolve(HOME, f);

export function tlsEnabled() {
  const t = config.tls || {};
  return Boolean(t.pfxFile || (t.certFile && t.keyFile));
}

function tlsOptions() {
  const t = config.tls;
  const opts = { minVersion: 'TLSv1.2' };
  try {
    if (t.pfxFile) {
      opts.pfx = fs.readFileSync(resolve(t.pfxFile));
      if (t.passphrase) opts.passphrase = t.passphrase;
    } else {
      opts.cert = fs.readFileSync(resolve(t.certFile));
      opts.key = fs.readFileSync(resolve(t.keyFile));
      if (t.passphrase) opts.passphrase = t.passphrase;
    }
  } catch (err) {
    throw new Error(`อ่านไฟล์ใบรับรอง HTTPS ไม่ได้ (${err.code === 'ENOENT' ? `ไม่พบไฟล์ ${err.path}` : err.message}) — ตรวจ tls.certFile / tls.keyFile / tls.pfxFile ใน config.json`);
  }
  return opts;
}

// แอป desktop: แดชบอร์ดเปิดในหน้าต่างของแอปเองผ่าน 127.0.0.1 จึงคง HTTP ไว้ (HTTPS ใช้กับ collector ที่ agent ส่งข้ามเครื่องมา)
export const dashboardTls = () => tlsEnabled() && !process.env.SENTINEL_DESKTOP;

/** สร้าง server ของแดชบอร์ด/collector: HTTPS ถ้าตั้ง tls ไว้ ไม่งั้น HTTP */
export function createWebServer(handler, { dashboard = false } = {}) {
  if (!(dashboard ? dashboardTls() : tlsEnabled())) return http.createServer(handler);
  let server;
  try {
    server = https.createServer(tlsOptions(), handler);
  } catch (err) {
    // passphrase ผิด / ไฟล์ไม่ใช่ใบรับรอง
    if (!/ใบรับรอง/.test(err.message)) err.message = `ใบรับรอง HTTPS ใช้ไม่ได้: ${err.message} — ตรวจ tls.passphrase และชนิดไฟล์`;
    throw err;
  }
  // ผู้ใช้เปิด http:// มาที่พอร์ต HTTPS -> ไม่ต้องพิมพ์ error ยาว ๆ ลง console
  server.on('tlsClientError', () => {});
  return server;
}

