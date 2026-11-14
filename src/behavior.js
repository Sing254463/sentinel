// ตรวจพฤติกรรมตามเวลา: ยิงถี่ (flood), เดารหัสผ่าน (brute force), ไล่หา URL (404 จำนวนมาก)
import { config } from './config.js';

class SlidingWindow {
  constructor() {
    this.map = new Map();
  }
  hit(key, now, windowMs) {
    let arr = this.map.get(key);
    if (!arr) this.map.set(key, (arr = []));
    arr.push(now);
    while (arr.length && arr[0] < now - windowMs) arr.shift();
    return arr.length;
  }
  sweep(now, windowMs) {
    for (const [k, arr] of this.map) if (!arr.length || arr[arr.length - 1] < now - windowMs) this.map.delete(k);
  }
}

const flood = new SlidingWindow();
const auth = new SlidingWindow();
const notFound = new SlidingWindow();

setInterval(() => {
  const now = Date.now();
  const d = config.detection;
  flood.sweep(now, d.floodWindowSec * 1000);
  auth.sweep(now, d.bruteForceWindowSec * 1000);
  notFound.sweep(now, d.notFoundWindowSec * 1000);
}, 60_000).unref();

const AUTH_PATH = /\/(?:login|signin|sign-in|auth|session|token|wp-login\.php|admin\/login|api\/login|api\/auth)/i;

/** เรียกทุกคำขอ ก่อนส่งต่อ คืนค่าเหตุการณ์ถ้าเกินเกณฑ์ */
export function checkFlood(ip, now = Date.now()) {
  const d = config.detection;
  const n = flood.hit(ip, now, d.floodWindowSec * 1000);
  if (n >= d.floodThreshold && n % d.floodThreshold === 0) {
    return {
      type: 'flood',
      severity: n >= d.floodThreshold * 3 ? 'critical' : 'high',
      rules: [{ rule: 'rate-flood', type: 'flood', severity: 'high', target: 'rate' }],
      evidence: `${n} คำขอภายใน ${d.floodWindowSec} วินาที (เกณฑ์ ${d.floodThreshold})`,
    };
  }
  return null;
}

/** เรียกหลังได้ status code ของคำตอบ */
export function checkResponse({ ip, method, path, status }, now = Date.now()) {
  const d = config.detection;
  const out = [];
  if ((status === 401 || status === 403) && (AUTH_PATH.test(path || '') || method === 'POST')) {
    const n = auth.hit(ip, now, d.bruteForceWindowSec * 1000);
    if (n >= d.bruteForceThreshold && n % d.bruteForceThreshold === 0) {
      out.push({
        type: 'brute_force',
        severity: n >= d.bruteForceThreshold * 3 ? 'critical' : 'high',
        rules: [{ rule: 'rate-auth-fail', type: 'brute_force', severity: 'high', target: 'rate' }],
        evidence: `ล็อกอินไม่สำเร็จ ${n} ครั้งภายใน ${d.bruteForceWindowSec / 60} นาที (เกณฑ์ ${d.bruteForceThreshold})`,
      });
    }
  }
  if (status === 404) {
    const n = notFound.hit(ip, now, d.notFoundWindowSec * 1000);
    if (n >= d.notFoundThreshold && n % d.notFoundThreshold === 0) {
      out.push({
        type: 'recon_scan',
        severity: 'medium',
        rules: [{ rule: 'rate-404', type: 'recon_scan', severity: 'medium', target: 'rate' }],
        evidence: `เจอหน้า 404 จำนวน ${n} ครั้งภายใน ${d.notFoundWindowSec} วินาที (เกณฑ์ ${d.notFoundThreshold})`,
      });
    }
  }
  return out;
}
