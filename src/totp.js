// รหัส 6 หลักจากแอป Authenticator (TOTP, RFC 6238) — ใช้กับ Microsoft/Google Authenticator และแอปอื่นที่สแกน QR ได้
import crypto from 'node:crypto';

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const STEP = 30;

export function base32(buf) {
  let bits = 0;
  let n = 0;
  let out = '';
  for (const b of buf) {
    n = ((n << 8) | b) & 0xffff;
    bits += 8;
    while (bits >= 5) out += B32[(n >>> (bits -= 5)) & 31];
  }
  return bits ? out + B32[(n << (5 - bits)) & 31] : out;
}

function unbase32(s) {
  let bits = 0;
  let n = 0;
  const out = [];
  for (const c of String(s).toUpperCase().replace(/[^A-Z2-7]/g, '')) {
    n = ((n << 5) | B32.indexOf(c)) & 0xffff;
    bits += 5;
    if (bits >= 8) out.push((n >>> (bits -= 8)) & 255);
  }
  return Buffer.from(out);
}

export const newSecret = () => base32(crypto.randomBytes(20));

export function codeAt(secret, step) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const h = crypto.createHmac('sha1', unbase32(secret)).update(msg).digest();
  const o = h[19] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}

/**
 * ตรวจรหัส — ยอมให้นาฬิกาคลาดได้ 30 วินาที
 * @param {number} last ช่วงเวลาของรหัสที่ใช้ไปล่าสุด: รหัสเดิมใช้ซ้ำไม่ได้ (มีคนแอบเห็นรหัสแล้วรีบใช้ตาม)
 * @returns ช่วงเวลาของรหัส หรือ 0 = ไม่ถูกต้อง
 */
export function verifyCode(secret, code, last = 0, now = Date.now()) {
  const c = String(code || '').replace(/\s/g, '');
  if (!/^\d{6}$/.test(c)) return 0;
  const cur = Math.floor(now / 1000 / STEP);
  for (const s of [cur, cur - 1, cur + 1]) {
    if (s > last && crypto.timingSafeEqual(Buffer.from(codeAt(secret, s)), Buffer.from(c))) return s;
  }
  return 0;
}

export const otpauth = (username, secret, issuer = 'Sentinel') => `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(username)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}`;

/* ---------- รหัสสำรอง (ใช้ตอนโทรศัพท์หาย ใช้ได้ครั้งเดียวต่อรหัส) ---------- */
export const newRecoveryCodes = (n = 10) =>
  Array.from({ length: n }, () => {
    const s = base32(crypto.randomBytes(7)).slice(0, 10);
    return `${s.slice(0, 5)}-${s.slice(5)}`;
  });
// สุ่ม 50 บิต เดาไม่ได้ -> ใช้ sha256 ธรรมดาได้ (ไม่ใช่รหัสผ่านที่คนตั้งเอง)
export const hashRecovery = (code) => crypto.createHash('sha256').update(String(code).toUpperCase().replace(/[^A-Z2-7]/g, '')).digest('hex');
