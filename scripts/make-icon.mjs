/**
 * สร้างไอคอนของแอปโดยไม่พึ่ง library ภายนอก
 *   build/icon.ico      ไอคอน exe (16/32/48/256 ห่อ PNG ไว้ใน ICO)
 *   build/icon.png      256×256
 *   desktop/icon.png    ไอคอนหน้าต่าง
 *   desktop/tray.png    ไอคอน system tray (32×32 พื้นใส)
 *   desktop/tray-alert.png  ไอคอน tray ตอนมีเหตุการณ์ที่ยังไม่ได้ดู
 *
 * รัน: node scripts/make-icon.mjs
 */
import { deflateSync } from 'node:zlib';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

const BG = [0x1a, 0x1a, 0x19];
const RED = [0xd0, 0x3b, 0x3b];
const WHITE = [0xff, 0xff, 0xff];
const AMBER = [0xfa, 0xb2, 0x19];

/* ---------- รูปทรง (พิกัด 0..1) ---------- */
function quad(p0, p1, p2, n = 24) {
  const out = [];
  for (let i = 0; i <= n; i++) {
    const t = i / n;
    const a = (1 - t) * (1 - t);
    const b = 2 * (1 - t) * t;
    const c = t * t;
    out.push([a * p0[0] + b * p1[0] + c * p2[0], a * p0[1] + b * p1[1] + c * p2[1]]);
  }
  return out;
}

function shield(scale = 1, cx = 0.5, cy = 0.5) {
  const pts = [[0.5, 0.08], [0.85, 0.2], [0.85, 0.46], ...quad([0.85, 0.46], [0.84, 0.78], [0.5, 0.93]).slice(1), ...quad([0.5, 0.93], [0.16, 0.78], [0.15, 0.46]).slice(1), [0.15, 0.2]];
  return pts.map(([x, y]) => [cx + (x - 0.5) * scale, cy + (y - 0.5) * scale]);
}

function inPoly(x, y, poly) {
  let inside = false;
  for (let i = 0, j = poly.length - 1; i < poly.length; j = i++) {
    const [xi, yi] = poly[i];
    const [xj, yj] = poly[j];
    if (yi > y !== yj > y && x < ((xj - xi) * (y - yi)) / (yj - yi) + xi) inside = !inside;
  }
  return inside;
}

function roundedRect(x, y, r) {
  const dx = Math.max(Math.abs(x - 0.5) - (0.5 - r), 0);
  const dy = Math.max(Math.abs(y - 0.5) - (0.5 - r), 0);
  return Math.hypot(dx, dy) <= r;
}

/* ---------- วาดด้วย supersampling 4×4 ---------- */
function render(size, { background, dot }) {
  const px = Buffer.alloc(size * size * 4);
  const outer = shield(background ? 0.78 : 1.0);
  const SS = 4;
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const acc = [0, 0, 0, 0];
      for (let sy = 0; sy < SS; sy++) {
        for (let sx = 0; sx < SS; sx++) {
          const u = (x + (sx + 0.5) / SS) / size;
          const v = (y + (sy + 0.5) / SS) / size;
          let col = null;
          if (background && roundedRect(u, v, 0.2)) col = BG;
          if (inPoly(u, v, outer)) {
            col = RED;
            // "ดวงตา" สีขาวกลางโล่: วงแหวน + จุดกลาง
            const cy = background ? 0.49 : 0.48;
            const d = Math.hypot(u - 0.5, v - cy) / (background ? 0.78 : 1);
            if ((d > 0.13 && d < 0.2) || d < 0.065) col = WHITE;
          }
          if (dot && Math.hypot(u - 0.8, v - 0.2) < 0.2) col = Math.hypot(u - 0.8, v - 0.2) < 0.16 ? AMBER : null;
          if (col) {
            acc[0] += col[0];
            acc[1] += col[1];
            acc[2] += col[2];
            acc[3] += 255;
          }
        }
      }
      const n = SS * SS;
      const a = acc[3] / n;
      const i = (y * size + x) * 4;
      if (a > 0) {
        // premultiplied -> straight alpha
        px[i] = Math.round(acc[0] / (acc[3] / 255));
        px[i + 1] = Math.round(acc[1] / (acc[3] / 255));
        px[i + 2] = Math.round(acc[2] / (acc[3] / 255));
      }
      px[i + 3] = Math.round(a);
    }
  }
  return px;
}

/* ---------- PNG encoder ---------- */
const CRC = new Int32Array(256).map((_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c;
});
function crc32(buf) {
  let c = -1;
  for (const b of buf) c = CRC[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ -1) >>> 0;
}
function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const td = Buffer.concat([Buffer.from(type), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(td));
  return Buffer.concat([len, td, crc]);
}
function png(size, rgba) {
  const raw = Buffer.alloc(size * (size * 4 + 1));
  for (let y = 0; y < size; y++) rgba.copy(raw, y * (size * 4 + 1) + 1, y * size * 4, (y + 1) * size * 4);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', ihdr), chunk('IDAT', deflateSync(raw, { level: 9 })), chunk('IEND', Buffer.alloc(0))]);
}

function ico(images) {
  const head = Buffer.alloc(6 + images.length * 16);
  head.writeUInt16LE(0, 0);
  head.writeUInt16LE(1, 2);
  head.writeUInt16LE(images.length, 4);
  let offset = head.length;
  images.forEach(({ size, data }, i) => {
    const e = 6 + i * 16;
    head[e] = size >= 256 ? 0 : size;
    head[e + 1] = size >= 256 ? 0 : size;
    head.writeUInt16LE(1, e + 4);
    head.writeUInt16LE(32, e + 6);
    head.writeUInt32LE(data.length, e + 8);
    head.writeUInt32LE(offset, e + 12);
    offset += data.length;
  });
  return Buffer.concat([head, ...images.map((i) => i.data)]);
}

function out(rel, data) {
  const file = resolve(ROOT, rel);
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, data);
  console.log('  ✔', rel);
}

const appIcon = (s) => png(s, render(s, { background: true }));
out('build/icon.png', appIcon(256));
out('build/icon.ico', ico([16, 32, 48, 256].map((size) => ({ size, data: appIcon(size) }))));
out('desktop/icon.png', appIcon(256));
out('desktop/tray.png', png(32, render(32, { background: false })));
out('desktop/tray-alert.png', png(32, render(32, { background: false, dot: true })));
