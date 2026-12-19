// สร้าง QR code (byte mode, error correction L, version 1–9) — ทำเองเพื่อไม่ต้องส่งกุญแจ 2FA ไปให้บริการสร้าง QR ภายนอก
// คืนค่าเป็นแถวของ '0'/'1' ให้หน้าเว็บวาดเป็น SVG

// [จำนวน byte แก้ error ต่อบล็อก, จำนวนบล็อก, byte ข้อมูลต่อบล็อก]
const SPEC = [null, [7, 1, 19], [10, 1, 34], [15, 1, 55], [20, 1, 80], [26, 1, 108], [18, 2, 68], [20, 2, 78], [24, 2, 97], [30, 2, 116]];
const ALIGN = [null, [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46]];

const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
for (let i = 0, x = 1; i < 255; i++) {
  EXP[i] = EXP[i + 255] = x;
  LOG[x] = i;
  x = (x << 1) ^ (x & 128 ? 0x11d : 0);
}
const mul = (a, b) => (a && b ? EXP[LOG[a] + LOG[b]] : 0);

function ecc(data, n) {
  let gen = [1];
  for (let i = 0; i < n; i++) {
    const next = new Array(gen.length + 1).fill(0);
    gen.forEach((g, j) => {
      next[j] ^= g;
      next[j + 1] ^= mul(g, EXP[i]);
    });
    gen = next;
  }
  const rem = new Array(n).fill(0);
  for (const d of data) {
    const f = d ^ rem.shift();
    rem.push(0);
    for (let j = 0; j < n; j++) rem[j] ^= mul(gen[j + 1], f);
  }
  return rem;
}

function codewords(bytes, v) {
  const [ecLen, blocks, per] = SPEC[v];
  const total = blocks * per;
  const bits = [];
  const put = (val, len) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };
  put(4, 4);
  put(bytes.length, 8); // version 1–9 ใช้ความยาว 8 บิต
  for (const b of bytes) put(b, 8);
  put(0, Math.min(4, total * 8 - bits.length));
  while (bits.length % 8) bits.push(0);
  const data = [];
  for (let i = 0; i < bits.length; i += 8) data.push(parseInt(bits.slice(i, i + 8).join(''), 2));
  for (let pad = 0xec; data.length < total; pad ^= 0xec ^ 0x11) data.push(pad);
  const parts = Array.from({ length: blocks }, (_, i) => data.slice(i * per, (i + 1) * per));
  const ec = parts.map((d) => ecc(d, ecLen));
  const out = [];
  for (let i = 0; i < per; i++) for (const d of parts) out.push(d[i]);
  for (let i = 0; i < ecLen; i++) for (const e of ec) out.push(e[i]);
  return out;
}

const bch = (val, poly, len) => {
  let r = val << len;
  const top = poly.toString(2).length;
  while (r.toString(2).length >= top && r) r ^= poly << (r.toString(2).length - top);
  return (val << len) | r;
};

const MASKS = [
  (r, c) => (r + c) % 2 === 0,
  (r) => r % 2 === 0,
  (r, c) => c % 3 === 0,
  (r, c) => (r + c) % 3 === 0,
  (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
  (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
  (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0,
  (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0,
];

function penalty(m) {
  const n = m.length;
  let p = 0;
  let dark = 0;
  const lines = [...m, ...m.map((_, c) => m.map((row) => row[c]))];
  for (const l of lines) {
    const s = l.join('');
    for (const run of s.match(/0{5,}|1{5,}/g) || []) p += run.length - 2;
    for (let i = 0; i + 11 <= n; i++) if (s.startsWith('10111010000', i) || s.startsWith('00001011101', i)) p += 40;
  }
  for (let r = 0; r < n; r++)
    for (let c = 0; c < n; c++) {
      dark += m[r][c];
      if (r && c && m[r][c] === m[r - 1][c] && m[r][c] === m[r][c - 1] && m[r][c] === m[r - 1][c - 1]) p += 3;
    }
  return p + 10 * Math.floor(Math.abs((dark * 100) / (n * n) - 50) / 5);
}

/** @returns {string[]} แถวของ '0'/'1' (1 = ดำ) ไม่รวมขอบขาว */
export function qrRows(text) {
  const bytes = Buffer.from(text, 'utf8');
  const v = SPEC.findIndex((s) => s && s[1] * s[2] >= bytes.length + 2);
  if (v < 1) throw new Error('ข้อความยาวเกินไปสำหรับ QR');
  const n = 17 + 4 * v;
  const base = Array.from({ length: n }, () => new Array(n).fill(0));
  const used = Array.from({ length: n }, () => new Array(n).fill(false));
  const set = (r, c, b) => {
    if (r < 0 || c < 0 || r >= n || c >= n) return;
    base[r][c] = b ? 1 : 0;
    used[r][c] = true;
  };
  for (const [r0, c0] of [[0, 0], [0, n - 7], [n - 7, 0]])
    for (let r = -1; r <= 7; r++)
      for (let c = -1; c <= 7; c++) {
        const ring = Math.max(Math.abs(r - 3), Math.abs(c - 3));
        set(r0 + r, c0 + c, ring !== 2 && ring !== 4);
      }
  for (let i = 8; i < n - 8; i++) {
    set(6, i, i % 2 === 0);
    set(i, 6, i % 2 === 0);
  }
  const al = ALIGN[v];
  for (const r0 of al)
    for (const c0 of al) {
      if (used[r0][c0] && !(r0 === 6 || c0 === 6)) continue;
      if ((r0 === 6 && (c0 === 6 || c0 === n - 7)) || (c0 === 6 && r0 === n - 7)) continue;
      for (let r = -2; r <= 2; r++) for (let c = -2; c <= 2; c++) set(r0 + r, c0 + c, Math.max(Math.abs(r), Math.abs(c)) !== 1);
    }
  // ที่ว่างสำหรับข้อมูลรูปแบบ (เติมค่าจริงหลังเลือก mask)
  const format = (m, bits) => {
    for (let i = 0; i < 15; i++) {
      const b = (bits >>> i) & 1;
      const r = i < 6 ? i : i < 8 ? i + 1 : n - 15 + i;
      const c = i < 8 ? n - 1 - i : i === 8 ? 7 : 14 - i;
      m[r][8] = b;
      m[8][c] = b;
      used[r][8] = used[8][c] = true;
    }
    m[n - 8][8] = 1;
    used[n - 8][8] = true;
  };
  format(base, 0);
  if (v >= 7) {
    const info = bch(v, 0x1f25, 12);
    for (let i = 0; i < 18; i++) {
      const b = (info >>> i) & 1;
      set(Math.floor(i / 3), n - 11 + (i % 3), b);
      set(n - 11 + (i % 3), Math.floor(i / 3), b);
    }
  }
  const bits = codewords(bytes, v).flatMap((b) => Array.from({ length: 8 }, (_, i) => (b >>> (7 - i)) & 1));
  let k = 0;
  const cells = [];
  for (let c = n - 1, up = true; c > 0; c -= 2, up = !up) {
    if (c === 6) c--;
    for (let i = 0; i < n; i++) {
      const r = up ? n - 1 - i : i;
      for (const cc of [c, c - 1]) if (!used[r][cc]) cells.push([r, cc, bits[k++] || 0]);
    }
  }
  let best = null;
  MASKS.forEach((mask, id) => {
    const m = base.map((r) => r.slice());
    for (const [r, c, b] of cells) m[r][c] = b ^ (mask(r, c) ? 1 : 0);
    format(m, bch((1 << 3) | id, 0x537, 10) ^ 0x5412); // 01 = error correction L
    const p = penalty(m);
    if (!best || p < best.p) best = { p, m };
  });
  return best.m.map((r) => r.join(''));
}
