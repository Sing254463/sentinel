'use strict';
/* Sentinel dashboard — vanilla JS, ไม่มี dependency
   ข้อมูลทุกชิ้นที่มาจากคำขอของผู้โจมตีถูก escape ก่อนแสดงเสมอ (payload XSS จะไม่ทำงานในแดชบอร์ด) */

const $ = (s, r = document) => r.querySelector(s);
const SEV = ['critical', 'high', 'medium', 'low'];
const SEV_TH = { critical: 'วิกฤต', high: 'สูง', medium: 'กลาง', low: 'ต่ำ' };
const ACT_TH = { blocked: 'บล็อก', logged: 'บันทึก', honeypot: 'กับดัก', allowed: 'ผ่าน' };
const RANGE_TH = { '1h': '1 ชั่วโมง', '24h': '24 ชั่วโมง', '7d': '7 วัน', '30d': '30 วัน', '90d': '90 วัน' };

// เปิดอยู่ในแอป desktop (Electron) หรือไม่ — ถ้าใช่ ตัวแอปจะส่งแจ้งเตือน Windows เอง
const IS_APP = new URLSearchParams(location.search).has('app') || navigator.userAgent.includes('Electron');

const state = {
  notifs: [],
  lastSeen: 0,
  osNotify: false,
  range: '24h',
  defense: {},
  info: null,
  feed: [],
  feedTotal: 0,
  overview: null,
  token: '',
  sound: false,
  serverMode: false, // เวอร์ชัน Web: ต้อง login + สิทธิ์ตามบทบาท
  me: null,
  perms: new Set(),
  roles: {},
  customers: [], // ลูกค้าที่ผู้ใช้คนนี้เห็นได้ [{ name, agents, online }]
  customer: '', // ที่เลือกดูอยู่ · '' = ทั้งหมด · '/' = ไม่ได้มาจาก key ของลูกค้า
};
const can = (perm) => state.perms.has(perm);
const scoped = () => Array.isArray(state.me?.customers); // ผู้ใช้ที่จำกัดลูกค้า (server กรองให้อยู่แล้ว)
const NO_CUSTOMER = '/';
const inView = (customer) => !state.customer || (customer || '') === (state.customer === NO_CUSTOMER ? '' : state.customer);
const viewName = () => (state.customer === NO_CUSTOMER ? 'ไม่ระบุลูกค้า' : state.customer);
const custParam = () => (state.customer ? `&customer=${encodeURIComponent(state.customer)}` : '');

/* ---------- utils ---------- */
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const nf = new Intl.NumberFormat('th-TH');
const fmtN = (n) => nf.format(n || 0);
const label = (type) => state.defense[type]?.label || type;
const sevBadge = (s) => `<span class="sev ${esc(s)}">${esc(SEV_TH[s] || s)}</span>`;
const actBadge = (a) => `<span class="act ${esc(a)}">${esc(ACT_TH[a] || a || '-')}</span>`;

function ago(ts) {
  const s = Math.max(0, Math.round((Date.now() - ts) / 1000));
  if (s < 60) return `${s} วิ.ที่แล้ว`;
  if (s < 3600) return `${Math.floor(s / 60)} นาทีที่แล้ว`;
  if (s < 86400) return `${Math.floor(s / 3600)} ชม.ที่แล้ว`;
  return `${Math.floor(s / 86400)} วันที่แล้ว`;
}
const fullTime = (ts) => new Date(ts).toLocaleString('th-TH', { dateStyle: 'medium', timeStyle: 'medium' });

function storage(fn) {
  try {
    return fn();
  } catch {
    return null;
  }
}

async function api(path, opts = {}) {
  // x-sentinel-csrf: server ยอมรับคำขอที่แก้ไขข้อมูลเฉพาะที่มี header นี้ (เว็บอื่นส่งข้ามโดเมนมาไม่ได้)
  const headers = { 'x-sentinel-csrf': '1', ...(opts.headers || {}) };
  if (state.token) headers['x-sentinel-token'] = state.token;
  if (opts.body && typeof opts.body !== 'string') {
    headers['content-type'] = 'application/json';
    opts.body = JSON.stringify(opts.body);
  }
  const res = await fetch(path, { ...opts, headers });
  if (res.status === 401 && state.serverMode) {
    showLogin('หมดเวลาการใช้งาน กรุณาเข้าสู่ระบบอีกครั้ง');
    throw new Error('กรุณาเข้าสู่ระบบ');
  }
  if (res.status === 401) {
    const t = prompt('แดชบอร์ดนี้ตั้งรหัสผ่าน (dashboard.token) ไว้ กรุณากรอก:');
    if (t) {
      state.token = t;
      storage(() => sessionStorage.setItem('sentinel-token', t));
      return api(path, opts);
    }
  }
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    if (err.code === 'must_change_password') showPassword(true);
    if (err.code === 'must_enable_2fa') show2fa(true);
    throw new Error(err.error || res.statusText);
  }
  return res.json();
}

/* ---------- เข้าสู่ระบบ (โหมด server) ---------- */
function showAuth(which) {
  endTour(); // หมดเวลา login ระหว่างดูทัวร์ -> อย่าบังหน้า login
  document.body.classList.add('locked');
  $('#auth').hidden = false;
  $('#login-form').hidden = which !== 'login';
  $('#pw-form').hidden = which !== 'pw';
  $('#tfa-form').hidden = which !== 'tfa';
  $(`#${which}-form`).querySelector('input')?.focus();
}
function hideAuth() {
  document.body.classList.remove('locked');
  $('#auth').hidden = true;
}
function showLogin(msg = '') {
  $('#login-err').textContent = msg;
  $('#login-form').reset();
  $('#login-code').hidden = true;
  showAuth('login');
}
// forced = รหัสผ่านชั่วคราวจาก admin -> ต้องเปลี่ยนก่อนใช้งาน
function showPassword(forced) {
  $('#pw-form').reset();
  $('#pw-err').textContent = '';
  $('#pw-form').dataset.forced = forced ? '1' : '';
  $('#pw-title').textContent = forced ? 'ตั้งรหัสผ่านของคุณ' : 'เปลี่ยนรหัสผ่าน';
  $('#pw-note').textContent = forced ? 'คุณใช้รหัสผ่านชั่วคราวอยู่ — ตั้งรหัสผ่านใหม่ก่อนเริ่มใช้งาน (ใส่รหัสชั่วคราวในช่องแรก)' : 'เครื่องอื่นที่ login ด้วยบัญชีนี้อยู่จะถูกออกจากระบบ';
  $('#pw-cancel').hidden = forced;
  $('#pw-logout').hidden = !forced;
  showAuth('pw');
}

/* ---------- 2FA: รหัสผ่าน -> สแกน QR + ยืนยัน -> รหัสสำรอง ---------- */
const tfa = { step: '', forced: false, codes: [] };
function show2fa(forced) {
  if (!$('#tfa-form').hidden && !$('#auth').hidden) return; // เปิดอยู่แล้ว (หลาย API ตอบพร้อมกัน) -> ไม่เริ่มใหม่
  tfa.forced = forced;
  tfa.step = state.me?.twofa ? 'off' : 'password';
  $('#tfa-err').textContent = '';
  $('#tfa-title').textContent = tfa.step === 'off' ? 'ปิด 2FA' : 'เปิดใช้ 2FA';
  $('#tfa-next').textContent = tfa.step === 'off' ? 'ปิด 2FA' : 'ถัดไป';
  $('#tfa-cancel').hidden = forced;
  $('#tfa-logout').hidden = !forced;
  const pw = '<label class="af"><span>รหัสผ่านของคุณ</span><input name="password" type="password" autocomplete="current-password" required></label>';
  $('#tfa-body').innerHTML =
    tfa.step === 'off'
      ? `<p class="hint">บัญชีนี้จะเหลือแค่รหัสผ่านป้องกัน</p>${pw}<label class="af"><span>รหัส 2FA หรือรหัสสำรอง</span><input name="code" autocomplete="one-time-code" maxlength="20" required></label>`
      : `<p class="hint">${forced ? 'ผู้ดูแลระบบกำหนดให้ทุกคนใช้ 2FA · ' : ''}ต่อไปตอน login ต้องใส่รหัส 6 หลักจากแอปบนมือถือด้วย — คนที่ได้รหัสผ่านไปอย่างเดียวจะเข้าไม่ได้<br>เตรียมแอป Microsoft Authenticator หรือ Google Authenticator ไว้ก่อน</p>${pw}`;
  showAuth('tfa');
}
// QR วาดเองจากข้อมูลที่ server ส่งมา — กุญแจไม่ออกไปนอก Sentinel
function qrSvg(rows) {
  const n = rows.length + 8; // ขอบขาว 4 ช่องรอบด้าน ตามมาตรฐาน
  const d = rows.map((r, y) => [...r].map((b, x) => (b === '1' ? `M${x + 4} ${y + 4}h1v1h-1z` : '')).join('')).join('');
  return `<svg class="tfa-qr" viewBox="0 0 ${n} ${n}" role="img" aria-label="QR code สำหรับแอป Authenticator" shape-rendering="crispEdges"><path d="${d}" fill="#000"/></svg>`;
}
$('#tfa-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const f = e.target;
  const val = (n) => f.elements[n]?.value || '';
  const btn = $('#tfa-next');
  btn.disabled = true;
  $('#tfa-err').textContent = '';
  try {
    if (tfa.step === 'password') {
      const d = await api('/api/me/2fa/setup', { method: 'POST', body: { password: val('password') } });
      tfa.step = 'code';
      $('#tfa-body').innerHTML = `<p class="hint">1. สแกนด้วยแอป Authenticator</p>${qrSvg(d.qr)}
        <p class="hint">สแกนไม่ได้? เลือก "ใส่รหัสเอง" ในแอป แล้วพิมพ์กุญแจนี้</p><div class="mono tfa-key">${esc(d.secret.replace(/(.{4})(?=.)/g, '$1 '))}</div>
        <label class="af"><span>2. ใส่รหัส 6 หลักที่แอปแสดง</span><input name="code" autocomplete="one-time-code" inputmode="numeric" maxlength="7" required></label>`;
      f.elements.code.focus();
    } else if (tfa.step === 'code') {
      tfa.codes = (await api('/api/me/2fa/enable', { method: 'POST', body: { code: val('code') } })).codes;
      tfa.step = 'done';
      $('#tfa-title').textContent = 'เก็บรหัสสำรองไว้';
      $('#tfa-cancel').hidden = $('#tfa-logout').hidden = true;
      btn.textContent = 'เก็บไว้แล้ว';
      $('#tfa-body').innerHTML = `<p>เปิด 2FA แล้ว — ถ้ามือถือหาย ใช้รหัสเหล่านี้แทนได้ <b>รหัสละครั้งเดียว</b> และจะไม่แสดงอีก เก็บไว้ในที่ที่ไม่ใช่มือถือเครื่องเดียวกัน</p>
        <ul class="tfa-codes mono">${tfa.codes.map((c) => `<li>${esc(c)}</li>`).join('')}</ul><button type="button" class="btn small" id="tfa-copy">คัดลอกทั้งหมด</button>`;
    } else if (tfa.step === 'off') {
      await api('/api/me/2fa/disable', { method: 'POST', body: { password: val('password'), code: val('code') } });
      location.reload();
    } else location.reload();
  } catch (err) {
    $('#tfa-err').textContent = err.message;
  } finally {
    btn.disabled = false;
  }
});
$('#tfa-body').addEventListener('click', (e) => {
  if (e.target.id !== 'tfa-copy') return;
  navigator.clipboard.writeText(tfa.codes.join('\n')).then(
    () => (e.target.textContent = 'คัดลอกแล้ว ✓'),
    () => (e.target.textContent = 'คัดลอกไม่ได้ — เลือกข้อความแล้วกด Ctrl+C'),
  );
});

function applyAuth(a) {
  state.serverMode = Boolean(a.serverMode);
  state.me = a.user;
  state.perms = new Set(a.perms || []);
  if (a.roles) state.roles = a.roles;
  for (const p of ['view', 'defend', 'agents', 'scan', 'exploit', 'settings', 'users']) document.body.classList.toggle(`can-${p}`, can(p));
  document.body.classList.toggle('scoped', scoped());
  const menu = $('#user-menu');
  menu.hidden = !(state.serverMode && a.user);
  if (a.user) {
    $('#me-name').textContent = a.user.username;
    $('#me-role').textContent = a.user.roleLabel;
    $('#me-role').title = scoped() ? `ดูแลลูกค้า: ${a.user.customers.join(', ') || '(ยังไม่ได้กำหนด)'}` : '';
  }
  $('#tfa-open').textContent = a.user?.twofa ? 'ปิด 2FA' : 'เปิดใช้ 2FA';
  $('#backup-card').hidden = !can('settings');
  $('#users-card').hidden = !(state.serverMode && can('users'));
  $('#audit-card').hidden = !(state.serverMode && can('users'));
}

$('#login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const f = e.target;
  const btn = f.querySelector('button');
  btn.disabled = true;
  $('#login-err').textContent = '';
  try {
    const r = await fetch('/api/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-sentinel-csrf': '1' },
      body: JSON.stringify({ username: f.elements.username.value.trim(), password: f.elements.password.value, code: f.elements.code.value.trim() }),
    });
    const d = await r.json().catch(() => ({}));
    if (d.code === 'totp_required' || d.code === 'totp_wrong') {
      $('#login-code').hidden = false;
      $('#login-err').textContent = d.code === 'totp_wrong' ? d.error : '';
      f.elements.code.value = '';
      f.elements.code.focus();
      return;
    }
    if (!r.ok) throw new Error(d.error || 'เข้าสู่ระบบไม่สำเร็จ');
    location.reload(); // โหลดใหม่ทั้งหน้าด้วยสิทธิ์ของผู้ใช้คนนี้
  } catch (err) {
    $('#login-err').textContent = err.message;
    f.elements.password.value = '';
    f.elements.password.focus();
  } finally {
    btn.disabled = false;
  }
});

$('#pw-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const f = e.target;
  const next = f.elements.next.value;
  if (next !== f.elements.confirm.value) {
    $('#pw-err').textContent = 'รหัสผ่านใหม่ทั้งสองช่องไม่ตรงกัน';
    return;
  }
  try {
    await api('/api/me/password', { method: 'POST', body: { current: f.elements.current.value, next } });
    if (f.dataset.forced) return location.reload();
    hideAuth();
    toast({ title: 'เปลี่ยนรหัสผ่านแล้ว', body: 'เครื่องอื่นที่ใช้บัญชีนี้ถูกออกจากระบบ', color: 'var(--good)' });
  } catch (err) {
    $('#pw-err').textContent = err.message;
  }
});
$('#pw-cancel').addEventListener('click', hideAuth);
async function doLogout() {
  await fetch('/api/logout', { method: 'POST', headers: { 'x-sentinel-csrf': '1' } }).catch(() => {});
  location.reload();
}
$('#pw-logout').addEventListener('click', doLogout);
$('#tfa-logout').addEventListener('click', doLogout);
$('#tfa-cancel').addEventListener('click', hideAuth);
$('#tfa-open').addEventListener('click', () => {
  $('#me-panel').hidden = true;
  show2fa(false);
});
$('#logout').addEventListener('click', doLogout);
$('#pw-open').addEventListener('click', () => {
  $('#me-panel').hidden = true;
  showPassword(false);
});
$('#me-btn').addEventListener('click', (e) => {
  e.stopPropagation();
  const p = $('#me-panel');
  p.hidden = !p.hidden;
  $('#me-btn').setAttribute('aria-expanded', String(!p.hidden));
});
document.addEventListener('click', (e) => {
  if (!e.target.closest('#user-menu')) $('#me-panel').hidden = true;
});

/* ---------- tooltip ---------- */
const tip = $('#tip');
function showTip(html, x, y) {
  tip.innerHTML = html;
  tip.hidden = false;
  const r = tip.getBoundingClientRect();
  let left = x + 14;
  let top = y + 14;
  if (left + r.width > innerWidth - 8) left = x - r.width - 14;
  if (top + r.height > innerHeight - 8) top = y - r.height - 14;
  tip.style.left = `${Math.max(8, left)}px`;
  tip.style.top = `${Math.max(8, top)}px`;
}
const hideTip = () => (tip.hidden = true);

/* ---------- KPI ---------- */
function renderKpis(o) {
  const k = o.kpi;
  const pct = o.traffic ? ((k.events / o.traffic) * 100).toFixed(1) : '0';
  const whole = o.activeBlocks !== undefined; // ดูทุกลูกค้าอยู่ — รายการบล็อกเป็นของทั้งระบบ ไม่แยกตามลูกค้า
  // ยอดคำขอแยกตามลูกค้าเริ่มเก็บตั้งแต่ v0.6.0 ประวัติก่อนหน้านั้นไม่มี -> ไม่แสดง % ที่เกินจริง
  const trafficNote = whole ? `น่าสงสัย ${pct}%` : o.traffic === null ? 'ไม่ได้เก็บแยก' : o.traffic >= k.events ? `น่าสงสัย ${pct}%` : 'นับตั้งแต่อัปเดตเป็น v0.6.0';
  const tiles = [
    ['เหตุการณ์ทั้งหมด', fmtN(k.events), `ใน ${RANGE_TH[state.range]}`],
    ['ระดับสูง / วิกฤต', fmtN(k.severe), `วิกฤต ${fmtN(k.critical)}`, 'var(--sev-critical)'],
    ['IP ที่โจมตี', fmtN(k.ips), 'ไม่ซ้ำกัน'],
    ['ติดกับดัก', fmtN(k.honeypot), 'honeypot + คีย์ล่อ', 'var(--sev-medium)'],
    whole ? ['ถูกบล็อก', fmtN(o.activeBlocks), `IP ที่บล็อกอยู่ · ปฏิเสธไป ${fmtN(o.blockedRequests)} คำขอ`] : ['ถูกบล็อก', fmtN(k.blockedEvents), 'เหตุการณ์ที่ตัดทิ้งก่อนถึงเว็บ'],
    ['คำขอทั้งหมด', o.traffic === null ? '–' : fmtN(o.traffic), trafficNote],
  ];
  $('#kpis').innerHTML = tiles
    .map(
      ([l, v, s, c]) =>
        `<div class="kpi"><div class="label">${c ? `<span class="dot" style="background:${c}"></span>` : ''}${l}</div><div class="value">${v}</div><div class="sub">${s}</div></div>`,
    )
    .join('');
}

/* ---------- timeline (stacked bars by severity) ---------- */
function tickLabel(ts) {
  const d = new Date(ts);
  if (state.range === '1h' || state.range === '24h') return d.toLocaleTimeString('th-TH', { hour: '2-digit', minute: '2-digit' });
  if (state.range === '7d') return d.toLocaleDateString('th-TH', { day: 'numeric', month: 'short' }) + (d.getHours() ? ` ${String(d.getHours()).padStart(2, '0')}น.` : '');
  return d.toLocaleDateString('th-TH', { day: 'numeric', month: 'short' });
}

function niceMax(v) {
  if (v <= 4) return 4;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}

function topRoundedRect(x, y, w, h, r) {
  r = Math.min(r, w / 2, h);
  return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`;
}

function renderTimeline(o) {
  const el = $('#timeline');
  $('#legend').innerHTML = SEV.map((s) => sevBadge(s)).join('');
  const first = Math.floor(o.since / o.bucket);
  const last = Math.floor(o.now / o.bucket);
  const buckets = [];
  for (let b = first; b <= last; b++) buckets.push({ b, ts: b * o.bucket, critical: 0, high: 0, medium: 0, low: 0, total: 0 });
  const idx = new Map(buckets.map((x) => [x.b, x]));
  for (const r of o.timeline) {
    const x = idx.get(r.b);
    if (x) {
      x[r.severity] = (x[r.severity] || 0) + r.n;
      x.total += r.n;
    }
  }
  const maxV = Math.max(0, ...buckets.map((b) => b.total));
  if (!maxV) {
    el.innerHTML = `<div class="empty">ยังไม่พบการโจมตีในช่วง ${RANGE_TH[state.range]} 🎉${state.customer || scoped() ? '' : '<br>ลองรัน <code>npm run simulate</code> เพื่อทดสอบระบบ'}</div>`;
    return;
  }

  const W = el.clientWidth || 800;
  const H = el.clientHeight || 240;
  const pad = { l: 36, r: 6, t: 8, b: 24 };
  const iw = W - pad.l - pad.r;
  const ih = H - pad.t - pad.b;
  const yMax = niceMax(maxV);
  const slot = iw / buckets.length;
  const bw = Math.max(2, Math.min(28, slot * 0.7));
  const y = (v) => pad.t + ih - (v / yMax) * ih;

  let svg = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="กราฟจำนวนเหตุการณ์ตามช่วงเวลา แยกตามความรุนแรง">`;
  for (let i = 0; i <= 4; i++) {
    const v = (yMax / 4) * i;
    const yy = Math.round(y(v)) + 0.5;
    svg += `<line class="${i ? 'gridline' : 'baseline'}" x1="${pad.l}" x2="${W - pad.r}" y1="${yy}" y2="${yy}"/>`;
    svg += `<text class="tick" x="${pad.l - 8}" y="${yy + 4}" text-anchor="end">${fmtN(v)}</text>`;
  }
  const every = Math.ceil(buckets.length / Math.max(2, Math.floor(iw / 70)));
  buckets.forEach((bk, i) => {
    const cx = pad.l + slot * i + slot / 2;
    const x0 = cx - bw / 2;
    let acc = 0;
    const segs = SEV.filter((s) => bk[s] > 0);
    segs.forEach((s, j) => {
      const y1 = y(acc + bk[s]);
      const y0 = y(acc);
      const gap = j > 0 ? 2 : 0; // 2px ช่องว่างระหว่างชั้น
      const h = Math.max(1, y0 - y1 - gap);
      const color = `var(--sev-${s})`;
      if (j === segs.length - 1) svg += `<path d="${topRoundedRect(x0, y1, bw, h, 4)}" fill="${color}"/>`;
      else svg += `<rect x="${x0}" y="${y1}" width="${bw}" height="${h}" fill="${color}"/>`;
      acc += bk[s];
    });
    if (i % every === 0) svg += `<text class="tick" x="${cx}" y="${H - 6}" text-anchor="middle">${esc(tickLabel(bk.ts))}</text>`;
    svg += `<rect class="hit" data-i="${i}" x="${pad.l + slot * i}" y="${pad.t}" width="${slot}" height="${ih}"/>`;
  });
  svg += '</svg>';
  el.innerHTML = svg;

  el.querySelectorAll('.hit').forEach((r) => {
    const bk = buckets[+r.dataset.i];
    const html = () =>
      `<div class="t-title">${esc(fullTime(bk.ts))}</div>` +
      SEV.map((s) => `<div class="t-row">${sevBadge(s)}<b>${fmtN(bk[s])}</b></div>`).join('') +
      `<div class="t-row" style="margin-top:4px;border-top:1px solid var(--border);padding-top:4px"><span>รวม</span><b>${fmtN(bk.total)}</b></div>`;
    r.addEventListener('mousemove', (e) => showTip(html(), e.clientX, e.clientY));
    r.addEventListener('mouseleave', hideTip);
  });
}

/* ---------- attack types ---------- */
function renderTypes(o) {
  const el = $('#types');
  if (!o.types.length) {
    el.innerHTML = '<div class="empty">ไม่มีข้อมูล</div>';
    return;
  }
  const max = Math.max(...o.types.map((t) => t.n));
  const total = o.types.reduce((a, t) => a + t.n, 0);
  el.innerHTML = o.types
    .slice(0, 10)
    .map(
      (t) => `<div class="bar-row" data-type="${esc(t.type)}" data-n="${t.n}" data-ips="${t.ips}">
        <span class="name">${esc(label(t.type))}</span><span class="n">${fmtN(t.n)}</span>
        <div class="track"><div class="fill" style="width:${(t.n / max) * 100}%"></div></div></div>`,
    )
    .join('');
  el.querySelectorAll('.bar-row').forEach((row) => {
    row.addEventListener('mousemove', (e) =>
      showTip(
        `<div class="t-title">${esc(label(row.dataset.type))}</div><div class="t-row"><span>จำนวน</span><b>${fmtN(+row.dataset.n)} (${((+row.dataset.n / total) * 100).toFixed(1)}%)</b></div><div class="t-row"><span>จาก IP</span><b>${fmtN(+row.dataset.ips)}</b></div><div class="hint" style="margin-top:4px">คลิกเพื่อกรองประวัติ</div>`,
        e.clientX,
        e.clientY,
      ),
    );
    row.addEventListener('mouseleave', hideTip);
    row.addEventListener('click', () => {
      $('#f-type').value = row.dataset.type;
      loadFeed();
      $('#feed').scrollIntoView({ behavior: 'smooth', block: 'center' });
    });
  });
}

/* ---------- top IPs ---------- */
function renderTopIps(o) {
  const el = $('#topips');
  if (!o.topIps.length) {
    el.innerHTML = '<tbody><tr><td class="empty">ไม่มีข้อมูล</td></tr></tbody>';
    return;
  }
  const blocked = new Set((state.blocks || []).map((b) => b.ip));
  el.innerHTML =
    '<thead><tr><th>IP</th><th>ระดับสูงสุด</th><th class="num">ครั้ง</th><th class="num">คะแนน</th><th class="hide-sm">ประเภท</th><th class="hide-sm">ล่าสุด</th><th></th></tr></thead><tbody>' +
    o.topIps
      .map((r) => {
        const sev = ['', 'low', 'medium', 'high', 'critical'][r.maxSev];
        const types = String(r.types || '').split(',').slice(0, 3);
        return `<tr data-ip="${esc(r.ip)}">
          <td class="mono">${esc(r.ip)}</td><td>${sevBadge(sev)}</td><td class="num">${fmtN(r.n)}</td><td class="num">${fmtN(r.score)}</td>
          <td class="hide-sm"><div class="chips">${types.map((t) => `<span class="chip">${esc(label(t))}</span>`).join('')}</div></td>
          <td class="time hide-sm">${ago(r.last)}</td>
          <td class="num">${blocked.has(r.ip) ? '<span class="act blocked">บล็อกอยู่</span>' : `<button class="btn small" data-block="${esc(r.ip)}">บล็อก</button>`}</td></tr>`;
      })
      .join('') +
    '</tbody>';
}

/* ---------- priorities ---------- */
function renderPrio(o) {
  const el = $('#prio');
  const list = [...o.types].sort((a, b) => b.score - a.score).slice(0, 5);
  if (!list.length) {
    el.innerHTML = '<li class="empty" style="display:block">ยังไม่มีอะไรต้องรีบแก้</li>';
    return;
  }
  el.innerHTML = list
    .map((t) => {
      const d = state.defense[t.type];
      return `<li data-type="${esc(t.type)}" style="cursor:pointer"><div class="p-head"><b>${esc(label(t.type))}</b><span class="hint">${fmtN(t.n)} ครั้ง · ${fmtN(t.ips)} IP</span></div>
        <div class="p-tip">${esc(d?.defend?.[0] || 'ตรวจสอบรายละเอียดเหตุการณ์')}</div></li>`;
    })
    .join('');
}

/* ---------- feed ---------- */
// แสดง URL แบบอ่านออก (decode แล้ว) — ยังคง escape ก่อนแสดงผลเสมอ
function readable(s) {
  try {
    return decodeURIComponent(String(s).replace(/\+/g, ' '));
  } catch {
    return String(s);
  }
}

function feedRow(e, isNew = false) {
  const req = readable(`${e.path || ''}${e.query ? '?' + e.query : ''}`);
  return `<tr data-id="${e.id}" class="${isNew ? 'new' : ''}">
    <td class="time" title="${esc(fullTime(e.ts))}">${esc(new Date(e.ts).toLocaleTimeString('th-TH'))}<div class="hint hide-sm">${esc(new Date(e.ts).toLocaleDateString('th-TH', { day: 'numeric', month: 'short' }))}</div></td>
    <td>${sevBadge(e.severity)}</td>
    <td>${esc(label(e.type))}${e.kev?.length ? ' ' + kevBadge(true) : ''}</td>
    <td class="mono">${esc(e.ip)}</td>
    <td class="path mono hide-sm" title="${esc(req)}"><span class="muted">${esc(e.method || '')}</span> ${esc(req) || '<span class="muted">-</span>'}</td>
    <td>${actBadge(e.action)}</td>
    <td class="hide-sm muted">${sourceCell(e)}</td></tr>`;
}

// "agent:ลูกค้า/เครื่อง" -> แสดงชื่อลูกค้าเด่น แล้วตามด้วยแหล่งข้อมูล
function sourceCell(e) {
  const src = String(e.source || '');
  if (!e.customer) return esc(src);
  return `<b>${esc(e.customer)}</b><div class="hint">${esc(src.replace(`:${e.customer}/`, ':'))}</div>`;
}

function renderFeed() {
  const el = $('#feed');
  $('#feed-count').textContent = `${fmtN(state.feedTotal)} รายการ`;
  if (!state.feed.length) {
    el.innerHTML = '<tbody><tr><td class="empty">ไม่พบเหตุการณ์ตามเงื่อนไข</td></tr></tbody>';
    $('#more').hidden = true;
    return;
  }
  el.innerHTML =
    '<thead><tr><th>เวลา</th><th>ระดับ</th><th>ประเภท</th><th>IP</th><th class="hide-sm">คำขอ</th><th>ผลลัพธ์</th><th class="hide-sm">แหล่ง</th></tr></thead><tbody>' +
    state.feed.map((e) => feedRow(e)).join('') +
    '</tbody>';
  $('#more').hidden = state.feed.length >= state.feedTotal;
}

function filters() {
  return { severity: $('#f-sev').value, type: $('#f-type').value, q: $('#f-q').value.trim() };
}

function matchesFilters(e) {
  if (!inView(e.customer)) return false;
  const f = filters();
  if (f.severity && !f.severity.split(',').includes(e.severity)) return false;
  if (f.type && e.type !== f.type) return false;
  if (f.q) {
    const hay = [e.ip, e.path, e.query, e.ua, e.evidence].join(' ').toLowerCase();
    if (!hay.includes(f.q.toLowerCase())) return false;
  }
  return true;
}

async function loadFeed(append = false) {
  const f = filters();
  const qs = new URLSearchParams({ range: state.range, limit: 50, offset: append ? state.feed.length : 0 });
  for (const [k, v] of Object.entries(f)) if (v) qs.set(k, v);
  if (state.customer) qs.set('customer', state.customer);
  const r = await api(`/api/events?${qs}`);
  state.feed = append ? state.feed.concat(r.rows) : r.rows;
  state.feedTotal = r.total;
  renderFeed();
}

/* ---------- type filter options ---------- */
function renderTypeOptions() {
  const sel = $('#f-type');
  const cur = sel.value;
  sel.innerHTML = '<option value="">ทุกประเภท</option>' + Object.entries(state.defense).map(([k, d]) => `<option value="${esc(k)}">${esc(d.label)}</option>`).join('');
  sel.value = cur;
}

/* ---------- เลือกดูทีละลูกค้า ---------- */
async function loadCustomers() {
  state.customers = (await api('/api/customers')).customers;
  const known = state.customer === '' || (state.customer === NO_CUSTOMER && !scoped()) || state.customers.some((c) => c.name === state.customer);
  if (!known) state.customer = ''; // ที่จำไว้จากครั้งก่อนไม่มีแล้ว / ไม่ได้ดูแลแล้ว
  renderCustomers();
  return known;
}

function renderCustomers() {
  const sel = $('#customer');
  const list = state.customers;
  sel.hidden = !list.length && !scoped();
  const opt = (value, text) => `<option value="${esc(value)}" ${value === state.customer ? 'selected' : ''}>${esc(text)}</option>`;
  const status = (c) => (c.agents ? (c.online === c.agents ? '' : ` — ออฟไลน์ ${c.agents - c.online}/${c.agents}`) : '');
  sel.innerHTML = [
    scoped() ? (list.length === 1 ? '' : opt('', list.length ? `ลูกค้าที่ดูแลทั้งหมด (${list.length})` : 'ยังไม่ได้กำหนดลูกค้า')) : opt('', 'ทุกลูกค้า'),
    ...list.map((c) => opt(c.name, c.name + status(c))),
    scoped() ? '' : opt(NO_CUSTOMER, 'ไม่ระบุลูกค้า (key กลาง / เครื่องนี้)'),
  ].join('');
  sel.classList.toggle('on', Boolean(state.customer));
}

$('#customer').addEventListener('change', (e) => {
  state.customer = e.target.value;
  storage(() => localStorage.setItem('sentinel-customer', state.customer));
  renderCustomers();
  renderCollector();
  refreshAll().catch((err) => toast({ title: 'โหลดข้อมูลไม่สำเร็จ', body: err.message, color: 'var(--sev-critical)' }));
});

/* ---------- blocks ---------- */
async function loadBlocks() {
  if (scoped()) return (state.blocks = []); // รายการบล็อกเป็นของทั้งระบบ
  state.blocks = await api('/api/blocks');
  const el = $('#blocks');
  if (!state.blocks.length) {
    el.innerHTML = '<li class="empty" style="display:block;border:0">ยังไม่มี IP ที่ถูกบล็อก</li>';
    return;
  }
  el.innerHTML = state.blocks
    .map(
      (b) => `<li><span class="ip mono">${esc(b.ip)} ${b.auto ? '<span class="chip">อัตโนมัติ</span>' : ''}</span>
      <button class="btn small" data-unblock="${esc(b.ip)}">ปลดบล็อก</button>
      <span class="why">${esc(b.reason || '')} · ${b.expires ? 'ถึง ' + esc(new Date(b.expires).toLocaleString('th-TH', { dateStyle: 'short', timeStyle: 'short' })) : 'ถาวร'}</span></li>`,
    )
    .join('');
}

async function blockIp(ip, minutes = 60, reason) {
  await api('/api/blocks', { method: 'POST', body: { ip, minutes, reason } });
  toast({ title: `บล็อก ${ip} แล้ว`, body: minutes ? `${minutes} นาที` : 'ถาวร', color: 'var(--sev-critical)' });
  await Promise.all([loadBlocks(), loadOverview()]);
}

/* ---------- info ---------- */
function renderInfo() {
  const i = state.info;
  if (!i) return;
  $('#mode').innerHTML =
    i.mode === 'block'
      ? `<span class="dot" style="background:var(--good)"></span>โหมด: <b>บล็อกอัตโนมัติ</b>`
      : `<span class="dot" style="background:var(--sev-medium)"></span>โหมด: <b>เฝ้าดูอย่างเดียว</b>`;
  $('#mode').disabled = !can('defend');
  $('#mode').title = can('defend') ? 'คลิกเพื่อสลับโหมด' : 'บทบาทของคุณสลับโหมดไม่ได้';
  const keep = ['เก็บประวัติ', i.retentionDays > 0 ? `${fmtN(i.retentionDays)} วัน` : 'ตลอดไป (ไม่ลบ)'];
  const webInfo = `${i.serverMode ? `Web (โหมด server) · ${i.https ? '🔒 HTTPS' : '<span class="status-off">HTTP — ใช้ได้เฉพาะเครื่องนี้</span>'}` : 'ผู้ใช้คนเดียว (แอป desktop)'}${i.version ? ` · v${esc(i.version)} · <button type="button" class="link-btn" data-whatsnew>มีอะไรใหม่</button>` : ''}`;
  if (scoped()) {
    const own = state.me.customers;
    $('#info').innerHTML = [['ลูกค้าที่ดูแล', own.length ? `<div class="chips">${own.map((c) => `<span class="chip">${esc(c)}</span>`).join('')}</div>` : '<span class="muted">ยังไม่ได้กำหนด — ติดต่อ admin</span>'], keep, ['ทำงานมาแล้ว', ago(i.startedAt).replace('ที่แล้ว', '')], ['รูปแบบ', webInfo]]
      .map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`)
      .join('');
    return;
  }
  const traps = i.honeypot.flatMap((t) => t.paths).slice(0, 12);
  const rows = [
    ['ตัวดักจับ', `<span class="mono">${esc(i.sensor)}</span> → <span class="mono">${esc(i.upstream || '-')}</span>`],
    ['โหมด', i.mode === 'block' ? `บล็อกคำขอระดับ${esc(SEV_TH[i.blockSeverity])}ขึ้นไป · บล็อก IP อัตโนมัติเมื่อคะแนน ≥ ${i.autoBlockScore} (${i.autoBlockMinutes} นาที)` : 'บันทึกและแจ้งเตือนอย่างเดียว ไม่บล็อก'],
    ['แจ้งเตือน', i.alertChannels.length ? `${esc(i.alertChannels.join(', '))} · ระดับ${esc(SEV_TH[i.alertMinSeverity])}ขึ้นไป · ส่งแล้ว ${fmtN(i.alertsSent)} ครั้ง${i.alertErrors ? ` · ผิดพลาด ${fmtN(i.alertErrors)}` : ''}` : '<span class="muted">ยังไม่ได้ตั้งค่า — ตั้งได้ที่การ์ด "ตั้งค่าการแจ้งเตือน" ด้านล่าง</span>'],
    ['กับดัก', traps.length ? `<div class="chips">${traps.map((p) => `<span class="chip mono">${esc(p)}</span>`).join('')}</div>` : '<span class="muted">ปิดอยู่</span>'],
    ['ไฟล์ log ที่เฝ้าดู', i.logFiles.length ? i.logFiles.map((f) => `<span class="mono">${esc(f)}</span>`).join('<br>') : '<span class="muted">ไม่มี</span>'],
    ['ทำงานมาแล้ว', ago(i.startedAt).replace('ที่แล้ว', '')],
    keep,
    ...(i.node ? [['Node.js ของ Sentinel', `<span class="mono">${esc(i.node.version)}</span> · ${['ok', 'unknown'].includes(i.node.state) ? SW_STATE[i.node.state] : `<b class="status-off">${SW_STATE[i.node.state]}</b> — มีช่องโหว่ที่แก้แล้ว ${fmtN(i.node.total)} รายการ → ติดตั้ง ${esc(i.node.fix)} จาก nodejs.org แล้วเริ่ม Sentinel ใหม่`}`]] : []),
    ['รูปแบบ', webInfo],
  ];
  $('#info').innerHTML = rows.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join('');
}

/* ---------- ตรวจความปลอดภัยเว็บ ---------- */
const SCAN_TH = { high: 'สูง', medium: 'กลาง', low: 'ต่ำ', info: 'ข้อมูล', pass: 'ผ่าน' };
const scanState = { kb: {}, current: null };
const KIND_TH = { check: 'ตรวจครั้งเดียว', zap: 'รายงาน ZAP', session: 'เฝ้าขณะใช้งาน' };
const scanBadge = (s) => `<span class="sev ${esc(s)}">${esc(SCAN_TH[s] || s)}</span>`;

/* ---------- CISA KEV: CVE ที่ถูกโจมตีจริง ---------- */
const KEV_PAGE = 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog';
const kevBadge = (small = false) => `<span class="kev-badge${small ? ' sm' : ''}" title="อยู่ในรายการ CISA KEV — มีคนใช้ช่องโหว่นี้โจมตีจริงแล้ว">CISA KEV</span>`;
// cves = [{ id, kev: {vendor, product, name, desc, action, dateAdded, ransomware} | null }]
function cveBlock(cves, loaded, intro = '') {
  if (!cves?.length) return '';
  const listed = cves.filter((c) => c.kev).length;
  const row = (c) => {
    const k = c.kev;
    const links = `<a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c.id)}" target="_blank" rel="noopener noreferrer">NVD</a>${k ? ` · <a href="${KEV_PAGE}?search_api_fulltext=${encodeURIComponent(c.id)}" target="_blank" rel="noopener noreferrer">CISA KEV</a>` : ''}`;
    if (!k) return `<li><b class="mono">${esc(c.id)}</b> <span class="hint">${loaded ? 'ไม่อยู่ในรายการ KEV' : 'ยังไม่ได้โหลดรายการ KEV'}</span> · ${links}</li>`;
    return `<li><b class="mono">${esc(c.id)}</b> ${kevBadge(true)}${k.ransomware ? ' <span class="kev-badge sm ransom">ใช้ใน ransomware</span>' : ''}
      <div>${esc([k.vendor, k.product].filter(Boolean).join(' '))}${k.name ? ` — ${esc(k.name)}` : ''}</div>
      <div class="hint">CISA ยืนยันว่าถูกโจมตีจริงตั้งแต่ ${esc(thDate(k.dateAdded))}${k.action ? ` · สิ่งที่ CISA ให้ทำ: ${esc(k.action)}` : ''}</div>
      <div>${links}</div></li>`;
  };
  return `<div class="kev-box${listed ? ' hit' : ''}"><b>${listed ? `🚨 ช่องโหว่ที่ถูกโจมตีจริง (CISA KEV) ${listed} รายการ` : 'ช่องโหว่ (CVE) ที่เกี่ยวข้อง'}</b>
    ${intro ? `<div class="hint">${esc(intro)}</div>` : ''}<ul>${cves.map(row).join('')}</ul></div>`;
}
function thDate(d) {
  const t = Date.parse(d);
  return Number.isFinite(t) ? new Date(t).toLocaleDateString('th-TH', { dateStyle: 'medium' }) : d || '-';
}

async function loadKevStatus() {
  const el = $('#kev-status');
  if (!el) return;
  let k;
  try {
    k = await api('/api/kev');
  } catch {
    return;
  }
  if (!k.enabled) {
    el.innerHTML = 'ปิดการเทียบกับรายการ CISA KEV ไว้ (config: kev.enabled)';
    return;
  }
  el.innerHTML = `<span>${
    k.loaded
      ? `เทียบ CVE กับรายการ <a href="${KEV_PAGE}" target="_blank" rel="noopener noreferrer">CISA KEV</a> (ช่องโหว่ที่ถูกโจมตีจริง) ${fmtN(k.count)} รายการ · ฉบับวันที่ ${esc(thDate(k.released))}`
      : `ยังไม่ได้โหลดรายการ <a href="${KEV_PAGE}" target="_blank" rel="noopener noreferrer">CISA KEV</a>${k.updating ? ' — กำลังโหลด…' : ''}`
  }${k.error ? ` <span class="bad">(อัปเดตไม่สำเร็จ: ${esc(k.error)})</span>` : ''}</span>
    <button type="button" class="btn small" id="kev-refresh" ${k.updating ? 'disabled' : ''}>อัปเดตตอนนี้</button>`;
  if (k.updating) setTimeout(loadKevStatus, 3000);
}

/* ---------- ข่าวช่องโหว่ใหม่ ---------- */
const VSEV_TH = { critical: 'วิกฤต', high: 'สูง', medium: 'กลาง', low: 'ต่ำ', unknown: 'ยังไม่ประเมิน' };
const VSRC_TH = { nvd: 'NVD', kev: 'CISA KEV', github: 'GitHub', rss: 'ข่าว' };
const thDay = (ms) => (ms ? new Date(ms).toLocaleDateString('th-TH', { dateStyle: 'medium' }) : '-');
const vuln = { view: 'mine', q: '', limit: 50, page: 0, pageSize: 25, data: null, updating: false };
const vulnPaged = () => vuln.view === 'notable'; // แท็บ "สำคัญ" = ลิสต์เดิม + แบ่งหน้า เรียงล่าสุดก่อน

const extLink = (url, text) => /^https?:\/\//i.test(url) ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(text)}</a>` : esc(text);

function vulnRow(v) {
  const id = v.cve || v.id.replace(/^NEWS:.*/, 'ข่าว');
  const tags = [
    v.kev ? kevBadge(true) : v.exploited ? '<span class="kev-badge sm">ถูกโจมตีจริง</span>' : '',
    v.kev?.ransomware ? '<span class="kev-badge sm ransom">ใช้ใน ransomware</span>' : '',
    v.unread ? '<span class="vtag new">ใหม่</span>' : '',
    v.detectable ? '<span class="vtag detect" title="Sentinel มีลายเซ็นตรวจจับการโจมตี CVE นี้แล้ว — ถ้ามีใครยิงจะถูกจับและบล็อก">🛡️ ตรวจจับได้แล้ว</span>' : '',
    ...v.matches.map((m) => `<span class="vtag match" title="ตรงกับคำที่เฝ้าไว้">${esc(m)}</span>`),
    v.news.length && v.cve ? `<span class="vtag news" title="มีข่าวพูดถึง">ข่าว ${v.news.length}</span>` : '',
    v.patched ? '<span class="vtag patch" title="มีการประกาศอัปเดต/แพตช์แก้แล้ว">มีแพตช์แล้ว</span>' : '',
  ].join(' ');
  const news = v.news.length
    ? `<div><b>ข่าวที่พูดถึง</b><ul>${v.news.map((n) => `<li>${extLink(n.link, n.title)} <span class="hint">· ${esc(n.feed)} · ${esc(thDay(n.date))}</span></li>`).join('')}</ul></div>`
    : '';
  const kev = v.kev
    ? `<div class="kev-box hit"><b>🚨 CISA ยืนยันว่าถูกโจมตีจริงตั้งแต่ ${esc(thDate(v.kev.dateAdded))}</b>${v.kev.action ? `<div class="hint">สิ่งที่ CISA ให้ทำ: ${esc(v.kev.action)}</div>` : ''}</div>`
    : '';
  return `<details class="vuln${v.exploited ? ' exploited' : ''}${v.unread ? ' unread' : ''}">
    <summary>
      <span class="sev ${esc(v.severity)}">${esc(VSEV_TH[v.severity] || v.severity)}${v.cvss != null ? ` <span class="v-cvss">${esc(v.cvss)}</span>` : ''}</span>
      <span class="v-main"><span class="v-head"><span class="v-id mono">${esc(id)}</span>${tags}</span><span class="v-title">${esc(v.title)}</span></span>
      <span class="v-time" title="${esc(fullTime(v.ts))}">${esc(thDay(v.ts))}</span>
    </summary>
    <div class="body">
      ${v.detectable ? `<div class="detect-box"><b>🛡️ Sentinel ดักการโจมตีนี้ได้แล้ว</b><div class="hint">มีลายเซ็นตรวจจับ ${esc(v.cve)} อยู่ในตัวตรวจจับ — ถ้ามีคนยิงมาที่เว็บหลังตัวดักจับ (หรือเจอใน log) จะถูกจับและขึ้นป้าย CISA KEV อัตโนมัติ</div></div>` : ''}
      ${kev}
      ${v.desc && v.desc !== v.title ? `<p>${esc(v.desc)}</p>` : ''}
      ${v.products.length ? `<div><b>ซอฟต์แวร์ที่ได้รับผลกระทบ</b> <span class="hint">${esc(v.products.join(' · '))}</span></div>` : ''}
      ${news}
      <div class="v-links">${v.links.map((l) => extLink(l.url, l.label)).join('')}</div>
      <div class="hint">แหล่งข้อมูล: ${v.sources.map((x) => esc(VSRC_TH[x] || x)).join(', ')}${v.published ? ` · ประกาศ ${esc(fullTime(v.published))}` : ''}</div>
    </div>
  </details>`;
}

function renderVulnWatch(d) {
  const el = $('#vuln-watch');
  el.innerHTML = `<span class="lbl">ซอฟต์แวร์ที่เฝ้า:</span>
    ${d.watch.map((w, i) => `<span class="wtag">${esc(w)}<button type="button" data-unwatch="${i}" title="เลิกเฝ้า" aria-label="เลิกเฝ้า ${esc(w)}">×</button></span>`).join('')}
    ${d.autoWatch.map((w) => `<span class="wtag auto" title="พบจากเว็บที่เคยตรวจ / server ที่เชื่อมต่อ">${esc(w)}</span>`).join('')}
    <form id="vuln-watch-add"><input name="w" placeholder="+ เพิ่ม เช่น Exchange" aria-label="เพิ่มซอฟต์แวร์ที่เฝ้า" maxlength="60"></form>`;
}

function renderVulnStatus(st) {
  vuln.updating = st.updating;
  $('#vuln-refresh').disabled = st.updating;
  $('#vuln-refresh').textContent = st.updating ? 'กำลังอัปเดต…' : 'อัปเดตตอนนี้';
  const errs = Object.entries(st.errors || {}).map(([k, e]) => `${VSRC_TH[k] || k}: ${e}`);
  const sig = st.sig?.count ? ` · <span title="ลายเซ็นตรวจจับที่ดึงมาอัปเดตตัวตรวจจับอัตโนมัติจาก nuclei-templates">🛡️ ดักการโจมตี CVE ใหม่ได้ ${fmtN(st.sig.count)} รายการ</span>` : '';
  $('#vuln-status').innerHTML = !st.enabled
    ? 'ปิดฟีดข่าวช่องโหว่ไว้ (config: vulnFeed.enabled)'
    : `${st.lastRun ? `อัปเดตล่าสุด ${esc(ago(st.lastRun))}` : 'ยังไม่เคยอัปเดต'} · ย้อนหลัง ${st.days} วัน · ข่าวจาก ${esc(st.rss.join(', ') || '-')}${sig}${
        errs.length ? ` <span class="bad">· โหลดไม่สำเร็จ: ${esc(errs.join(' · '))}</span>` : ''
      }`;
}

async function loadVulns() {
  const paged = vulnPaged();
  const q = new URLSearchParams({ view: vuln.view, q: vuln.q });
  if (paged) {
    q.set('sort', 'latest'); // ทั้งหมด = ข่าวการโจมตีล่าสุดก่อน
    q.set('limit', vuln.pageSize);
    q.set('offset', vuln.page * vuln.pageSize);
  } else {
    q.set('limit', vuln.limit);
  }
  let d;
  try {
    d = await api(`/api/vulns?${q}`);
  } catch {
    return;
  }
  vuln.data = d;
  renderVulnWatch(d);
  renderVulnStatus(d.status);
  const c = d.counts;
  $('#vuln-view').querySelectorAll('button').forEach((b) => {
    const n = { mine: c.mine, exploited: c.exploited, notable: c.notable }[b.dataset.view];
    b.textContent = `${{ mine: 'เกี่ยวกับระบบของฉัน', exploited: 'ถูกโจมตีจริง', notable: 'สำคัญ / ที่ต้องรู้' }[b.dataset.view]} (${fmtN(n)})`;
  });
  $('#vuln-new').hidden = !c.unreadMine;
  $('#vuln-new').textContent = `ใหม่ ${fmtN(c.unreadMine)}`;
  $('#vuln-read').hidden = !c.unreadMine;
  const list = $('#vuln-list');
  list.innerHTML = d.items.length
    ? d.items.map(vulnRow).join('')
    : `<div class="empty">${
        !d.status.lastRun ? (d.status.updating ? 'กำลังโหลดข้อมูลครั้งแรก… (NVD ใช้เวลาประมาณ 1 นาที)' : 'ยังไม่มีข้อมูล — กด "อัปเดตตอนนี้"')
        : vuln.q ? 'ไม่พบรายการที่ค้นหา'
        : vuln.view === 'mine' ? `ไม่มีช่องโหว่ใหม่ที่ตรงกับซอฟต์แวร์ที่เฝ้าในช่วง ${d.status.days} วันที่ผ่านมา`
        : vuln.view === 'notable' ? 'ยังไม่มีช่องโหว่สำคัญในช่วงนี้'
        : 'ไม่มีรายการ'
      }</div>`;
  // แท็บทั่วไป: ปุ่ม "แสดงเพิ่ม" · แท็บ "ทั้งหมด": แถบเปลี่ยนหน้า
  $('#vuln-more').hidden = paged || d.total <= d.items.length;
  $('#vuln-more').textContent = `แสดงเพิ่ม (เหลืออีก ${fmtN(d.total - d.items.length)})`;
  const pages = Math.max(1, Math.ceil(d.total / vuln.pageSize));
  if (vuln.page >= pages) {
    vuln.page = pages - 1;
    return loadVulns();
  }
  $('#vuln-pager').hidden = !paged || d.total === 0;
  const pageno = $('#vuln-pageno');
  pageno.max = pages;
  if (document.activeElement !== pageno) pageno.value = vuln.page + 1;
  $('#vuln-pagemax').textContent = fmtN(pages);
  $('#vuln-pagetotal').textContent = fmtN(d.total);
  $('#vuln-prev').disabled = vuln.page <= 0;
  $('#vuln-next').disabled = vuln.page >= pages - 1;
}

async function saveWatch(words) {
  try {
    await api('/api/vulns/watch', { method: 'POST', body: { words } });
  } catch (err) {
    toast({ title: 'บันทึกไม่สำเร็จ', body: err.message, color: 'var(--sev-critical)' });
  }
  loadVulns();
}

async function loadScans() {
  const r = await api('/api/scans');
  scanState.kb = r.kb;
  renderScanHistory(r.rows);
}

// เว็บที่เคยตรวจ (ไม่ซ้ำ ล่าสุดก่อน) -> ปุ่มกดตรวจซ้ำ + ตัวเลือกในช่อง URL
function renderSavedTargets(rows) {
  const seen = new Map();
  for (const s of rows) if (s.kind === 'check' && !seen.has(s.target)) seen.set(s.target, s);
  const list = [...seen.values()];
  $('#scan-targets').innerHTML = list.map((s) => `<option value="${esc(s.target)}"></option>`).join('');
  $('#scan-saved').innerHTML = list.length
    ? `<span class="hint">ตรวจซ้ำ:</span>` +
      list
        .slice(0, 10)
        .map((s) => `<button type="button" class="chip" data-recheck="${esc(s.target)}" title="ตรวจ ${esc(s.target)} อีกครั้ง (ล่าสุด ${esc(ago(s.ts))})"><span class="g ${esc(s.grade)}">${esc(s.grade)}</span><span class="u">${esc(s.target.replace(/^https?:\/\//, ''))}</span></button>`)
        .join('')
    : '';
}

function renderScanHistory(rows) {
  renderSavedTargets(rows);
  const el = $('#scan-history');
  if (!rows.length) {
    el.innerHTML = '<div class="hint">ยังไม่เคยตรวจ — ใส่ URL แล้วกด "ตรวจ"</div>';
    return;
  }
  el.innerHTML = `<div class="table-wrap"><table class="tbl"><thead><tr><th>เวลา</th><th>เว็บ</th><th>วิธี</th><th>เกรด</th><th class="hide-sm">ปัญหา</th><th></th></tr></thead><tbody>
    ${rows
      .map(
        (s) => `<tr data-scan="${s.id}" class="${scanState.current?.id === s.id ? 'sel' : ''}">
        <td class="time" title="${esc(fullTime(s.ts))}">${ago(s.ts)}</td>
        <td class="path mono">${esc(s.target)}</td>
        <td>${KIND_TH[s.kind] || s.kind}</td>
        <td><b>${esc(s.grade)}</b> <span class="muted">${s.score}</span></td>
        <td class="hide-sm">${['high', 'medium', 'low'].filter((k) => s.counts[k]).map((k) => `${scanBadge(k)} ${s.counts[k]}`).join(' &nbsp;') || '<span class="muted">ไม่มี</span>'}</td>
        <td class="num" style="white-space:nowrap">${s.kind === 'check' ? `<button class="btn small" data-recheck="${esc(s.target)}" title="ตรวจอีกครั้ง">ตรวจซ้ำ</button> ` : ''}<button class="btn small" data-del-scan="${s.id}" title="ลบ">ลบ</button></td></tr>`,
      )
      .join('')}</tbody></table></div>`;
}

function refLinks(f) {
  const refs = f.refs || scanState.kb[f.id]?.refs || (f.attack && state.defense[f.attack]?.refs) || [];
  if (!refs.length) return '';
  return `<div><b>อ้างอิง</b><ul class="refs">${refs.map((r) => `<li><a href="${esc(r)}" target="_blank" rel="noopener">${esc(r.replace(/^https?:\/\//, ''))}</a></li>`).join('')}</ul></div>`;
}

function fixBlock(id, f) {
  const kb = scanState.kb[id];
  if (f.defend?.length) return `<div><b>วิธีป้องกัน</b><ul>${f.defend.map((d) => `<li>${esc(d)}</li>`).join('')}</ul></div>`;
  if (kb && (kb.nextjs || kb.iis)) {
    return `<div><b>วิธีแก้</b>
      <div class="fix-tabs" role="tablist"><button type="button" class="on" data-fix="nextjs">Next.js</button><button type="button" data-fix="iis">IIS / ASP.NET</button></div>
      <div class="cmd"><pre class="code mono" data-fix-nextjs="${esc(kb.nextjs)}" data-fix-iis="${esc(kb.iis)}">${esc(kb.nextjs)}</pre><button type="button" class="btn small" data-copy-fix>คัดลอก</button></div></div>`;
  }
  if (f.fix) return `<div><b>วิธีแก้${f.templateId ? ' (จาก nuclei)' : f.zapName ? ' (จาก ZAP)' : ''}</b><div class="hint">${esc(f.fix)}</div></div>`;
  return '';
}

function renderScan(s) {
  scanState.current = s;
  const issues = s.findings.filter((f) => f.severity !== 'pass');
  const passes = s.findings.filter((f) => f.severity === 'pass');
  const cmp = s.meta?.compare;
  const kbWhy = (f) => f.why || scanState.kb[f.id]?.why || '';
  const gradeNote = { A: 'ดีมาก', B: 'ดี มีจุดเล็กน้อยควรปรับ', C: 'พอใช้ ควรแก้ข้อระดับกลาง', D: 'ควรแก้โดยเร็ว', F: 'มีปัญหาร้ายแรง แก้ก่อนใช้งานจริง' }[s.grade];

  $('#scan-result').innerHTML = `
    <div class="scan-head">
      <div class="grade ${esc(s.grade)}">${esc(s.grade)}</div>
      <div class="t"><b class="mono">${esc(s.target)}</b>
        <div class="hint">${s.kind === 'session' ? `เฝ้าขณะใช้งาน ${Math.max(1, Math.round((s.meta?.durationMs || 0) / 60000))} นาที · ${fmtN(s.meta?.pages?.filter((p) => p.kind === 'page').length)} หน้า · ${fmtN(s.meta?.requests)} คำขอ · การโจมตีที่ตรวจพบ ${fmtN(s.meta?.attacks)} ครั้ง` : s.kind === 'zap' ? `จากรายงาน ZAP${s.meta?.generated ? ' · สร้างเมื่อ ' + esc(s.meta.generated) : ''}` : s.kind === 'exploit' ? `⚡ ยิงทดสอบ active ด้วย ${esc(s.meta?.engine || 'nuclei')} · ${s.counts.high ? `ยืนยันเจาะได้ ${fmtN(s.counts.high + (s.counts.medium || 0))} จุด` : 'ไม่พบช่องโหว่ที่เจาะได้'}` : `ตรวจโดย Sentinel · HTTP ${esc(s.meta?.status)}${s.meta?.chain?.length > 1 ? ` · redirect ${s.meta.chain.length - 1} ครั้ง` : ''}`} · ${esc(fullTime(s.ts))}</div>
        <div class="hint">คะแนน ${s.score}/100 — ${esc(gradeNote)}</div></div>
      <a class="btn" href="/report/scan/${s.id}${state.token ? `?token=${encodeURIComponent(state.token)}` : ''}" target="_blank" rel="noopener">🖨 พิมพ์รายงาน</a>
      ${s.kind === 'check' ? `<button type="button" class="btn" data-recheck="${esc(s.target)}">↻ ตรวจอีกครั้ง</button>` : ''}
      <div class="scan-counts">${['high', 'medium', 'low', 'info', 'pass'].map((k) => `<span>${scanBadge(k)} ${s.counts[k] || 0}</span>`).join('')}</div>
    </div>
    ${
      cmp
        ? `<div class="compare">เทียบกับการตรวจครั้งก่อนของเว็บนี้:
          ${cmp.fixed.length ? `<span class="ok">แก้แล้ว ${cmp.fixed.length} ข้อ</span> (${cmp.fixed.map(esc).join(', ')})` : 'ยังไม่มีข้อที่แก้เพิ่ม'}
          ${cmp.added.length ? ` · <span class="bad">พบใหม่ ${cmp.added.length} ข้อ</span> (${cmp.added.map(esc).join(', ')})` : ''}
          · ยังเหลือ ${cmp.remaining} ข้อ</div>`
        : ''
    }
    <div class="findings">
      ${
        issues
          .map(
            (f) => `<details class="finding">
          <summary>${scanBadge(f.severity)}<span><b>${esc(f.title)}</b>${f.cves?.some((c) => c.kev) ? ' ' + kevBadge(true) : ''}${f.zapName && f.zapName !== f.title ? ` <span class="hint">· ${esc(f.zapName)}</span>` : ''}</span><span class="d">${esc(f.detail || '')}</span></summary>
          <div class="body">
            ${kbWhy(f) ? `<div><b>ทำไมต้องสนใจ</b><div>${esc(kbWhy(f))}</div></div>` : ''}
            ${f.urls?.length ? `<div><b>พบที่</b><ul class="mono">${f.urls.map((u) => `<li>${esc(u)}</li>`).join('')}${f.count > f.urls.length ? `<li>…อีก ${f.count - f.urls.length} จุด</li>` : ''}</ul></div>` : ''}
            ${f.kevRaisedFrom ? `<div class="hint">ปรับจากระดับ${esc(SCAN_TH[f.kevRaisedFrom] || f.kevRaisedFrom)}เป็นระดับสูง เพราะมี CVE ที่ CISA ยืนยันว่าถูกโจมตีจริง — ควรแก้ข้อนี้ก่อน</div>` : ''}
            ${cveBlock(f.cves, f.kevLoaded, s.kind === 'session' ? 'CVE ที่การโจมตีแบบนี้พยายามใช้ — เว็บไม่ได้มีช่องโหว่นี้เสมอไป' : '')}
            ${fixBlock(f.id, f)}
            ${refLinks(f)}
          </div></details>`,
          )
          .join('') || '<div class="hint">ไม่พบปัญหา 🎉</div>'
      }
    </div>
    ${s.kind === 'session' && s.meta?.pages?.length ? `<details class="passes"><summary>หน้าที่เปิดระหว่างเฝ้า ${s.meta.pages.length} รายการ</summary><ul class="mono">${s.meta.pages.map((p) => `<li style="list-style:none">${esc(p.method)} ${esc(p.path)} → ${esc(p.status)} <span class="muted">×${p.count}</span></li>`).join('')}</ul></details>` : ''}
    ${passes.length ? `<details class="passes"><summary>ผ่านแล้ว ${passes.length} ข้อ</summary><ul>${passes.map((f) => `<li>${esc(f.title)}</li>`).join('')}</ul></details>` : ''}`;
}

let scanning = false;
async function runCheck(target) {
  if (scanning) return;
  scanning = true;
  $('#scan-url').value = target;
  const btns = [$('#scan-go'), ...document.querySelectorAll('[data-recheck]')];
  btns.forEach((b) => (b.disabled = true));
  $('#scan-go').textContent = 'กำลังตรวจ…';
  try {
    const s = await api('/api/scan/check', { method: 'POST', body: { url: target } });
    renderScan(s);
    storage(() => localStorage.setItem('sentinel-scan-url', s.target));
    await loadScans();
  } catch (err) {
    toast({ title: 'ตรวจไม่สำเร็จ', body: err.message, color: 'var(--sev-critical)' });
  } finally {
    scanning = false;
    document.querySelectorAll('[data-recheck]').forEach((b) => (b.disabled = false));
    $('#scan-go').disabled = false;
    $('#scan-go').textContent = 'ตรวจ';
  }
}

$('#scan-form').addEventListener('submit', (e) => {
  e.preventDefault();
  runCheck($('#scan-url').value);
});
// ปุ่ม "ตรวจซ้ำ" ทุกที่ในการ์ด (ปุ่มเว็บที่เคยตรวจ / หัวผลตรวจ / แถวในประวัติ)
$('#scan-card').addEventListener('click', (e) => {
  const re = e.target.closest('[data-recheck]');
  if (!re) return;
  e.stopPropagation();
  runCheck(re.dataset.recheck);
});

/* ---------- ⚡ ยิงทดสอบช่องโหว่ (active) ---------- */
let exploitState = { running: false };
async function loadExploit() {
  const body = $('#exploit-body');
  if (!body) return;
  let st;
  try {
    st = await api('/api/exploit');
  } catch {
    return;
  }
  exploitState.running = Boolean(st.running);
  if (!st.enabled) {
    body.innerHTML = `<div class="hint">ปิดการยิงทดสอบไว้ — เปิดด้วย <span class="mono">"exploit": { "enabled": true }</span> ใน <span class="mono">config.json</span> แล้วใส่ staging ของคุณใน <span class="mono">allowedTargets</span></div>`;
    return;
  }
  if (!st.nuclei.found) {
    body.innerHTML = `<div class="callout"><b>ยังไม่พบ nuclei บนเครื่องนี้</b> (เป็น engine ที่ใช้ยิงจริง) — ติดตั้งก่อนด้วยวิธีใดวิธีหนึ่ง:
      <div class="cmd"><pre class="code mono">winget install ProjectDiscovery.nuclei</pre><button class="btn small" data-copy="winget install ProjectDiscovery.nuclei">คัดลอก</button></div>
      <div class="cmd"><pre class="code mono">go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest</pre><button class="btn small" data-copy="go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest">คัดลอก</button></div>
      หรือดาวน์โหลดไฟล์ exe จาก <a href="https://github.com/projectdiscovery/nuclei/releases" target="_blank" rel="noopener noreferrer">GitHub releases</a> แล้วชี้ path ด้วย <span class="mono">exploit.nucleiPath</span> · ติดตั้งแล้วกด <button type="button" class="btn small" id="exploit-recheck">ตรวจอีกครั้ง</button></div>`;
    return;
  }
  const allow = st.allowedTargets || [];
  body.innerHTML = `
    <div class="hint">engine: nuclei ${esc(st.nuclei.version)} · ระดับ ${esc(st.config.severity)}${st.config.onlyFeedCves ? ' · เฉพาะ CVE ในฟีด' : ''} · ${st.config.rateLimit}/วิ · หยุดใน ${st.config.timeoutMin} นาที</div>
    ${allow.length ? '' : '<div class="danger-note" style="margin-top:8px">ยังไม่ได้ตั้ง <span class="mono">allowedTargets</span> — เพิ่ม host ของ staging ก่อนถึงจะยิงได้</div>'}
    <form class="inline-form" id="exploit-form" style="margin-top:10px">
      <input id="exploit-target" list="exploit-allow" placeholder="เป้าหมาย เช่น http://staging.myapp.local" aria-label="เป้าหมายที่จะยิง" ${allow.length ? '' : 'disabled'} required>
      <datalist id="exploit-allow">${allow.map((a) => `<option value="${esc(a)}">`).join('')}</datalist>
      <button class="btn danger" id="exploit-go" ${allow.length && !exploitState.running ? '' : 'disabled'}>${exploitState.running ? 'กำลังยิง…' : '⚡ ยิงทดสอบ'}</button>
      ${exploitState.running ? '<button type="button" class="btn" id="exploit-stop">หยุด</button>' : ''}
    </form>
    <label class="confirm-line"><input type="checkbox" id="exploit-confirm"> ฉันยืนยันว่าได้รับอนุญาตให้ทดสอบระบบนี้ (staging/UAT ของเรา หรือได้รับความยินยอมเป็นลายลักษณ์อักษร)</label>
    ${exploitState.running ? `<div class="exploit-run"><span class="dot"></span> กำลังยิง <b>${esc(st.running.target)}</b> — อาจใช้เวลาหลายนาที ผลจะมาที่ "ประวัติการตรวจ" ด้านบนเมื่อเสร็จ</div>` : ''}`;
}

async function runExploit(target) {
  if (!$('#exploit-confirm')?.checked) return toast({ title: 'ต้องยืนยันสิทธิ์ก่อน', body: 'ติ๊กยืนยันว่าได้รับอนุญาตให้ทดสอบระบบนี้', color: 'var(--sev-high)' });
  const go = $('#exploit-go');
  if (go) {
    go.disabled = true;
    go.textContent = 'กำลังยิง…';
  }
  try {
    const scan = await api('/api/exploit/run', { method: 'POST', body: { target, confirm: true } });
    toast({ title: scan.counts.high ? `พบช่องโหว่ที่เจาะได้ ${scan.counts.high} จุด` : 'ไม่พบช่องโหว่ที่เจาะได้ 👍', body: esc(scan.target), color: scan.counts.high ? 'var(--sev-critical)' : 'var(--good)' });
    await loadScans();
    const full = await api(`/api/scans/${scan.id}`);
    renderScan(full);
    $('#scan-result').scrollIntoView({ behavior: 'smooth' });
  } catch (err) {
    toast({ title: 'ยิงทดสอบไม่สำเร็จ', body: err.message, color: 'var(--sev-critical)' });
  } finally {
    loadExploit();
  }
}

$('#exploit-card').addEventListener('click', (e) => {
  if (e.target.closest('#exploit-recheck')) return loadExploit();
  if (e.target.closest('#exploit-stop')) return void api('/api/exploit/stop', { method: 'POST' }).then(loadExploit);
  const copy = e.target.closest('[data-copy]');
  if (copy) {
    navigator.clipboard?.writeText(copy.dataset.copy);
    toast({ title: 'คัดลอกแล้ว', color: 'var(--good)' });
  }
});
$('#exploit-card').addEventListener('submit', (e) => {
  if (e.target.id !== 'exploit-form') return;
  e.preventDefault();
  const t = $('#exploit-target').value.trim();
  if (t) runExploit(t);
});

async function importZap(file) {
  if (!file) return;
  if (file.size > 25 * 1024 * 1024) return toast({ title: 'ไฟล์ใหญ่เกินไป', body: 'รองรับไม่เกิน 25 MB' });
  try {
    const s = await api('/api/scan/zap', { method: 'POST', body: { content: await file.text() } });
    renderScan(s);
    loadScans();
    toast({ title: 'นำเข้ารายงาน ZAP แล้ว', body: s.target, color: 'var(--accent)' });
  } catch (err) {
    toast({ title: 'นำเข้าไม่สำเร็จ', body: err.message, color: 'var(--sev-critical)' });
  }
}
$('#zap-file').addEventListener('change', (e) => {
  importZap(e.target.files[0]);
  e.target.value = '';
});
const drop = $('#zap-drop');
drop.addEventListener('dragover', (e) => {
  e.preventDefault();
  drop.classList.add('over');
});
drop.addEventListener('dragleave', () => drop.classList.remove('over'));
drop.addEventListener('drop', (e) => {
  e.preventDefault();
  drop.classList.remove('over');
  importZap(e.dataTransfer.files[0]);
});

$('#kev-status').addEventListener('click', async (e) => {
  const b = e.target.closest('#kev-refresh');
  if (!b) return;
  b.disabled = true;
  b.textContent = 'กำลังโหลด…';
  const k = await api('/api/kev/refresh', { method: 'POST' }).catch((err) => ({ error: err.message }));
  if (k.error) toast({ title: 'อัปเดตรายการ CISA KEV ไม่สำเร็จ', body: k.error, color: 'var(--sev-critical)' });
  else toast({ title: `อัปเดตรายการ CISA KEV แล้ว (${fmtN(k.count)} รายการ)`, color: 'var(--good)' });
  loadKevStatus();
});

$('#vuln-view').addEventListener('click', (e) => {
  const b = e.target.closest('button[data-view]');
  if (!b) return;
  vuln.view = b.dataset.view;
  vuln.limit = 50;
  vuln.page = 0;
  $('#vuln-view').querySelectorAll('button').forEach((x) => x.classList.toggle('on', x === b));
  loadVulns();
});
let vulnQTimer;
$('#vuln-q').addEventListener('input', (e) => {
  clearTimeout(vulnQTimer);
  vulnQTimer = setTimeout(() => {
    vuln.q = e.target.value;
    vuln.limit = 50;
    vuln.page = 0;
    loadVulns();
  }, 250);
});
$('#vuln-more').addEventListener('click', () => {
  vuln.limit += 100;
  loadVulns();
});
$('#vuln-prev').addEventListener('click', () => {
  if (vuln.page > 0) {
    vuln.page--;
    loadVulns();
  }
});
$('#vuln-next').addEventListener('click', () => {
  vuln.page++;
  loadVulns();
});
// พิมพ์เลขหน้าแล้วกระโดดไป (จำกัดอยู่ในช่วง 1..จำนวนหน้า)
function gotoVulnPage() {
  const el = $('#vuln-pageno');
  const pages = Math.max(1, Number(el.max) || 1);
  const n = Math.min(pages, Math.max(1, Math.round(Number(el.value) || 1)));
  el.value = n;
  if (n - 1 !== vuln.page) {
    vuln.page = n - 1;
    loadVulns();
  }
}
$('#vuln-pageno').addEventListener('change', gotoVulnPage);
$('#vuln-pageno').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') {
    e.preventDefault();
    gotoVulnPage();
  }
});
$('#vuln-refresh').addEventListener('click', async () => {
  const st = await api('/api/vulns/refresh', { method: 'POST' }).catch((err) => ({ error: err.message }));
  if (st.error) toast({ title: 'อัปเดตข่าวช่องโหว่ไม่สำเร็จ', body: st.error, color: 'var(--sev-critical)' });
  else renderVulnStatus(st);
});
$('#vuln-read').addEventListener('click', async () => {
  await api('/api/vulns/read', { method: 'POST' }).catch(() => {});
  loadVulns();
});
$('#vuln-watch').addEventListener('click', (e) => {
  const b = e.target.closest('[data-unwatch]');
  if (!b || !vuln.data) return;
  saveWatch(vuln.data.watch.filter((_, i) => i !== Number(b.dataset.unwatch)));
});
$('#vuln-watch').addEventListener('submit', (e) => {
  e.preventDefault();
  const w = e.target.elements.w.value.trim();
  if (w && vuln.data) saveWatch([...vuln.data.watch, w]);
});

$('#scan-history').addEventListener('click', async (e) => {
  const del = e.target.closest('[data-del-scan]');
  if (del) {
    e.stopPropagation();
    if (!confirm('ลบผลการตรวจนี้?')) return;
    await api(`/api/scans/${del.dataset.delScan}`, { method: 'DELETE' });
    if (scanState.current?.id === Number(del.dataset.delScan)) {
      scanState.current = null;
      $('#scan-result').innerHTML = '';
    }
    return loadScans();
  }
  const row = e.target.closest('[data-scan]');
  if (row && !e.target.closest('[data-recheck]')) {
    renderScan(await api(`/api/scans/${row.dataset.scan}`));
    loadScans();
  }
});

$('#scan-result').addEventListener('click', async (e) => {
  const tab = e.target.closest('[data-fix]');
  if (tab) {
    const box = tab.closest('div');
    box.querySelectorAll('[data-fix]').forEach((b) => b.classList.toggle('on', b === tab));
    const pre = box.parentElement.querySelector('pre');
    pre.textContent = pre.dataset[tab.dataset.fix === 'iis' ? 'fixIis' : 'fixNextjs'];
    return;
  }
  const cp = e.target.closest('[data-copy-fix]');
  if (cp) {
    try {
      await navigator.clipboard.writeText(cp.previousElementSibling.textContent);
      cp.textContent = 'คัดลอกแล้ว ✓';
      setTimeout(() => (cp.textContent = 'คัดลอก'), 1500);
    } catch {
      toast({ title: 'คัดลอกไม่สำเร็จ', body: 'เลือกข้อความแล้วกด Ctrl+C แทน' });
    }
  }
});

{
  const saved = storage(() => localStorage.getItem('sentinel-scan-url'));
  if (saved) $('#scan-url').value = saved;
}

/* ---------- เฝ้าขณะใช้งาน ---------- */
let session = { active: false };

function renderSession() {
  const el = $('#scan-live');
  const st = session;
  $('#session-start').hidden = st.active;
  if (!st.active) {
    el.hidden = true;
    el.innerHTML = '';
    return;
  }
  el.hidden = false;
  const statusCls = (s) => (s >= 500 ? 'st err' : 'st');
  el.innerHTML = `
    <div class="live-top"><span class="dot"></span><b>กำลังเฝ้า</b> <span class="mono">${esc(st.target)}</span>
      <span class="hint">· เริ่ม ${esc(ago(st.startedAt))}</span><div class="spacer"></div>
      <button type="button" class="btn danger" id="session-stop">■ หยุดและสรุปผล</button></div>
    <div class="live-url">เปิดเว็บผ่านลิงก์นี้ แล้วใช้งานตามปกติ (กดเมนู กรอกฟอร์ม ล็อกอิน):
      <a class="mono" href="${esc(st.url)}" target="_blank" rel="noopener">${esc(st.url)}</a>
      <button type="button" class="btn small" data-copy-live="${esc(st.url)}">คัดลอก</button></div>
    <div class="live-stats"><span><b>${fmtN(st.pageCount)}</b>หน้า</span><span><b>${fmtN(st.requests)}</b>คำขอ</span>
      <span><b>${fmtN(st.attacks)}</b>การโจมตีที่ตรวจพบ</span><span><b>${fmtN(st.issues.length)}</b>ปัญหา</span></div>
    <div class="live-cols">
      <div><div class="hint">ปัญหาที่พบระหว่างใช้งาน</div><ul>${
        st.issues.map((i) => `<li>${scanBadge(i.severity)}<span class="p">${esc(i.title)}</span><span class="st">${i.count} หน้า</span></li>`).join('') || '<li class="hint">ยังไม่พบ — ลองเปิดหลายๆ หน้า</li>'
      }</ul>
      ${st.attackList.length ? `<div class="hint" style="margin-top:8px">การโจมตีที่ตรวจพบล่าสุด</div><ul>${st.attackList.map((a) => `<li>${sevBadge(a.severity)}<span class="p">${esc(label(a.type))} · <span class="mono">${esc(a.method)} ${esc(a.path)}</span></span><span class="${statusCls(a.status)}">${esc(a.status ?? '-')}</span></li>`).join('')}</ul>` : ''}</div>
      <div><div class="hint">หน้าที่เปิดล่าสุด</div><ul>${
        st.recent.map((p) => `<li><span class="p mono">${esc(p.method)} ${esc(p.path)}</span><span class="${statusCls(p.status)}">${esc(p.status)}</span></li>`).join('') || '<li class="hint">ยังไม่มี — กดลิงก์ด้านบนเพื่อเปิดเว็บ</li>'
      }</ul></div>
    </div>
    <div class="hint">ถ้าเว็บเรียก API ที่อยู่คนละพอร์ต/โดเมน (เช่น :8080) แล้วข้อมูลไม่ขึ้น แปลว่า API อนุญาตเฉพาะ origin เดิม (CORS) — ให้เพิ่ม ${esc(new URL(st.url).origin)} ชั่วคราวตอนทดสอบ</div>`;
}

$('#session-start').addEventListener('click', async () => {
  const btn = $('#session-start');
  btn.disabled = true;
  try {
    session = await api('/api/session/start', { method: 'POST', body: { url: $('#scan-url').value } });
    renderSession();
    window.open(session.url, '_blank', 'noopener');
  } catch (err) {
    toast({ title: 'เริ่มเฝ้าไม่ได้', body: err.message, color: 'var(--sev-critical)' });
  } finally {
    btn.disabled = false;
  }
});

$('#scan-live').addEventListener('click', async (e) => {
  const cp = e.target.closest('[data-copy-live]');
  if (cp) {
    try {
      await navigator.clipboard.writeText(cp.dataset.copyLive);
      cp.textContent = 'คัดลอกแล้ว ✓';
    } catch {}
    return;
  }
  if (e.target.closest('#session-stop')) {
    const saved = await api('/api/session/stop', { method: 'POST' });
    session = { active: false };
    renderSession();
    if (saved.id) {
      renderScan(saved);
      loadScans();
    }
  }
});

async function loadSession() {
  if (scoped()) return; // เซสชันเฝ้าเว็บใช้ร่วมกันทั้งระบบ
  session = await api('/api/session');
  renderSession();
}
setInterval(() => session.active && renderSession(), 30_000); // อัปเดต "เริ่ม … ที่แล้ว"

/* ---------- เชื่อมต่อ server (agent) ---------- */
let collector = null;
let chosenIp = storage(() => localStorage.getItem('sentinel-collector-ip')) || '';

async function loadCollector() {
  collector = await api('/api/collector');
  renderCollector();
  if (can('agents')) loadKeys().catch(() => {});
}

function psQuote(s) {
  return `'${String(s).replace(/'/g, "''")}'`;
}

// ที่อยู่ที่ agent บน server ใช้ส่งข้อมูลกลับมา: collector.publicUrl ถ้าตั้งไว้ ไม่งั้นใช้ IP ที่เลือก
function collectorUrl() {
  const c = collector;
  if (!c) return '';
  if (c.publicUrl) return c.publicUrl.replace(/\/+$/, '');
  return `${c.tls ? 'https' : 'http'}://${chosenIp || '<IP เครื่องนี้>'}:${c.port}`;
}
// agent เป็นไฟล์ .exe (ข้างในฝังสคริปต์ PowerShell ตัวทำงานไว้) — รันจาก PowerShell / cmd แบบ Administrator
const agentCmd = (url, key) => `.\\sentinel-agent.exe -Collector ${url} -ApiKey ${psQuote(key)}`;
// คำสั่งสำหรับไฟล์ที่ฝังค่าไว้แล้ว
const shortCmd = (file, arg) => `.\\${file} ${arg}`;
const agentFileName = (customer, id) => {
  const slug = String(customer || '').normalize('NFKD').replace(/[^A-Za-z0-9]+/g, '-').replace(/^-+|-+$/g, '').toLowerCase().slice(0, 30);
  return customer ? `sentinel-agent-${slug || `customer-${id}`}.exe` : 'sentinel-agent.exe';
};

/* agent ที่ตั้งค่าแล้ว: ต่อท้ายไฟล์ sentinel-agent.exe ด้วยที่อยู่ Sentinel + API key — สร้างในเบราว์เซอร์นี้
   (server เก็บ key ของลูกค้าแค่เป็น hash จึงสร้างไฟล์ที่มี key ให้ไม่ได้ — key เต็มมีแค่ตอนสร้าง)
   รูปแบบท้ายไฟล์: [บรรทัด key=base64(UTF-8)] [ความยาว int32 LE] ["SNTAGCFG"] — ดู agent/launcher/SentinelAgent.cs */
let agentTemplate = null;
async function buildAgent({ url, key, customer }) {
  if (!url || /[<>\s'"]/.test(url) || !/^https?:\/\//.test(url)) throw new Error('ยังไม่รู้ที่อยู่ของ Sentinel — เลือก IP หรือตั้ง collector.publicUrl ก่อน');
  if (!key || /[\r\n]/.test(key)) throw new Error('ไม่มี API key');
  if (!agentTemplate) {
    const r = await fetch('/agent/sentinel-agent.exe', { cache: 'no-store' });
    if (!r.ok) throw new Error(`โหลดไฟล์ agent ไม่ได้ (${r.status})`);
    agentTemplate = new Uint8Array(await r.arrayBuffer());
    if (agentTemplate[0] !== 0x4d || agentTemplate[1] !== 0x5a) throw new Error('ไฟล์ agent บน server ไม่ถูกต้อง');
  }
  const b64 = (v) => {
    let bin = '';
    for (const b of new TextEncoder().encode(String(v))) bin += String.fromCharCode(b);
    return btoa(bin);
  };
  const body = new TextEncoder().encode(`collector=${b64(url)}\napiKey=${b64(key)}\ncustomer=${b64(customer || '')}\n`);
  const tail = new Uint8Array(12);
  new DataView(tail.buffer).setInt32(0, body.length, true);
  tail.set(new TextEncoder().encode('SNTAGCFG'), 4);
  return new Blob([agentTemplate, body, tail], { type: 'application/octet-stream' });
}

async function downloadAgent({ key, customer, id }) {
  const blob = await buildAgent({ url: collectorUrl(), key, customer });
  await api('/api/keys/download', { method: 'POST', body: { customer: customer || '' } }).catch(() => {}); // บันทึกลง audit log
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = agentFileName(customer, id);
  document.body.appendChild(link);
  link.click();
  link.parentNode.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(link.href), 10_000);
  toast({ title: `ดาวน์โหลด ${link.download} แล้ว`, body: 'ไฟล์นี้มี API key — ห้ามใส่ใน Git · ติดตั้งเสร็จแล้วลบทิ้งได้', color: 'var(--accent)' });
}

function renderCollector() {
  const c = collector;
  if (!c) return;
  const btn = $('#collector-toggle');
  btn.hidden = false;
  btn.textContent = c.enabled ? 'ปิดการรับข้อมูล' : 'เปิดรับข้อมูลจาก server';
  btn.className = c.enabled ? 'btn' : 'btn danger';
  const body = $('#agents-body');

  const shown = c.agents.filter((a) => inView(a.customer));
  const agentsTable = shown.length
    ? `<div class="table-wrap"><table class="tbl" style="margin-top:6px">
        <thead><tr><th>ชื่อ</th><th>สถานะ</th><th class="hide-sm">เครื่อง</th><th class="hide-sm">IP</th><th>ติดต่อล่าสุด</th><th class="num">log ที่ได้รับ</th><th></th></tr></thead><tbody>
        ${shown
          .map(
            (a) => `<tr style="cursor:default"><td>${a.customer ? `<span class="chip" title="ลูกค้า (ตาม API key)">${esc(a.customer)}</span> <b>${esc(a.name.slice(a.customer.length + 1))}</b>` : `<b>${esc(a.name)}</b>`} <span class="hint">v${esc(a.version)}</span><div class="hint hide-sm mono">${esc(a.status?.file || a.status?.logDir || '')}</div>${agentFeatures(a)}</td>
            <td>${a.online ? '<span class="status-on">● ออนไลน์</span>' : a.removed ? '<span class="status-off">● ถูกถอนแล้ว</span>' : '<span class="status-off">● ขาดการติดต่อ</span>'}</td>
            <td class="hide-sm">${esc(a.host)}</td><td class="hide-sm mono">${esc(a.ip)}</td>
            <td class="time">${ago(a.lastSeen)}</td><td class="num">${fmtN(a.linesTotal)} บรรทัด</td>
            <td class="num"><button class="btn small" data-remove-agent="${esc(a.name)}">ลบ</button></td></tr>`,
          )
          .join('')}</tbody></table></div>`
    : '';

  if (!c.enabled) {
    if (scoped()) return void (body.innerHTML = `<p style="margin:0 0 10px">ตอนนี้ปิดรับข้อมูลจาก server อยู่ — ให้ admin เปิดก่อน</p>${agentsTable}`);
    body.innerHTML = `<p style="margin:0 0 10px">เมื่อเปิด เครื่องนี้จะรอรับ log จาก server ที่พอร์ต <b>${c.port}</b> (ต้องมี API key ถึงจะส่งได้) — แดชบอร์ดยังเปิดดูได้เฉพาะเครื่องนี้เหมือนเดิม</p>${agentsTable}`;
    return;
  }

  const addrs = c.addresses;
  if (!addrs.some((a) => a.address === chosenIp)) chosenIp = (addrs.find((a) => /^(192\.168|10\.|172\.(1[6-9]|2\d|3[01]))\./.test(a.address) && !/vEthernet|WSL|VirtualBox|VMware/i.test(a.iface)) || addrs[0] || {}).address || '';
  const url = collectorUrl();
  // key กลางส่งมาเฉพาะคนที่มีสิทธิ์ และเมื่อยังเปิดใช้ key กลางอยู่ — ไม่งั้นใช้คำสั่งที่ได้ตอนสร้าง key ของลูกค้า
  const whyNoKey = scoped() && can('agents') ? '' : c.sharedKey ? 'เฉพาะผู้ที่มีสิทธิ์จัดการ agent' : 'ปิด key กลางอยู่ —';
  const noKeyCmd = (what) => `<div class="hint">${whyNoKey} ใช้คำสั่ง${what}ที่ได้ตอน <b>สร้าง API key ของลูกค้า</b> ด้านล่าง</div>`;
  const base = agentCmd(url, c.apiKey);
  const cmdTest = `${base} -Test`;
  const cmdInstall = `${base} -Install`;
  const fw = `New-NetFirewallRule -DisplayName "Sentinel collector" -Direction Inbound -Protocol TCP -LocalPort ${c.port} -RemoteAddress <IP ของ server> -Action Allow`;

  body.innerHTML = `
    <p style="margin:0 0 14px">${c.listening ? `<span class="status-on">● กำลังรอรับข้อมูลที่พอร์ต ${c.port}</span>` : `<span class="status-off">● เปิดพอร์ต ${c.port} ไม่ได้${c.error ? ': ' + esc(c.error) : ''}</span>`}</p>
    <ol class="steps">
      ${
        c.publicUrl
          ? `<li><span class="s-title">agent จะส่งข้อมูลมาที่ <span class="mono">${esc(c.publicUrl)}</span></span>
        <span class="s-note">ตั้งไว้ใน <span class="mono">collector.publicUrl</span> ของ config.json</span></li>`
          : `<li><span class="s-title">เลือก IP ของเครื่องนี้ที่ server มองเห็น</span>
        <span class="s-note">ปกติคือ IP วง Wi-Fi/LAN ของบริษัท (มักขึ้นต้นด้วย 192.168. หรือ 10.) · ถ้า server อยู่นอกบริษัท ให้ตั้ง <span class="mono">collector.publicUrl</span> เป็นชื่อโดเมน HTTPS</span>
        <div><select id="collector-ip">${addrs.map((a) => `<option value="${esc(a.address)}" ${a.address === chosenIp ? 'selected' : ''}>${esc(a.address)} — ${esc(a.iface)}</option>`).join('') || '<option>ไม่พบ IP</option>'}</select></div></li>`
      }
      <li><span class="s-title">ดาวน์โหลด agent ที่ตั้งค่าแล้ว แล้วคัดลอกไปไว้บน server</span>
        <span class="s-note">ไฟล์ <b>.exe</b> ไฟล์เดียว <b>ฝังที่อยู่ของ Sentinel และ API key ไว้แล้ว</b> ไม่ต้องพิมพ์อะไร · อ่านอย่างเดียว ไม่แก้ไขอะไรบน server<br>
          ⚠️ ไฟล์นี้มี API key — <b>ห้ามใส่ใน Git / ห้ามส่งต่อ</b> · ติดตั้งเสร็จแล้วลบทิ้งได้ (agent ย้ายตัวเองไปไว้ที่ <span class="mono">C:\\ProgramData\\SentinelAgent\\</span> ซึ่งจำกัดสิทธิ์แล้ว)</span>
        <div>${
          c.apiKey
            ? `<button type="button" class="btn primary" data-agent-dl="shared">⬇ ดาวน์โหลด agent ที่ตั้งค่าแล้ว</button>`
            : `<span class="hint">${whyNoKey} สร้าง <b>API key ของลูกค้า</b> ด้านล่าง แล้วกดดาวน์โหลด agent ที่ตั้งค่าแล้วของลูกค้ารายนั้น</span>`
        }</div></li>
      <li><span class="s-title">บน server: <b>ดับเบิลคลิกไฟล์</b> → กด Yes ที่ Windows ถามสิทธิ์ Administrator</span>
        <span class="s-note">agent จะทดสอบการเชื่อมต่อ (ควรขึ้น <b>OK - Sentinel answered</b>) แล้วติดตั้งให้ทำงานเบื้องหลัง <b>เริ่มเองทุกครั้งที่ server เปิดเครื่อง</b> · ถ้า server มีหลายเว็บ agent จะถามชื่อเว็บให้พิมพ์<br>
          ถ้า Windows ขึ้น "Windows protected your PC" ให้กด <b>Run anyway</b> (ถ้าไม่เห็นปุ่ม ให้กด <b>More info</b> ก่อน · ไฟล์ยังไม่ได้เซ็นด้วยใบรับรอง)</span></li>
      <li><span class="s-title">หรือรันจาก PowerShell / Command Prompt (แบบ Administrator) ในโฟลเดอร์ที่วางไฟล์</span>
        <span class="s-note">ทดสอบอย่างเดียว / ติดตั้ง / ถอนการติดตั้ง (<span class="mono">-Uninstall</span>)<br>
          นอกจาก log แล้ว agent จะ<b>เฝ้าไฟล์ในโฟลเดอร์เว็บ</b> (จับ web shell / web.config ถูกแก้) <b>อ่าน Windows Event Log ที่สำคัญ</b> <b>จับสัญญาณเรียกค่าไถ่</b> และ<b>รายงานรุ่นของ Windows, .NET และ Node.js</b> ให้ด้วย (แจ้งลูกค้าก่อนติดตั้ง) —
          ถ้าหาโฟลเดอร์เว็บเองไม่เจอ ให้เพิ่ม <span class="mono">-WebRoot "D:\\sites\\myweb"</span> · ปิดได้ด้วย <span class="mono">-NoFim</span> / <span class="mono">-NoEventLog</span> / <span class="mono">-NoRansom</span> / <span class="mono">-NoInventory</span></span>
        <div>${copyCmd(shortCmd('sentinel-agent.exe', '-Test'))}${copyCmd(shortCmd('sentinel-agent.exe', '-Install'))}</div></li>
    </ol>
    <details class="plain-agent"><summary class="hint">ใช้ไฟล์เปล่า (ไม่มี key) — เช่น เก็บไว้ใน repo ของเว็บให้ deploy ไปพร้อมกัน</summary>
      <div class="s-note" style="margin:8px 0">ไฟล์เปล่าใส่ใน repo ได้ (เช่น <span class="mono">tools\\sentinel-agent\\</span>) <b>แต่ห้ามใส่ใน public\\</b> · แล้วระบุที่อยู่และ key ตอนติดตั้งด้วยคำสั่งเต็มด้านล่าง</div>
      <div><a class="btn" href="/agent/sentinel-agent.exe" download="sentinel-agent.exe">⬇ ดาวน์โหลดไฟล์เปล่า</a></div>
      ${c.apiKey ? `<div style="margin-top:8px">ทดสอบ:</div>${copyCmd(cmdTest)}<div style="margin-top:8px">ติดตั้ง:</div>${copyCmd(cmdInstall)}` : `<div style="margin-top:8px">${noKeyCmd('เต็ม')}</div>`}
    </details>
    ${c.tls ? '<div class="hint" style="margin:-4px 0 10px">🔒 รับข้อมูลผ่าน HTTPS (TLS 1.2 ขึ้นไป)</div>' : `<div class="callout" style="margin:-4px 0 10px">ตอนนี้รับข้อมูลแบบ <b>HTTP</b> — ใช้ได้ในวง LAN ของบริษัท แต่ถ้า agent ส่งผ่าน<b>อินเทอร์เน็ต</b> (server ลูกค้าอยู่นอกบริษัท) ต้องตั้ง HTTPS ก่อน ไม่งั้น log และ API key ถูกดักอ่านระหว่างทางได้ — ใส่ใบรับรองใน <span class="mono">tls</span> ของ config.json</div>`}
    <div class="callout"><b>ถ้าขั้นที่ 3 ไม่ผ่าน</b> — ส่วนใหญ่เป็นที่ Windows Firewall ของ <b>เครื่องนี้</b> (ตอนเปิดรับข้อมูลครั้งแรก Windows อาจถามให้อนุญาต ให้เลือก <i>Private networks</i>)
      หรือเพิ่มกฎเอง (PowerShell แบบ Administrator บนเครื่องนี้):
      <div class="cmd" style="margin-top:6px"><pre class="code mono">${esc(fw)}</pre><button class="btn small" data-copy="${esc(fw)}">คัดลอก</button></div>
      และเครือข่ายของบริษัทต้องยอมให้ server ติดต่อกลับมาที่เครื่องนี้ได้ · IP ของเครื่องนี้อาจเปลี่ยนเมื่อต่อ Wi-Fi ใหม่ ถ้าเปลี่ยน ให้ดาวน์โหลด agent ใหม่แล้วรัน -Install ซ้ำ</div>
    <h3 style="margin:16px 0 4px;font-size:13px">Server ที่เชื่อมต่อแล้ว${state.customer ? ` <span class="hint">เฉพาะ ${esc(viewName())}</span>` : ''}</h3>
    ${agentsTable || `<div class="hint">${c.agents.length ? 'ไม่มี server ของลูกค้าที่เลือกดูอยู่' : 'ยังไม่มี — ทำตามขั้นตอนด้านบน แล้ว server จะขึ้นที่นี่'}</div>`}`;

  $('#collector-ip')?.addEventListener('change', (e) => {
    chosenIp = e.target.value;
    storage(() => localStorage.setItem('sentinel-collector-ip', chosenIp));
    renderCollector();
  });
}

// สถานะการเฝ้าไฟล์ (FIM) และ Windows Event Log ของ agent รุ่น 1.2 ขึ้นไป
function agentFeatures(a) {
  if (a.fim == null && a.eventLog == null && !a.software) return '<div class="hint">รุ่นเก่า: อ่าน log ของ IIS อย่างเดียว — รัน -Install ซ้ำด้วยไฟล์ใหม่เพื่อเฝ้าไฟล์และ Event Log</div>';
  const fim =
    a.fim == null ? '' : a.fim === 'off' ? '<span class="chip">เฝ้าไฟล์: ปิด</span>'
    : a.fim === 'not-found' ? '<span class="chip" title="ระบุ -WebRoot ตอนติดตั้ง">เฝ้าไฟล์: ไม่พบโฟลเดอร์เว็บ</span>'
    : `<span class="chip" title="${esc(a.fim)}">เฝ้าไฟล์ ${a.fimFiles != null ? fmtN(a.fimFiles) + ' ไฟล์' : ''}</span>`;
  const evt = a.eventLog == null ? '' : `<span class="chip">Event Log: ${a.eventLog ? 'เปิด' : 'ปิด'}</span>`;
  const ransom =
    a.ransom == null ? '<span class="chip" title="ดาวน์โหลด agent 1.7 ขึ้นไปจากหน้านี้ แล้วติดตั้งทับ">สัญญาณเรียกค่าไถ่: ต้องใช้ agent 1.7</span>'
    : `<span class="chip" title="สำเนาสำรองของ Windows ถูกลบ, ไฟล์ถูกเข้ารหัสจำนวนมาก, พบไฟล์เรียกค่าไถ่">สัญญาณเรียกค่าไถ่: ${a.ransom ? 'เปิด' : 'ปิด'}</span>`;
  return `<div class="chips" style="margin-top:4px">${fim}${evt}${ransom}${softwareChips(a)}</div>`;
}

/* ---------- รุ่นซอฟต์แวร์บน server (agent 1.6 ขึ้นไป) ---------- */
const SW_STATE = { critical: 'ต้องอัปเดตทันที', high: 'ควรอัปเดต', medium: 'มีอัปเดต', low: 'มีอัปเดต', ok: 'ไม่พบช่องโหว่', unknown: 'ตรวจไม่ได้' };
const swName = (s) => `${s.name}${s.kind === 'windows' ? '' : ` ${s.version}`}`;
function softwareChips(a) {
  const sw = a.software;
  if (!sw) return '<span class="chip" title="ดาวน์โหลด agent 1.6 ขึ้นไปจากหน้านี้ แล้วติดตั้งทับ">รุ่นซอฟต์แวร์: ต้องใช้ agent 1.6</span>';
  if (sw.off) return '<span class="chip">รุ่นซอฟต์แวร์: ปิด</span>';
  const open = (cls, text) => `<button type="button" class="chip sw ${cls}" data-software="${esc(a.name)}" title="ดูรุ่นซอฟต์แวร์ทั้งหมดของเครื่องนี้">${text}</button>`;
  const crit = sw.items.filter((s) => s.state === 'critical');
  const rest = sw.items.filter((s) => ['high', 'medium', 'low'].includes(s.state));
  return (
    crit.map((s) => open('critical', `🚨 ${esc(swName(s))}`)).join('') +
    (rest.length ? open('high', `⚠ ควรอัปเดต ${rest.length} รายการ`) : '') +
    (crit.length || rest.length ? '' : open('', sw.items.length && sw.items.every((s) => s.state === 'unknown') ? 'รุ่นซอฟต์แวร์: ยังตรวจไม่ได้' : '✓ รุ่นซอฟต์แวร์'))
  );
}
const eolText = (s) => (s.ended ? `<b class="status-off">หมดการสนับสนุนแล้ว (${esc(s.eol)})</b> — ไม่มีแพตช์ความปลอดภัยใหม่` : s.ending ? `จะหมดการสนับสนุน ${esc(s.eol)} — วางแผนเปลี่ยนรุ่น` : '');
function softwareRow(s) {
  const bad = !['ok', 'unknown'].includes(s.state);
  return `<div class="sw-item ${esc(s.state)}">
    <div class="sw-head"><b>${esc(s.name)}</b> <span class="mono">${esc(s.version)}</span>${s.running ? ' <span class="chip">กำลังทำงาน</span>' : ''}<span class="spacer"></span><span class="sw-state">${SW_STATE[s.state]}</span></div>
    ${bad && s.total ? `<div>ช่องโหว่ที่ยังไม่ได้แก้${s.kind === 'windows' || s.kind === 'netfx' ? 'อย่างน้อย' : ''} ${fmtN(s.total)} รายการ${s.exploited.length ? ` · <b class="status-off">ถูกโจมตีจริงแล้ว ${fmtN(s.exploited.length)}</b>` : ''}</div>
      <div class="chips">${s.top.map((c) => `<a class="chip mono" href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c.id)}" target="_blank" rel="noopener noreferrer">${c.exploited ? '🔥 ' : ''}${esc(c.id)} · ${esc(SEV_TH[c.sev] || c.sev)}</a>`).join('')}</div>` : ''}
    ${eolText(s) ? `<div>${eolText(s)}</div>` : ''}
    ${bad && s.fix ? `<div>→ อัปเดตเป็น <b>${esc(s.fix)}</b></div>` : ''}
    ${s.state === 'unknown' ? '<div class="hint">ยังไม่มีข้อมูลของรุ่นนี้ หรือ Sentinel ยังโหลดรายการช่องโหว่ไม่สำเร็จ</div>' : ''}
    ${(s.paths || []).map((p) => `<div class="hint mono">${esc(p)}</div>`).join('')}
  </div>`;
}
function openSoftware(name) {
  const a = collector?.agents.find((x) => x.name === name);
  if (!a?.software) return;
  $('#d-title').textContent = `รุ่นซอฟต์แวร์ — ${a.name}`;
  $('#d-body').innerHTML = `
    <div class="hint">agent รายงานเมื่อ ${ago(a.software.at)} (อ่านเลขรุ่นชั่วโมงละครั้ง)</div>
    ${a.software.items.map(softwareRow).join('') || '<div class="hint">ไม่พบซอฟต์แวร์ที่ตรวจได้</div>'}
    <div class="callout">ตรวจเฉพาะ Windows, .NET, .NET Framework และ Node.js — <b>ไม่รวม</b>ไลบรารีของเว็บ (เช่น Next.js, NuGet) และโปรแกรมที่รวม .NET ไว้ในตัว (self-contained) · Sentinel ไม่อัปเดตเครื่องให้ นัดเวลากับลูกค้าก่อนอัปเดต</div>`;
  $('#drawer').classList.add('open');
  $('#drawer').setAttribute('aria-hidden', 'false');
  $('#scrim').hidden = false;
}

$('#collector-toggle').addEventListener('click', async () => {
  const enable = !collector?.enabled;
  collector = await api('/api/collector', { method: 'POST', body: { enabled: enable } });
  renderCollector();
  toast({ title: enable ? 'เปิดรับข้อมูลจาก server แล้ว' : 'ปิดการรับข้อมูลจาก server แล้ว', color: 'var(--accent)' });
});

$('#agents-body').addEventListener('click', async (e) => {
  const sw = e.target.closest('[data-software]');
  if (sw) return openSoftware(sw.dataset.software);
  if (e.target.closest('[data-agent-dl]')) {
    try {
      await downloadAgent({ key: collector.apiKey, customer: '' });
    } catch (err) {
      toast({ title: 'ดาวน์โหลดไม่สำเร็จ', body: err.message, color: 'var(--sev-critical)' });
    }
    return;
  }
  const cp = e.target.closest('[data-copy]');
  if (cp) {
    try {
      await navigator.clipboard.writeText(cp.dataset.copy);
      cp.textContent = 'คัดลอกแล้ว ✓';
      setTimeout(() => (cp.textContent = 'คัดลอก'), 1500);
    } catch {
      toast({ title: 'คัดลอกไม่สำเร็จ', body: 'เลือกข้อความแล้วกด Ctrl+C แทน' });
    }
    return;
  }
  const rm = e.target.closest('[data-remove-agent]');
  if (rm && confirm(`ลบ "${rm.dataset.removeAgent}" ออกจากรายการ?\n(ถ้า agent ยังทำงานอยู่ จะกลับมาขึ้นใหม่เมื่อส่งข้อมูลครั้งถัดไป)`)) {
    await api(`/api/agents/${encodeURIComponent(rm.dataset.removeAgent)}`, { method: 'DELETE' });
    loadCollector();
  }
});

/* ---------- overview ---------- */
async function loadOverview() {
  const o = await api(`/api/overview?range=${state.range}${custParam()}`);
  state.overview = o;
  renderKpis(o);
  renderTypes(o);
  renderTopIps(o);
  renderPrio(o);
  renderTimeline(o); // วาดหลังสุด เพื่อให้ความสูงของการ์ดคงที่ก่อน
}

let ovTimer = null;
function scheduleOverview() {
  if (ovTimer) return;
  ovTimer = setTimeout(() => {
    ovTimer = null;
    loadOverview().catch(() => {});
  }, 1500);
}

/* ---------- drawer ---------- */
// เหตุการณ์ระดับเครื่องจาก agent (ไฟล์/Event Log) — ไม่ใช่คำขอ HTTP
const HOST_EVENT = (e) => !e.path && /^(?:web_|webshell_|win_|ransom_|agent_|backup_|login_2fa_|vulnerable_software)/.test(e.type);
function prettyJson(s) {
  try {
    return JSON.stringify(JSON.parse(s), null, 2);
  } catch {
    return s;
  }
}

async function openEvent(id) {
  const { event: e, mitre, defense: d, cves, kevLoaded, blocked, ipScore } = await api(`/api/events/${id}`);
  $('#d-title').innerHTML = `${sevBadge(e.severity)} &nbsp;${esc(label(e.type))}`;
  const rawReq = `${e.method || ''} ${e.path || ''}${e.query ? '?' + e.query : ''}`.trim();
  const decoded = readable(rawReq);
  const req = decoded === rawReq ? rawReq : `${decoded}\n\n— ต้นฉบับ (encoded) —\n${rawReq}`;
  const headers = Object.entries(e.headers || {})
    .map(([k, v]) => `${k}: ${v}`)
    .join('\n');
  $('#d-body').innerHTML = `
    <dl class="kv">
      <dt>เวลา</dt><dd>${esc(fullTime(e.ts))} <span class="hint">(${ago(e.ts)})</span></dd>
      ${e.ip === '-' ? '' : `<dt>IP</dt><dd class="mono">${esc(e.ip)} <span class="hint">${ipScore === undefined ? '' : `คะแนนความเสี่ยงตอนนี้ ${fmtN(ipScore)}`}</span></dd>`}
      <dt>ผลลัพธ์</dt><dd>${actBadge(e.action)} ${e.status ? `<span class="hint">HTTP ${e.status}</span>` : ''}</dd>
      ${e.customer ? `<dt>ลูกค้า</dt><dd><b>${esc(e.customer)}</b></dd>` : ''}
      <dt>แหล่งข้อมูล</dt><dd>${esc(e.source || '-')}</dd>
      <dt>กฎที่ตรง</dt><dd><div class="chips">${(e.rules || []).map((r) => `<span class="chip mono">${esc(r.rule)}</span>`).join('') || '-'}</div></dd>
      ${mitre?.length ? `<dt>MITRE ATT&amp;CK</dt><dd><div class="mitre">${mitre.map((t) => `<a href="${esc(t.url)}" target="_blank" rel="noopener noreferrer" title="${esc(t.name)}"><b class="mono">${esc(t.id)}</b> ${esc(t.name)} <span class="hint">· ${esc(t.tacticTh)}</span></a>`).join('')}</div></dd>` : ''}
    </dl>
    <div class="row-actions">
      ${e.ip === '-' ? '' : blocked ? `<button class="btn" data-unblock="${esc(e.ip)}">ปลดบล็อก ${esc(e.ip)}</button>` : `<button class="btn danger" data-block="${esc(e.ip)}">บล็อก ${esc(e.ip)} 1 วัน</button>`}
      ${e.ip === '-' ? '' : `<button class="btn" data-filter-ip="${esc(e.ip)}">ดูทุกเหตุการณ์จาก IP นี้</button>`}
    </div>
    ${req ? `<div><h3>คำขอ</h3><pre class="code">${esc(req)}</pre></div>` : ''}
    <div><h3>${HOST_EVENT(e) ? 'รายละเอียด' : 'หลักฐาน (ส่วนที่ตรงกับกฎ)'}</h3><pre class="code">${esc(e.evidence || '-')}</pre></div>
    ${e.body ? `<div><h3>${HOST_EVENT(e) ? 'ข้อมูลเพิ่มเติม' : 'Body (ปิดบังรหัสผ่าน/โทเคนแล้ว)'}</h3><pre class="code">${esc(HOST_EVENT(e) ? prettyJson(e.body) : e.body)}</pre></div>` : ''}
    ${headers ? `<div><h3>Headers</h3><pre class="code">${esc(headers)}</pre></div>` : ''}
    ${cveBlock(cves, kevLoaded, 'CVE ที่คำขอนี้พยายามโจมตี — ถ้าเว็บไม่ได้ใช้ซอฟต์แวร์นั้น การโจมตีจะไม่สำเร็จ แต่ถ้าใช้อยู่ ให้รีบอัปเดต')}
    <div class="defense">
      <h3>🛡️ วิธีป้องกัน: ${esc(d.label)}</h3>
      <div>${esc(d.what)}</div>
      ${d.impact ? `<div style="margin-top:6px"><b>ผลกระทบ:</b> ${esc(d.impact)}</div>` : ''}
      ${d.defend?.length ? `<ul>${d.defend.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>` : ''}
      ${d.refs?.length ? `<div style="margin-top:6px">${d.refs.map((r) => `<a href="${esc(r)}" target="_blank" rel="noopener noreferrer">${esc(r)}</a>`).join('<br>')}</div>` : ''}
    </div>`;
  $('#drawer').classList.add('open');
  $('#drawer').setAttribute('aria-hidden', 'false');
  $('#scrim').hidden = false;
}
function closeDrawer() {
  $('#drawer').classList.remove('open');
  $('#drawer').setAttribute('aria-hidden', 'true');
  $('#scrim').hidden = true;
}

/* ---------- toasts & sound ---------- */
function toast({ title, body, color, onClick }) {
  const t = document.createElement('div');
  t.className = 'toast';
  t.style.setProperty('--c', color || 'var(--sev-high)');
  t.innerHTML = `<div class="t1">${esc(title)}</div><div class="t2">${esc(body || '')}</div>`;
  t.addEventListener('click', () => {
    onClick?.();
    t.remove();
  });
  $('#toasts').prepend(t);
  while ($('#toasts').children.length > 4) $('#toasts').lastChild.remove();
  setTimeout(() => t.remove(), 7000);
}

let audioCtx;
function beep(critical) {
  if (!state.sound) return;
  try {
    audioCtx ||= new AudioContext();
    const o = audioCtx.createOscillator();
    const g = audioCtx.createGain();
    o.frequency.value = critical ? 880 : 660;
    g.gain.setValueAtTime(0.08, audioCtx.currentTime);
    g.gain.exponentialRampToValueAtTime(0.0001, audioCtx.currentTime + 0.25);
    o.connect(g).connect(audioCtx.destination);
    o.start();
    o.stop(audioCtx.currentTime + 0.25);
  } catch {}
}

/* ---------- notification center (กระดิ่ง) ---------- */
const NOTIFY_SEV = new Set(['critical', 'high']);

function unreadCount() {
  return state.notifs.filter((n) => n.ts > state.lastSeen).length;
}

function renderBell(ring = false) {
  const n = unreadCount();
  const badge = $('#bell-n');
  badge.hidden = n === 0;
  badge.textContent = n > 99 ? '99+' : String(n);
  $('#bell').title = n ? `การแจ้งเตือน (${n} รายการใหม่)` : 'การแจ้งเตือน';
  if (ring) {
    $('#bell').classList.remove('ring');
    void $('#bell').offsetWidth;
    $('#bell').classList.add('ring');
  }
  if (!$('#notif').hidden) renderNotifList();
}

function renderNotifList() {
  const list = $('#notif-list');
  $('#notif-sub').textContent = `ระดับสูงขึ้นไป · ${fmtN(state.notifs.length)} รายการ`;
  if (!state.notifs.length) {
    list.innerHTML = '<li class="empty hint">ยังไม่มีการแจ้งเตือน</li>';
    return;
  }
  list.innerHTML = state.notifs
    .slice(0, 50)
    .map(
      (e) => `<li data-nid="${e.id}" class="${e.ts > state.lastSeen ? 'unread' : ''}" style="--c:var(--sev-${esc(e.severity)})">
        <span class="n-dot"></span><span class="n-title">${esc(SEV_TH[e.severity])}: ${esc(label(e.type))}</span><span class="n-time">${ago(e.ts)}</span>
        <span class="n-sub">${e.customer ? `<b>${esc(e.customer)}</b> · ` : ''}${esc(e.ip)} · ${esc(ACT_TH[e.action] || e.action || '')} · ${esc(e.method || '')} ${esc(readable(e.path || ''))}</span></li>`,
    )
    .join('');
}

function markAllRead() {
  state.lastSeen = Date.now();
  storage(() => localStorage.setItem('sentinel-last-seen', String(state.lastSeen)));
  renderBell();
}

function toggleNotif(open = $('#notif').hidden) {
  $('#notif').hidden = !open;
  $('#bell').setAttribute('aria-expanded', String(open));
  if (open) {
    renderNotifList();
    // ถือว่าอ่านแล้วเมื่อเปิดดู แต่ยังไฮไลต์รายการใหม่ไว้ระหว่างที่แผงเปิดอยู่
    state.lastSeen = Date.now();
    storage(() => localStorage.setItem('sentinel-last-seen', String(state.lastSeen)));
    const n = $('#bell-n');
    n.hidden = true;
  } else {
    renderBell();
  }
}

function pushNotif(e) {
  state.notifs.unshift(e);
  if (state.notifs.length > 200) state.notifs.length = 200;
  renderBell(true);
  // แจ้งเตือนผ่านระบบปฏิบัติการ (เฉพาะตอนเปิดในเบราว์เซอร์ — แอป desktop ส่งเองจากเบื้องหลัง)
  if (!IS_APP && state.osNotify && 'Notification' in window && Notification.permission === 'granted' && (document.hidden || !document.hasFocus())) {
    try {
      const n = new Notification(`Sentinel — ${SEV_TH[e.severity]}: ${label(e.type)}`, {
        body: `${e.customer ? `${e.customer} · ` : ''}${e.ip} → ${e.method || ''} ${readable(e.path || '')}\n${ACT_TH[e.action] || ''}`,
        tag: `sentinel-${e.customer || ''}-${e.ip}-${e.type}`,
      });
      n.onclick = () => {
        window.focus();
        openEvent(e.id);
        n.close();
      };
    } catch {}
  }
}

async function loadNotifs() {
  state.lastSeen = Number(storage(() => localStorage.getItem('sentinel-last-seen'))) || 0;
  const r = await api('/api/events?range=7d&severity=critical,high&limit=50');
  state.notifs = r.rows;
  renderBell();
}

function setupOsNotify() {
  if (IS_APP || !('Notification' in window)) return;
  $('#notif-os').hidden = false;
  const cb = $('#notif-os-cb');
  state.osNotify = storage(() => localStorage.getItem('sentinel-os-notify')) === '1' && Notification.permission === 'granted';
  cb.checked = state.osNotify;
  cb.addEventListener('change', async () => {
    if (cb.checked && Notification.permission !== 'granted') {
      const p = await Notification.requestPermission();
      if (p !== 'granted') {
        cb.checked = false;
        toast({ title: 'เบราว์เซอร์ไม่อนุญาตการแจ้งเตือน', body: 'เปิดสิทธิ์ Notifications ของเว็บนี้ในการตั้งค่าเบราว์เซอร์', color: 'var(--sev-medium)' });
        return;
      }
    }
    state.osNotify = cb.checked;
    storage(() => localStorage.setItem('sentinel-os-notify', cb.checked ? '1' : '0'));
    if (cb.checked) new Notification('Sentinel', { body: 'เปิดการแจ้งเตือนแล้ว — จะเด้งเมื่อพบการโจมตีระดับสูงขึ้นไป' });
  });
}

let unseen = 0;
const baseTitle = document.title;
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) {
    unseen = 0;
    document.title = baseTitle;
  }
});

/* ---------- live stream ---------- */
// รายชื่อลูกค้าเปลี่ยน (สร้าง key / agent ใหม่) -> อัปเดตทุกที่ที่ใช้รายชื่อ
function syncCustomers() {
  return loadCustomers()
    .then((known) => {
      if (!known) refreshAll();
      if (alertsState.data) renderAlertsIdle();
      if (usersState.list.length && !$('#users-card').contains(document.activeElement) && !usersState.editing) renderUsers();
    })
    .catch(() => {});
}

function connect() {
  const live = $('#live');
  const es = new EventSource(`/api/stream${state.token ? `?token=${encodeURIComponent(state.token)}` : ''}`);
  es.onopen = () => {
    live.className = 'live on';
    live.querySelector('b').textContent = 'สด';
  };
  es.onerror = () => {
    live.className = 'live off';
    live.querySelector('b').textContent = 'ขาดการเชื่อมต่อ';
  };
  es.addEventListener('event', (m) => {
    const e = JSON.parse(m.data);
    if (matchesFilters(e)) {
      state.feed.unshift(e);
      state.feedTotal++;
      if (state.feed.length > 500) state.feed.length = 500;
      renderFeed();
      const row = $(`#feed tr[data-id="${e.id}"]`);
      row?.classList.add('new');
    }
    if (NOTIFY_SEV.has(e.severity)) {
      pushNotif(e);
      toast({
        title: `${SEV_TH[e.severity]}: ${label(e.type)}`,
        body: `${e.customer ? `${e.customer} · ` : ''}${e.ip} → ${e.method || ''} ${e.path || ''}`,
        color: `var(--sev-${e.severity})`,
        onClick: () => openEvent(e.id),
      });
      beep(e.severity === 'critical');
    }
    if (document.hidden) document.title = `(${++unseen}) ${baseTitle}`;
    scheduleOverview();
  });
  es.addEventListener('block', (m) => {
    const b = JSON.parse(m.data);
    if (b.auto) toast({ title: `บล็อก ${b.ip} อัตโนมัติ`, body: b.reason, color: 'var(--sev-critical)' });
    loadBlocks().then(scheduleOverview);
  });
  es.addEventListener('unblock', () => loadBlocks().then(scheduleOverview));
  es.addEventListener('config', (m) => {
    api('/api/info').then((i) => ((state.info = i), renderInfo()));
    if (JSON.parse(m.data || '{}').alerts && can('settings')) loadAlerts().catch(() => {});
    loadCollector().catch(() => {});
    syncCustomers();
  });
  es.addEventListener('session', (m) => {
    const st = JSON.parse(m.data);
    if (st.active) {
      session = st;
      renderSession();
    } else if (session.active) {
      session = { active: false };
      renderSession();
    }
  });
  es.addEventListener('vulnfeed', (m) => {
    const { status, alerts } = JSON.parse(m.data);
    renderVulnStatus(status);
    if (status.updating) return;
    loadVulns();
    if (!alerts.length) return;
    const top = alerts[0];
    toast({
      title: `ช่องโหว่ใหม่ที่เกี่ยวกับระบบของคุณ ${alerts.length} รายการ`,
      body: `${top.cve || ''} ${top.exploited ? '🚨 ถูกโจมตีจริง · ' : ''}${top.title}`.trim(),
      color: top.exploited || top.severity === 'critical' ? 'var(--sev-critical)' : 'var(--sev-high)',
      onClick: () => $('#vuln-card').scrollIntoView({ behavior: 'smooth' }),
    });
    beep(top.exploited);
  });
  es.addEventListener('exploit', (m) => {
    const { phase } = JSON.parse(m.data);
    if (can('exploit')) loadExploit().catch(() => {});
    if (phase === 'done') loadScans().catch(() => {});
  });
  es.addEventListener('backup', () => can('settings') && loadBackup().catch(() => {}));
  es.addEventListener('sigfeed', (m) => {
    const st = JSON.parse(m.data);
    loadVulns(); // อัปเดตป้าย "ตรวจจับได้แล้ว"
    const newest = (st.cves || []).slice().sort((a, b) => b.addedAt - a.addedAt)[0];
    if (newest) toast({ title: '🛡️ เพิ่มการตรวจจับช่องโหว่ใหม่', body: `ตอนนี้ดักการโจมตี ${newest.cve} ได้แล้ว`, color: 'var(--good)', onClick: () => $('#vuln-card').scrollIntoView({ behavior: 'smooth' }) });
  });
  es.addEventListener('agent', (m) => {
    const { kind, agent } = JSON.parse(m.data);
    loadCollector().catch(() => {});
    syncCustomers();
    if (kind === 'removed') toast({ title: `agent บน ${agent.name} ถูกถอนการติดตั้ง`, body: 'เครื่องนี้ไม่ถูกเฝ้าแล้ว', color: 'var(--sev-high)' });
    else if (kind === 'offline') toast({ title: `ขาดการติดต่อกับ ${agent.name}`, body: 'ไม่ได้รับข้อมูลจาก server นี้เกิน 3 นาที', color: 'var(--sev-critical)' });
    else toast({ title: `${agent.name} เชื่อมต่อแล้ว`, body: `${agent.host} (${agent.ip})`, color: 'var(--good)' });
  });
}

/* ---------- theme ---------- */
function applyTheme(t) {
  if (t) document.documentElement.dataset.theme = t;
  else delete document.documentElement.dataset.theme;
}
$('#theme').addEventListener('click', () => {
  const cur = document.documentElement.dataset.theme || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  const next = cur === 'dark' ? 'light' : 'dark';
  applyTheme(next);
  storage(() => localStorage.setItem('sentinel-theme', next));
  if (state.overview) renderTimeline(state.overview);
});

/* ---------- events ---------- */
$('#range').addEventListener('click', (e) => {
  const b = e.target.closest('button[data-range]');
  if (!b) return;
  state.range = b.dataset.range;
  $('#range').querySelectorAll('button').forEach((x) => x.classList.toggle('on', x === b));
  storage(() => localStorage.setItem('sentinel-range', state.range));
  refreshAll();
});

$('#sound').addEventListener('click', () => {
  state.sound = !state.sound;
  $('#sound').textContent = state.sound ? '🔊' : '🔇';
  $('#sound').setAttribute('aria-pressed', String(state.sound));
  if (state.sound) beep(false);
});

let qTimer;
$('#f-sev').addEventListener('change', () => loadFeed());
$('#f-type').addEventListener('change', () => loadFeed());
$('#f-q').addEventListener('input', () => {
  clearTimeout(qTimer);
  qTimer = setTimeout(() => loadFeed(), 300);
});
$('#f-clear').addEventListener('click', () => {
  $('#f-sev').value = '';
  $('#f-type').value = '';
  $('#f-q').value = '';
  loadFeed();
});
$('#more').addEventListener('click', () => loadFeed(true));
$('#export').addEventListener('click', (e) => {
  e.preventDefault();
  location.href = `/api/export.csv?range=${state.range}${custParam()}${state.token ? `&token=${encodeURIComponent(state.token)}` : ''}`;
});

$('#block-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  try {
    await blockIp(String(fd.get('ip')).trim(), Number(fd.get('minutes')) || null, 'บล็อกด้วยตนเองจากแดชบอร์ด');
    e.target.reset();
  } catch (err) {
    toast({ title: 'บล็อกไม่สำเร็จ', body: err.message });
  }
});

function toastTestResult(r) {
  const entries = Object.entries(r);
  const lbl = (k) => alertsState.data?.channels[k]?.label || k;
  toast({
    title: entries.length ? 'ผลการทดสอบแจ้งเตือน' : 'ยังไม่ได้ตั้งค่าช่องทางแจ้งเตือน',
    body: entries.length ? entries.map(([k, v]) => `${lbl(k)}: ${v === 'ok' ? 'สำเร็จ ✓' : v}`).join(' · ') : 'ตั้งค่าได้ที่การ์ด "ตั้งค่าการแจ้งเตือน"',
    color: entries.some(([, v]) => v !== 'ok') ? 'var(--sev-critical)' : 'var(--accent)',
  });
}

$('#test-alert').addEventListener('click', async () => toastTestResult(await api('/api/test-alert', { method: 'POST' })));

/* ---------- ตั้งค่าการแจ้งเตือน ---------- */
const alertsState = { data: null, customer: '' }; // customer '' = ช่องทางกลาง
// [field, ป้าย, คำอธิบาย, เป็นค่าลับ]
const ALERT_FIELDS = {
  office365: [
    ['tenantId', 'Directory (tenant) ID', 'GUID หรือโดเมน เช่น contoso.onmicrosoft.com'],
    ['clientId', 'Application (client) ID', 'GUID ของแอปที่ลงทะเบียนใน Entra ID'],
    ['clientSecret', 'Client secret (Value)', 'ใช้ค่า Value ไม่ใช่ Secret ID', true],
    ['from', 'อีเมลผู้ส่ง', 'กล่องจดหมายที่มีอยู่จริง เช่น sentinel@contoso.com'],
    ['to', 'อีเมลผู้รับ', 'หลายคนคั่นด้วย , (หรือใช้อีเมลกลุ่ม)'],
  ],
  discord: [['webhookUrl', 'Webhook URL', 'Server Settings → Integrations → Webhooks', true]],
  telegram: [
    ['botToken', 'Bot token', 'สร้างจาก @BotFather', true],
    ['chatId', 'Chat ID', 'ID ของแชต/กลุ่ม เช่น -1001234567890'],
  ],
  line: [
    ['channelAccessToken', 'Channel access token', 'LINE Developers → Messaging API', true],
    ['to', 'userId / groupId', 'ขึ้นต้นด้วย U (ผู้ใช้) หรือ C (กลุ่ม)'],
  ],
  webhook: [['url', 'URL', 'Sentinel จะ POST JSON ของเหตุการณ์ไปที่นี่', true]],
};
const O365_GUIDE = `<div class="callout" style="margin:0 0 10px"><b>ตั้งค่าใน Microsoft 365 (ทำครั้งเดียว โดย admin ของ M365)</b>
  <ol style="margin:6px 0 0;padding-left:18px">
    <li>Microsoft Entra admin center → <b>App registrations</b> → <b>New registration</b> (ตั้งชื่อเช่น Sentinel Alerts)</li>
    <li>คัดลอก <b>Directory (tenant) ID</b> และ <b>Application (client) ID</b> จากหน้า Overview มาใส่ด้านล่าง</li>
    <li><b>Certificates &amp; secrets</b> → New client secret → คัดลอกช่อง <b>Value</b> (จะแสดงครั้งเดียว) · จดวันหมดอายุไว้ด้วย</li>
    <li><b>API permissions</b> → Add → Microsoft Graph → <b>Application permissions</b> → <b>Mail.Send</b> → กด <b>Grant admin consent</b></li>
    <li>แนะนำ: จำกัดให้แอปส่งได้เฉพาะกล่องจดหมายผู้ส่ง ด้วย <b>RBAC for Applications</b> ใน Exchange Online (ค่าเริ่มต้น Mail.Send ส่งในนามใครก็ได้ในองค์กร)</li>
  </ol></div>`;
const sevOptions = (cur, inherit) =>
  (inherit ? [`<option value="" ${!cur ? 'selected' : ''}>ตามค่ารวม (${esc(SEV_TH[alertsState.data.minSeverity])}ขึ้นไป)</option>`] : [])
    .concat(['low', 'medium', 'high', 'critical'].map((s) => `<option value="${s}" ${cur === s ? 'selected' : ''}>${SEV_TH[s]}ขึ้นไป</option>`))
    .join('');

async function loadAlerts() {
  alertsState.data = await api('/api/alerts');
  renderAlertsIdle();
}

// มีคนกำลังกรอกฟอร์มอยู่ -> ไม่วาดใหม่ทับสิ่งที่พิมพ์ไว้
function renderAlertsIdle() {
  const el = $('#alerts-body');
  if (el.contains(document.activeElement) && document.activeElement !== document.body) return;
  renderAlerts();
}

const alertNames = () => [...new Set([...state.customers.map((c) => c.name), ...(alertsState.data?.customers || []).map((c) => c.name)])].sort((a, b) => a.localeCompare(b, 'th'));
const alertView = () => {
  const d = alertsState.data;
  return alertsState.customer ? d.customers.find((c) => c.name === alertsState.customer) || d.newCustomer : d;
};

function renderAlerts() {
  const d = alertsState.data;
  if (!d) return;
  const names = alertNames();
  if (!names.includes(alertsState.customer)) alertsState.customer = '';
  const who = alertsState.customer;
  const view = alertView();
  const anyReady = Object.values(view.channels).some((c) => c.ready);
  const open = new Set([...document.querySelectorAll('#alerts-body details[open]')].map((x) => x.dataset.ch));
  const chBlock = (name) => {
    const ch = view.channels[name];
    const same = (f) => Boolean(ch.inherits?.includes(f)); // เว้นว่าง = ใช้ค่าของช่องทางกลาง
    const inputs = [...ALERT_FIELDS[name]]
      .sort((a, b) => (who ? (b[0] === ch.dest) - (a[0] === ch.dest) : 0)) // ของลูกค้า: ปลายทางขึ้นก่อน เพราะเป็นช่องเดียวที่ต้องกรอก
      .map(([f, lbl, hint, secret]) => {
        const v = ch.fields[f];
        const empty = same(f) ? 'เว้นว่าง = ใช้ค่าเดียวกับช่องทางกลาง' : 'ยังไม่ได้ตั้ง';
        const input = secret
          ? `<input type="password" name="${f}" autocomplete="new-password" placeholder="${v.set ? esc(v.masked) + ' (ตั้งไว้แล้ว — เว้นว่างเพื่อใช้ค่าเดิม)' : empty}">`
          : `<input name="${f}" value="${esc(v)}" autocomplete="off" ${same(f) ? `placeholder="${empty}"` : ''}>`;
        return `<label class="af"><span>${esc(lbl)}</span>${input}<small class="hint">${esc(hint)}</small></label>`;
      })
      .join('');
    return `<details class="alert-ch" data-ch="${name}" ${open.has(name) || (!who && !open.size && name === 'office365' && !ch.ready) ? 'open' : ''}>
      <summary><b>${esc(ch.label)}</b> ${ch.ready ? '<span class="status-on">● ใช้งานอยู่</span>' : '<span class="muted">ยังไม่ได้ตั้งค่า</span>'}
        ${ch.ready && ch.fields.minSeverity ? `<span class="chip">${esc(SEV_TH[ch.fields.minSeverity])}ขึ้นไป</span>` : ''}</summary>
      <form class="alert-form" data-ch="${name}">
        ${name === 'office365' && !who ? O365_GUIDE : ''}
        <div class="af-grid">${inputs}
          <label class="af"><span>ส่งเมื่อระดับ</span><select name="minSeverity">${sevOptions(ch.fields.minSeverity, true)}</select><small class="hint">ระดับต่ำสุดที่ช่องทางนี้จะได้รับ</small></label>
        </div>
        <div class="af-actions">
          <button class="btn primary">บันทึก</button>
          <button type="button" class="btn" data-alert-test>บันทึกและทดสอบ</button>
          ${ch.ready || (who && Object.entries(ch.fields).some(([f, v]) => f !== 'minSeverity' && (v.set ?? v))) ? '<button type="button" class="btn ghost" data-alert-clear>ลบการตั้งค่า</button>' : ''}
        </div>
      </form>
    </details>`;
  };
  const whoBar = names.length
    ? `<div class="alert-who"><label>ช่องทางของ <select id="alert-who"><option value="">ช่องทางกลาง (ทุกลูกค้า)</option>${names
        .map((n) => `<option value="${esc(n)}" ${n === who ? 'selected' : ''}>${esc(n)}${d.customers.find((c) => c.name === n && Object.values(c.channels).some((x) => x.ready)) ? ' ●' : ''}</option>`)
        .join('')}</select></label>
        ${who ? `<label><input type="checkbox" id="alert-only" ${view.only ? 'checked' : ''}> ส่งเฉพาะช่องทางของลูกค้ารายนี้ (ไม่ส่งเข้าช่องทางกลาง)</label>` : ''}
        ${who && d.customers.some((c) => c.name === who) ? '<button type="button" class="btn small" id="alert-remove">ลบช่องทางของลูกค้ารายนี้ทั้งหมด</button>' : ''}</div>`
    : '';
  const whoNote = who
    ? `<div class="callout" style="margin:0 0 10px">${
        anyReady
          ? view.only
            ? `เหตุการณ์ของ <b>${esc(who)}</b> ส่งเฉพาะช่องทางด้านล่าง`
            : `เหตุการณ์ของ <b>${esc(who)}</b> ส่งทั้งช่องทางด้านล่างและช่องทางกลาง`
          : `<b>${esc(who)}</b> ยังไม่มีช่องทางของตัวเอง — เหตุการณ์ส่งเข้าช่องทางกลางตามปกติ`
      } · กรอกแค่ปลายทาง (เช่น กลุ่ม LINE ของทีมที่ดูแล) ช่องอื่นเว้นว่างไว้จะใช้ค่าเดียวกับช่องทางกลาง</div>`
    : '';
  $('#alerts-body').innerHTML = `${whoBar}${whoNote}
    ${who ? '' : `<form class="inline-form alert-global" id="alert-global">
      <label>ค่ารวม: ส่งเมื่อระดับ <select name="minSeverity">${sevOptions(d.minSeverity, false)}</select></label>
      <label>ไม่ส่งซ้ำ (IP + ประเภทเดิม) ภายใน <input name="cooldownSec" type="number" min="0" max="86400" value="${d.cooldownSec}" style="width:90px;min-width:0;flex:none"> วินาที</label>
      <label>แจ้งเมื่อ agent เงียบเกิน <input name="agentSilentMin" type="number" min="0" max="1440" value="${d.agentSilentMin}" style="width:80px;min-width:0;flex:none"> นาที <span class="hint">(0 = ไม่แจ้ง)</span></label>
      <button class="btn">บันทึก</button>
    </form>`}
    ${Object.keys(ALERT_FIELDS).map(chBlock).join('')}`;
}

function alertFormValues(form) {
  const name = form.dataset.ch;
  const values = {};
  for (const [f, , , secret] of ALERT_FIELDS[name]) {
    const v = form.elements[f].value.trim();
    if (secret && !v) continue; // ค่าลับว่าง = ใช้ค่าเดิม
    values[f] = v;
  }
  values.minSeverity = form.elements.minSeverity.value;
  return { name, values };
}

async function saveAlerts(body, okTitle) {
  try {
    if (alertsState.customer) body = { ...body, customer: alertsState.customer };
    alertsState.data = await api('/api/alerts', { method: 'POST', body });
    renderAlerts();
    if (okTitle) toast({ title: okTitle, color: 'var(--accent)' });
    return true;
  } catch (err) {
    toast({ title: 'บันทึกไม่สำเร็จ', body: err.message, color: 'var(--sev-critical)' });
    return false;
  }
}

$('#alerts-body').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (e.target.id === 'alert-global') {
    const fd = new FormData(e.target);
    return saveAlerts({ minSeverity: fd.get('minSeverity'), cooldownSec: Number(fd.get('cooldownSec')), agentSilentMin: Number(fd.get('agentSilentMin')) }, 'บันทึกค่ารวมแล้ว');
  }
  const { name, values } = alertFormValues(e.target);
  saveAlerts({ channels: { [name]: values } }, `บันทึก ${alertsState.data.channels[name].label} แล้ว`);
});

$('#alerts-body').addEventListener('change', (e) => {
  if (e.target.id === 'alert-who') {
    alertsState.customer = e.target.value;
    document.querySelectorAll('#alerts-body details[open]').forEach((x) => (x.open = false));
    renderAlerts();
  } else if (e.target.id === 'alert-only') {
    saveAlerts({ only: e.target.checked }, e.target.checked ? 'ส่งเฉพาะช่องทางของลูกค้ารายนี้' : 'ส่งเข้าช่องทางกลางด้วย');
  }
});

$('#alerts-body').addEventListener('click', async (e) => {
  if (e.target.id === 'alert-remove') {
    if (confirm(`ลบช่องทางแจ้งเตือนของ "${alertsState.customer}" ทั้งหมด?\nเหตุการณ์ของลูกค้ารายนี้จะส่งเข้าช่องทางกลางตามปกติ`)) saveAlerts({ remove: true }, 'ลบช่องทางของลูกค้ารายนี้แล้ว');
    return;
  }
  const form = e.target.closest('form.alert-form');
  if (!form) return;
  const name = form.dataset.ch;
  if (e.target.closest('[data-alert-test]')) {
    const btn = e.target.closest('[data-alert-test]');
    btn.disabled = true;
    btn.textContent = 'กำลังทดสอบ…';
    const { values } = alertFormValues(form);
    if (await saveAlerts({ channels: { [name]: values } })) toastTestResult(await api('/api/test-alert', { method: 'POST', body: { channel: name, customer: alertsState.customer } }));
    else (btn.disabled = false), (btn.textContent = 'บันทึกและทดสอบ');
    return;
  }
  if (e.target.closest('[data-alert-clear]') && confirm(`ลบการตั้งค่า ${alertsState.data.channels[name].label}?\nช่องทางนี้จะหยุดส่งแจ้งเตือน`)) {
    saveAlerts({ clear: [name] }, `ลบการตั้งค่า ${alertsState.data.channels[name].label} แล้ว`);
  }
});

document.addEventListener('click', async (e) => {
  const blk = e.target.closest('[data-block]');
  if (blk) {
    e.stopPropagation();
    await blockIp(blk.dataset.block, 1440, 'บล็อกด้วยตนเองจากแดชบอร์ด');
    if ($('#drawer').classList.contains('open')) closeDrawer();
    return;
  }
  const ub = e.target.closest('[data-unblock]');
  if (ub) {
    e.stopPropagation();
    await api(`/api/blocks/${encodeURIComponent(ub.dataset.unblock)}`, { method: 'DELETE' });
    toast({ title: `ปลดบล็อก ${ub.dataset.unblock} แล้ว`, color: 'var(--good)' });
    await loadBlocks();
    if ($('#drawer').classList.contains('open')) closeDrawer();
    return;
  }
  const fip = e.target.closest('[data-filter-ip]');
  if (fip) {
    $('#f-q').value = fip.dataset.filterIp;
    closeDrawer();
    await loadFeed();
    $('#feed').scrollIntoView({ behavior: 'smooth', block: 'center' });
    return;
  }
  const row = e.target.closest('#feed tbody tr[data-id]');
  if (row) return openEvent(row.dataset.id);
  const ipRow = e.target.closest('#topips tbody tr[data-ip]');
  if (ipRow) {
    $('#f-q').value = ipRow.dataset.ip;
    await loadFeed();
    $('#feed').scrollIntoView({ behavior: 'smooth', block: 'center' });
    return;
  }
  const pr = e.target.closest('#prio li[data-type]');
  if (pr) {
    const d = state.defense[pr.dataset.type];
    $('#d-title').textContent = `วิธีป้องกัน: ${d?.label || pr.dataset.type}`;
    $('#d-body').innerHTML = `<div class="defense"><div>${esc(d?.what)}</div>${d?.impact ? `<div style="margin-top:6px"><b>ผลกระทบ:</b> ${esc(d.impact)}</div>` : ''}<ul>${(d?.defend || []).map((x) => `<li>${esc(x)}</li>`).join('')}</ul>${(d?.refs || []).map((r) => `<a href="${esc(r)}" target="_blank" rel="noopener noreferrer">${esc(r)}</a>`).join('<br>')}</div>`;
    $('#drawer').classList.add('open');
    $('#scrim').hidden = false;
  }
});

$('#bell').addEventListener('click', (e) => {
  e.stopPropagation();
  toggleNotif();
});
$('#notif-read').addEventListener('click', (e) => {
  e.stopPropagation();
  markAllRead();
  renderNotifList();
});
$('#notif').addEventListener('click', (e) => {
  e.stopPropagation();
  const li = e.target.closest('li[data-nid]');
  if (li) {
    toggleNotif(false);
    openEvent(li.dataset.nid);
  }
});
document.addEventListener('click', () => !$('#notif').hidden && toggleNotif(false));

$('#mode').addEventListener('click', async () => {
  const cur = state.info?.mode;
  const next = cur === 'block' ? 'monitor' : 'block';
  const msg =
    next === 'monitor'
      ? 'สลับเป็นโหมด "เฝ้าดูอย่างเดียว"?\nระบบจะบันทึกและแจ้งเตือน แต่จะไม่บล็อกคำขอหรือ IP ใดๆ'
      : 'สลับเป็นโหมด "บล็อกอัตโนมัติ"?\nคำขอที่อันตรายจะถูกตัดทิ้ง และ IP ที่คะแนนความเสี่ยงสูงจะถูกบล็อก';
  if (!confirm(msg)) return;
  await api('/api/mode', { method: 'POST', body: { mode: next } });
  state.info = await api('/api/info');
  renderInfo();
  toast({ title: next === 'block' ? 'เปิดโหมดบล็อกอัตโนมัติแล้ว' : 'เปลี่ยนเป็นโหมดเฝ้าดูอย่างเดียวแล้ว', color: 'var(--accent)' });
});

$('#d-close').addEventListener('click', closeDrawer);
$('#scrim').addEventListener('click', closeDrawer);
document.addEventListener('keydown', (e) => {
  if (e.key !== 'Escape') return;
  closeDrawer();
  if (!$('#notif').hidden) toggleNotif(false);
});

let resizeTimer;
let lastSize = '';
new ResizeObserver(([entry]) => {
  const size = `${Math.round(entry.contentRect.width)}x${Math.round(entry.contentRect.height)}`;
  if (size === lastSize) return;
  lastSize = size;
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(() => state.overview && renderTimeline(state.overview), 100);
}).observe($('#timeline'));

/* ---------- API key ของลูกค้า ---------- */
const keysState = { data: null, secret: null };

async function loadKeys() {
  keysState.data = await api('/api/keys');
  renderKeys();
}

function copyCmd(text) {
  return `<div class="cmd"><pre class="code mono">${esc(text)}</pre><button class="btn small" data-copy="${esc(text)}">คัดลอก</button></div>`;
}

function renderKeys() {
  const d = keysState.data;
  const el = $('#keys-body');
  if (!d || !can('agents')) return (el.hidden = true);
  el.hidden = false;
  const sec = keysState.secret;
  const url = collectorUrl();
  const secretBox = sec
    ? `<div class="secret-box"><b>API key ของ ${esc(sec.customer)}</b> — แสดงครั้งเดียว ระบบเก็บไว้แค่ค่า hash (ถ้าทำหาย ให้สร้างใหม่แล้วลบอันเดิม)
        ${copyCmd(sec.key)}
        <div class="af-actions"><button type="button" class="btn primary" data-agent-dl="key">⬇ ดาวน์โหลด agent ที่ตั้งค่าแล้วของ ${esc(sec.customer)}</button></div>
        <div style="margin-top:8px">คัดลอกไฟล์ไปไว้บน server ของลูกค้า แล้ว<b>ดับเบิลคลิก</b> (กด Yes ที่ถามสิทธิ์ Administrator) — agent ทดสอบการเชื่อมต่อแล้วติดตั้งให้ เริ่มเองทุกครั้งที่ server เปิดเครื่อง</div>
        <details style="margin-top:8px"><summary class="hint">รันจาก PowerShell / Command Prompt แทน</summary>
          <div style="margin-top:6px">ทดสอบ:</div>${copyCmd(shortCmd(agentFileName(sec.customer, sec.id), '-Test'))}
          <div style="margin-top:6px">ติดตั้ง:</div>${copyCmd(shortCmd(agentFileName(sec.customer, sec.id), '-Install'))}</details>
        <details style="margin-top:8px"><summary class="hint">ใช้ไฟล์เปล่า + คำสั่งเต็มแทน</summary>
          <div style="margin-top:6px">ทดสอบ:</div>${copyCmd(`${agentCmd(url, sec.key)} -Test`)}
          <div style="margin-top:6px">ติดตั้ง:</div>${copyCmd(`${agentCmd(url, sec.key)} -Install`)}</details>
        <div class="af-actions"><button type="button" class="btn small" data-key-hide>เก็บแล้ว ซ่อน key</button></div></div>`
    : '';
  const rows = d.keys
    .map(
      (k) => `<tr class="${k.disabled ? 'off' : ''}" style="cursor:default">
        <td><b>${esc(k.customer)}</b>${k.label ? `<div class="hint">${esc(k.label)}</div>` : ''}</td>
        <td class="mono">${esc(k.prefix)}…</td>
        <td class="time hide-sm">${esc(fullTime(k.created))}${k.createdBy ? `<div class="hint">โดย ${esc(k.createdBy)}</div>` : ''}</td>
        <td class="time">${k.lastUsed ? `${ago(k.lastUsed)}<div class="hint mono">${esc(k.lastIp)}</div>` : '<span class="hint">ยังไม่เคยใช้</span>'}</td>
        <td>${k.disabled ? '<span class="status-off">● ปิดอยู่</span>' : '<span class="status-on">● ใช้งานได้</span>'}</td>
        <td class="num" style="white-space:nowrap"><button class="btn small" data-key-toggle="${k.id}" data-disabled="${k.disabled ? '' : '1'}">${k.disabled ? 'เปิดใช้' : 'ปิด'}</button>
          <button class="btn small" data-key-del="${k.id}" data-customer="${esc(k.customer)}">ลบ</button></td></tr>`,
    )
    .join('');
  el.innerHTML = `
    <h3 class="keys-h">API key ของลูกค้า <span class="hint">แยก key ต่อลูกค้า — รู้ว่าข้อมูลมาจากลูกค้ารายไหน (ชื่อที่ agent บอกมาเองปลอมได้ แต่ key ปลอมไม่ได้) · key หลุดปิดได้ทีละราย</span></h3>
    <form class="inline-form" id="key-add">
      ${
        scoped()
          ? `<select name="customer" required aria-label="ลูกค้า">${state.customers.map((c) => `<option>${esc(c.name)}</option>`).join('')}</select>`
          : `<input name="customer" placeholder="ชื่อลูกค้า เช่น บริษัท ก" maxlength="40" required aria-label="ชื่อลูกค้า" list="customer-names" autocomplete="off"><datalist id="customer-names">${state.customers.map((c) => `<option value="${esc(c.name)}">`).join('')}</datalist>`
      }
      <input name="label" placeholder="หมายเหตุ (ไม่บังคับ) เช่น server QA" maxlength="60" aria-label="หมายเหตุ">
      <button class="btn primary">สร้าง key</button>
    </form>
    ${secretBox}
    <div class="table-wrap"><table class="tbl">
      <thead><tr><th>ลูกค้า</th><th>key</th><th class="hide-sm">สร้างเมื่อ</th><th>ใช้ล่าสุด</th><th>สถานะ</th><th></th></tr></thead>
      <tbody>${rows || '<tr style="cursor:default"><td colspan="6" class="hint">ยังไม่มี — สร้าง key ให้ลูกค้าแต่ละรายด้านบน</td></tr>'}
      ${scoped() ? '' : `<tr style="cursor:default"><td><b>key กลาง</b><div class="hint">ใช้ร่วมกันทุกเครื่อง (แบบเดิม) — agent ไม่ถูกจัดเข้าลูกค้ารายใด</div></td><td class="mono">${collector?.apiKey ? esc(collector.apiKey.slice(0, 6)) + '…' : '—'}</td><td class="hide-sm"></td><td></td>
        <td>${d.sharedKey ? '<span class="status-on">● ใช้งานได้</span>' : '<span class="status-off">● ปิดอยู่</span>'}</td>
        <td class="num" style="white-space:nowrap"><button class="btn small" data-shared-toggle="${d.sharedKey ? '' : '1'}">${d.sharedKey ? 'ปิด' : 'เปิดใช้'}</button>
          <button class="btn small" data-shared-rotate>สร้างใหม่</button></td></tr>`}
      </tbody></table></div>`;
}

$('#keys-body').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (e.target.id !== 'key-add') return;
  const f = e.target;
  try {
    const k = await api('/api/keys', { method: 'POST', body: { customer: f.elements.customer.value, label: f.elements.label.value } });
    keysState.secret = k;
    await loadKeys();
    syncCustomers();
    toast({ title: `สร้าง key ของ ${k.customer} แล้ว`, body: 'คัดลอกเก็บไว้ตอนนี้ — key แสดงครั้งเดียว', color: 'var(--good)' });
  } catch (err) {
    toast({ title: 'สร้าง key ไม่สำเร็จ', body: err.message, color: 'var(--sev-critical)' });
  }
});

$('#keys-body').addEventListener('click', async (e) => {
  const t = e.target;
  const cp = t.closest('[data-copy]');
  try {
    if (t.closest('[data-agent-dl]')) {
      const sec = keysState.secret;
      if (sec) await downloadAgent({ key: sec.key, customer: sec.customer, id: sec.id });
    } else if (cp) {
      await navigator.clipboard.writeText(cp.dataset.copy).catch(() => toast({ title: 'คัดลอกไม่สำเร็จ', body: 'เลือกข้อความแล้วกด Ctrl+C แทน' }));
      cp.textContent = 'คัดลอกแล้ว ✓';
      setTimeout(() => (cp.textContent = 'คัดลอก'), 1500);
    } else if (t.closest('[data-key-hide]')) {
      keysState.secret = null;
      renderKeys();
    } else if (t.closest('[data-key-toggle]')) {
      const b = t.closest('[data-key-toggle]');
      const off = Boolean(b.dataset.disabled);
      if (off && !confirm('ปิด key นี้?\nagent ของลูกค้ารายนี้จะส่งข้อมูลไม่ได้จนกว่าจะเปิดใช้อีกครั้ง')) return;
      await api(`/api/keys/${b.dataset.keyToggle}`, { method: 'POST', body: { disabled: off } });
      await loadKeys();
    } else if (t.closest('[data-key-del]')) {
      const b = t.closest('[data-key-del]');
      if (!confirm(`ลบ key ของ "${b.dataset.customer}"?\nagent ที่ใช้ key นี้จะส่งข้อมูลไม่ได้อีก (ลบแล้วกู้คืนไม่ได้ — ถ้าแค่พักไว้ ให้ใช้ "ปิด")`)) return;
      await api(`/api/keys/${b.dataset.keyDel}`, { method: 'DELETE' });
      await loadKeys();
    } else if (t.closest('[data-shared-toggle]')) {
      const on = Boolean(t.closest('[data-shared-toggle]').dataset.sharedToggle);
      if (!on && !confirm('ปิด key กลาง?\nagent ที่ติดตั้งด้วย key กลางจะส่งข้อมูลไม่ได้ — รับเฉพาะ key ของลูกค้า')) return;
      await api('/api/keys/shared', { method: 'POST', body: { enabled: on } });
      await loadCollector();
    } else if (t.closest('[data-shared-rotate]')) {
      if (!confirm('สร้าง key กลางใหม่?\nagent ทุกเครื่องที่ใช้ key กลางเดิมจะส่งข้อมูลไม่ได้ จนกว่าจะรัน -Install ซ้ำด้วย key ใหม่')) return;
      collector = await api('/api/keys/shared/rotate', { method: 'POST' });
      renderCollector();
      await loadKeys();
      toast({ title: 'สร้าง key กลางใหม่แล้ว', body: 'คำสั่งติดตั้งด้านบนใช้ key ใหม่แล้ว', color: 'var(--accent)' });
    }
  } catch (err) {
    toast({ title: 'ทำรายการไม่สำเร็จ', body: err.message, color: 'var(--sev-critical)' });
  }
});

/* ---------- ผู้ใช้และสิทธิ์ (โหมด server) ---------- */
const PERM_TH = {
  view: 'ดูแดชบอร์ด เหตุการณ์ และรายงาน',
  defend: 'บล็อก / ปลดบล็อก IP, สลับโหมดบล็อก',
  agents: 'เปิดรับข้อมูล, จัดการ agent และ API key ของลูกค้า',
  scan: 'ตรวจความปลอดภัยเว็บ, นำเข้ารายงาน ZAP',
  exploit: 'ยิงทดสอบช่องโหว่ (เฉพาะเป้าที่อนุญาตใน config)',
  settings: 'ตั้งค่าแจ้งเตือน, ซอฟต์แวร์ที่เฝ้าข่าวช่องโหว่',
  users: 'จัดการผู้ใช้, ดูบันทึกการใช้งาน',
};
const usersState = { list: [], secret: null, editing: null };

// ตัวเลือก "เห็นทุกลูกค้า / เฉพาะที่เลือก" — customers = null คือทุกลูกค้า
function customerPicker(id, customers) {
  const names = [...new Set([...state.customers.map((c) => c.name), ...(customers || [])])].sort((a, b) => a.localeCompare(b, 'th'));
  const some = Array.isArray(customers);
  return `<div class="cust-pick" data-pick>
    <span>เห็นข้อมูลของ</span>
    <label><input type="radio" name="scope-${id}" value="all" ${some ? '' : 'checked'}> ทุกลูกค้า</label>
    <label><input type="radio" name="scope-${id}" value="some" ${some ? 'checked' : ''}> เฉพาะลูกค้าที่เลือก</label>
    <div class="cust-list" ${some ? '' : 'hidden'}>${
      names.map((n) => `<label><input type="checkbox" value="${esc(n)}" ${some && customers.includes(n) ? 'checked' : ''}> ${esc(n)}</label>`).join('') || '<span class="hint">ยังไม่มีลูกค้า — สร้าง API key ของลูกค้าที่การ์ด "เชื่อมต่อ Server" ก่อน</span>'
    }</div></div>`;
}
const pickedCustomers = (el) => (el.querySelector('input[type=radio]:checked')?.value === 'some' ? [...el.querySelectorAll('input[type=checkbox]:checked')].map((x) => x.value) : null);

async function loadUsers() {
  const d = await api('/api/users');
  usersState.list = d.users;
  $('#require-2fa').checked = Boolean(d.require2fa);
  state.roles = d.roles;
  renderUsers();
}

function roleSelect(cur, attrs = '') {
  return `<select ${attrs}>${Object.entries(state.roles)
    .map(([k, r]) => `<option value="${esc(k)}" ${k === cur ? 'selected' : ''}>${esc(r.label)}</option>`)
    .join('')}</select>`;
}

function renderUsers() {
  const me = state.me?.username;
  $('#user-add-role').innerHTML = Object.entries(state.roles)
    .map(([k, r]) => `<option value="${esc(k)}" ${k === 'viewer' ? 'selected' : ''}>${esc(r.label)}</option>`)
    .join('');
  $('#user-add-scope').innerHTML = customerPicker('new', null);
  $('#user-add-scope').hidden = $('#user-add-role').value === 'admin' || !state.customers.length;
  const sec = usersState.secret;
  $('#user-secret').innerHTML = sec
    ? `<div class="secret-box">รหัสผ่านชั่วคราวของ <b>${esc(sec.username)}</b> — แสดงครั้งเดียว ส่งให้เจ้าของบัญชีทางช่องทางที่ปลอดภัย (ระบบจะบังคับให้ตั้งรหัสใหม่ตอน login ครั้งแรก)
        ${copyCmd(sec.password)}<div class="af-actions"><button type="button" class="btn small" data-user-hide>ส่งให้แล้ว ซ่อน</button></div></div>`
    : '';
  $('#users-body').innerHTML = `<div class="table-wrap"><table class="tbl">
    <thead><tr><th>ชื่อผู้ใช้</th><th>บทบาท</th><th>ลูกค้าที่ดูแล</th><th>สถานะ</th><th class="hide-sm">login ล่าสุด</th><th></th></tr></thead><tbody>
    ${usersState.list
      .map((u) => {
        const self = u.username === me;
        return `<tr class="${u.disabled ? 'off' : ''}" style="cursor:default">
          <td><b>${esc(u.username)}</b>${self ? ' <span class="hint">(คุณ)</span>' : ''}</td>
          <td>${self ? esc(state.roles[u.role]?.label || u.role) : roleSelect(u.role, `class="inline" data-user-role="${u.id}" aria-label="บทบาทของ ${esc(u.username)}"`)}</td>
          <td>${
            u.role === 'admin'
              ? '<span class="hint">ทุกลูกค้า</span>'
              : `<button class="btn small scope-btn" data-user-scope="${u.id}" title="${esc(u.customers ? u.customers.join(', ') : 'เห็นทุกลูกค้า')} — คลิกเพื่อแก้">${esc(u.customers ? u.customers.join(', ') || '(ไม่มี)' : 'ทุกลูกค้า')} ✎</button>`
          }</td>
          <td>${u.disabled ? '<span class="status-off">● ระงับ</span>' : u.mustChange ? '<span class="hint">รอตั้งรหัสผ่าน</span>' : '<span class="status-on">● ใช้งานได้</span>'}${u.twofa ? ' <span class="chip" title="ต้องใส่รหัสจากแอปตอน login">2FA</span>' : ''}</td>
          <td class="time hide-sm">${u.lastLogin ? ago(u.lastLogin) : '<span class="hint">ยังไม่เคย</span>'}</td>
          <td class="num" style="white-space:nowrap">${
            self
              ? ''
              : `<button class="btn small" data-user-reset="${u.id}" data-name="${esc(u.username)}">รีเซ็ตรหัส</button>
            ${u.twofa ? `<button class="btn small" data-user-2fa="${u.id}" data-name="${esc(u.username)}" title="ใช้เมื่อมือถือหายและไม่มีรหัสสำรอง">ปิด 2FA</button>` : ''}
            <button class="btn small" data-user-disable="${u.id}" data-name="${esc(u.username)}" data-disabled="${u.disabled ? '' : '1'}">${u.disabled ? 'เปิดใช้' : 'ระงับ'}</button>
            <button class="btn small" data-user-del="${u.id}" data-name="${esc(u.username)}">ลบ</button>`
          }</td></tr>${
            usersState.editing === u.id && u.role !== 'admin'
              ? `<tr style="cursor:default"><td colspan="6">${customerPicker(u.id, u.customers)}
                <div class="af-actions"><button class="btn primary small" data-scope-save="${u.id}" data-name="${esc(u.username)}">บันทึก</button><button class="btn small" data-scope-cancel>ยกเลิก</button></div></td></tr>`
              : ''
          }`;
      })
      .join('')}</tbody></table></div>`;
  $('#roles-table').innerHTML = `<table class="tbl" style="margin-top:6px"><thead><tr><th>บทบาท</th><th>ทำอะไรได้</th></tr></thead><tbody>
    ${Object.values(state.roles)
      .map((r) => `<tr style="cursor:default"><td><b>${esc(r.label)}</b></td><td>${r.perms.map((p) => esc(PERM_TH[p] || p)).join(' · ')}</td></tr>`)
      .join('')}</tbody></table>`;
  const sel = $('#audit-user');
  const cur = sel.value;
  sel.innerHTML = `<option value="">ทุกคน</option>${usersState.list.map((u) => `<option ${u.username === cur ? 'selected' : ''}>${esc(u.username)}</option>`).join('')}`;
}

$('#user-add').addEventListener('submit', async (e) => {
  e.preventDefault();
  const f = e.target;
  try {
    const r = await api('/api/users', { method: 'POST', body: { username: f.elements.username.value.trim(), role: f.elements.role.value, customers: f.elements.role.value === 'admin' ? null : pickedCustomers($('#user-add-scope')) } });
    usersState.secret = { username: r.user.username, password: r.password };
    f.reset();
    await loadUsers();
    loadAudit();
  } catch (err) {
    toast({ title: 'เพิ่มผู้ใช้ไม่สำเร็จ', body: err.message, color: 'var(--sev-critical)' });
  }
});

$('#users-card').addEventListener('change', async (e) => {
  if (e.target.id === 'require-2fa') {
    try {
      const r = await api('/api/users/require-2fa', { method: 'POST', body: { enabled: e.target.checked } });
      e.target.checked = r.require2fa;
      toast({ title: r.require2fa ? 'บังคับใช้ 2FA ทุกคนแล้ว' : 'เลิกบังคับ 2FA แล้ว', color: 'var(--accent)' });
      loadAudit();
    } catch (err) {
      e.target.checked = !e.target.checked;
      toast({ title: 'ตั้งค่าไม่สำเร็จ', body: err.message, color: 'var(--sev-critical)' });
    }
    return;
  }
  if (e.target.id === 'user-add-role') $('#user-add-scope').hidden = e.target.value === 'admin' || !state.customers.length;
  if (e.target.matches('[data-pick] input[type=radio]')) e.target.closest('[data-pick]').querySelector('.cust-list').hidden = e.target.value !== 'some';
  const sel = e.target.closest('[data-user-role]');
  if (!sel) return;
  try {
    await api(`/api/users/${sel.dataset.userRole}`, { method: 'POST', body: { role: sel.value } });
    toast({ title: 'เปลี่ยนบทบาทแล้ว', body: 'ผู้ใช้คนนั้นต้อง login ใหม่เพื่อใช้สิทธิ์ใหม่', color: 'var(--accent)' });
    loadAudit();
  } catch (err) {
    toast({ title: 'เปลี่ยนบทบาทไม่สำเร็จ', body: err.message, color: 'var(--sev-critical)' });
  }
  loadUsers();
});

$('#users-card').addEventListener('click', async (e) => {
  const t = e.target;
  const b = t.closest('[data-user-reset],[data-user-2fa],[data-user-disable],[data-user-del],[data-user-hide],[data-copy],[data-user-scope],[data-scope-save],[data-scope-cancel]');
  if (!b) return;
  try {
    if (b.dataset.copy !== undefined) {
      await navigator.clipboard.writeText(b.dataset.copy).catch(() => toast({ title: 'คัดลอกไม่สำเร็จ', body: 'เลือกข้อความแล้วกด Ctrl+C แทน' }));
      b.textContent = 'คัดลอกแล้ว ✓';
      setTimeout(() => (b.textContent = 'คัดลอก'), 1500);
      return;
    }
    if (b.dataset.userHide !== undefined) {
      usersState.secret = null;
      return renderUsers();
    }
    if (b.dataset.userScope || b.dataset.scopeCancel !== undefined) {
      const id = Number(b.dataset.userScope) || null;
      usersState.editing = usersState.editing === id ? null : id;
      return renderUsers();
    }
    const name = b.dataset.name;
    if (b.dataset.scopeSave) {
      const customers = pickedCustomers(b.closest('td'));
      await api(`/api/users/${b.dataset.scopeSave}`, { method: 'POST', body: { customers } });
      usersState.editing = null;
      toast({ title: `${name} เห็น${customers ? `เฉพาะ ${customers.join(', ')}` : 'ทุกลูกค้า'}`, body: 'ผู้ใช้คนนั้นต้อง login ใหม่', color: 'var(--accent)' });
    } else if (b.dataset.userReset) {
      if (!confirm(`รีเซ็ตรหัสผ่านของ ${name}?\nรหัสเดิมใช้ไม่ได้ทันที และ ${name} จะถูกออกจากระบบทุกเครื่อง`)) return;
      const r = await api(`/api/users/${b.dataset.userReset}/reset`, { method: 'POST' });
      usersState.secret = { username: r.user.username, password: r.password };
    } else if (b.dataset.user2fa) {
      if (!confirm(`ปิด 2FA ของ ${name}?\nตรวจให้แน่ใจก่อนว่าเป็น ${name} ตัวจริงที่ขอ · ${name} จะถูกออกจากระบบ และ login ด้วยรหัสผ่านอย่างเดียวได้จนกว่าจะเปิด 2FA ใหม่`)) return;
      await api(`/api/users/${b.dataset.user2fa}/2fa-off`, { method: 'POST' });
    } else if (b.dataset.userDisable) {
      const disable = Boolean(b.dataset.disabled);
      if (disable && !confirm(`ระงับบัญชี ${name}?\n${name} จะถูกออกจากระบบทันทีและ login ไม่ได้จนกว่าจะเปิดใช้อีกครั้ง`)) return;
      await api(`/api/users/${b.dataset.userDisable}`, { method: 'POST', body: { disabled: disable } });
    } else if (b.dataset.userDel) {
      if (!confirm(`ลบบัญชี ${name}?\n(ประวัติใน audit log ยังอยู่)`)) return;
      await api(`/api/users/${b.dataset.userDel}`, { method: 'DELETE' });
    }
    await loadUsers();
    loadAudit();
  } catch (err) {
    toast({ title: 'ทำรายการไม่สำเร็จ', body: err.message, color: 'var(--sev-critical)' });
  }
});

/* ---------- audit log ---------- */
const AUDIT_TH = {
  login: 'เข้าสู่ระบบ',
  logout: 'ออกจากระบบ',
  password_change: 'เปลี่ยนรหัสผ่าน',
  denied: 'ถูกปฏิเสธ (ไม่มีสิทธิ์)',
  block: 'บล็อก IP',
  unblock: 'ปลดบล็อก IP',
  mode: 'สลับโหมด',
  collector: 'รับข้อมูลจาก server',
  agent_remove: 'ลบ agent',
  key_create: 'สร้าง API key',
  agent_download: 'ดาวน์โหลด agent (มี key)',
  key_disable: 'ปิด API key',
  key_enable: 'เปิด API key',
  key_delete: 'ลบ API key',
  shared_key: 'key กลาง',
  shared_key_rotate: 'สร้าง key กลางใหม่',
  scan_check: 'ตรวจความปลอดภัยเว็บ',
  scan_zap: 'นำเข้ารายงาน ZAP',
  scan_delete: 'ลบผลตรวจ',
  session_start: 'เริ่มเฝ้าขณะใช้งาน',
  session_stop: 'หยุดเฝ้าขณะใช้งาน',
  exploit_run: '⚡ ยิงทดสอบช่องโหว่',
  exploit_stop: 'หยุดยิงทดสอบ',
  alerts_save: 'แก้ตั้งค่าแจ้งเตือน',
  alert_test: 'ทดสอบแจ้งเตือน',
  vuln_watch: 'แก้ซอฟต์แวร์ที่เฝ้า',
  user_create: 'เพิ่มผู้ใช้',
  user_update: 'แก้ผู้ใช้',
  user_reset: 'รีเซ็ตรหัสผ่าน',
  '2fa_on': 'เปิด 2FA',
  '2fa_off': 'ปิด 2FA ของตัวเอง',
  '2fa_reset': 'ปิด 2FA ให้ผู้ใช้',
  '2fa_require': 'บังคับใช้ 2FA',
  backup_run: 'สำรองข้อมูล',
  user_delete: 'ลบผู้ใช้',
};
const auditState = { rows: [], total: 0 };

async function loadAudit(more = false) {
  if ($('#audit-card').hidden) return;
  const user = $('#audit-user').value;
  const d = await api(`/api/audit?limit=100&offset=${more ? auditState.rows.length : 0}${user ? `&user=${encodeURIComponent(user)}` : ''}`);
  auditState.rows = more ? auditState.rows.concat(d.rows) : d.rows;
  auditState.total = d.total;
  $('#audit').innerHTML = `<thead><tr><th>เวลา</th><th>ผู้ใช้</th><th>การกระทำ</th><th>เป้าหมาย / รายละเอียด</th><th class="hide-sm">IP</th></tr></thead><tbody>${
    auditState.rows
      .map(
        (r) => `<tr style="cursor:default"><td class="time" title="${esc(fullTime(r.ts))}">${ago(r.ts)}</td>
          <td><b>${esc(r.user)}</b>${r.role ? ` <span class="hint">${esc(state.roles[r.role]?.label || r.role)}</span>` : ''}</td>
          <td>${r.ok ? '' : '<span class="audit-fail">✖ </span>'}${esc(AUDIT_TH[r.action] || r.action)}</td>
          <td>${r.target ? `<span class="mono">${esc(r.target)}</span> ` : ''}<span class="hint">${esc(r.detail)}</span></td>
          <td class="mono hide-sm">${esc(r.ip)}</td></tr>`,
      )
      .join('') || '<tr style="cursor:default"><td colspan="5" class="hint">ยังไม่มีรายการ</td></tr>'
  }</tbody>`;
  $('#audit-more').hidden = auditState.rows.length >= auditState.total;
}
$('#audit-user').addEventListener('change', () => loadAudit());
$('#audit-more').addEventListener('click', () => loadAudit(true));

/* ---------- สำรองข้อมูล ---------- */
const mb = (n) => (n < 1048576 ? `${fmtN(Math.max(1, Math.round(n / 1024)))} KB` : `${(n / 1048576).toFixed(1)} MB`);
async function loadBackup() {
  renderBackup(await api('/api/backup'));
}
function renderBackup(b) {
  $('#backup-run').disabled = b.running;
  $('#backup-run').textContent = b.running ? 'กำลังสำรอง…' : 'สำรองตอนนี้';
  const rows = [
    ['สำเร็จล่าสุด', b.last ? `${ago(b.last.ts)}${b.last.events != null ? ` · ${fmtN(b.last.events)} เหตุการณ์` : ''} · ${mb(b.last.size)}` : '<span class="muted">ยังไม่เคย — รอบแรกเริ่มหลังเปิดโปรแกรม 2 นาที</span>'],
    ...(b.error ? [['รอบล่าสุดไม่สำเร็จ', `<b class="status-off">${esc(b.error)}</b>`]] : []),
    ['รอบ', b.enabled ? `ทุก ${fmtN(b.everyHours)} ชั่วโมง · เก็บ ${fmtN(b.keep)} ชุดล่าสุด (มีอยู่ ${fmtN(b.count)})` : '<span class="status-off">ปิดอยู่</span> — สำรองเฉพาะตอนกดปุ่ม'],
    ['เก็บที่', `<span class="mono">${esc(b.dir)}</span>`],
  ];
  $('#backup-body').innerHTML = `<dl class="info">${rows.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join('')}</dl>
    ${b.sameDisk ? '<div class="callout" style="margin-top:12px">สำเนาอยู่ไดรฟ์เดียวกับข้อมูลจริง — ดิสก์เสียหรือโดน ransomware จะหายพร้อมกัน ตั้ง <span class="mono">backup.dir</span> ใน config.json ไปที่เครื่องอื่นหรือ NAS</div>' : ''}
    <p class="hint" style="margin:10px 0 0">ในสำเนามีค่าลับ (token แจ้งเตือน, API key) จำกัดคนเข้าถึงโฟลเดอร์นี้ · แก้รอบ จำนวนชุด และที่เก็บได้ที่ <span class="mono">backup</span> ใน config.json แล้วเริ่ม Sentinel ใหม่</p>`;
}
$('#backup-run').addEventListener('click', async (e) => {
  e.target.disabled = true;
  e.target.textContent = 'กำลังสำรอง…';
  try {
    renderBackup(await api('/api/backup/run', { method: 'POST' }));
    toast({ title: 'สำรองข้อมูลแล้ว', color: 'var(--good)' });
  } catch (err) {
    toast({ title: 'สำรองข้อมูลไม่สำเร็จ', body: err.message, color: 'var(--sev-critical)' });
    loadBackup().catch(() => {});
  }
});

/* ---------- มีอะไรใหม่ ---------- */
const whatsNewKey = () => `sentinel-whatsnew-${state.me?.username || ''}`;
async function showWhatsNew(auto) {
  const w = await api('/api/whatsnew');
  if (!w.items.length) return auto ? undefined : toast({ title: `Sentinel v${w.version}`, body: 'ไม่มีรายการใหม่ของรุ่นนี้', color: 'var(--accent)' });
  // ขึ้นเองเฉพาะหลังอัปเดต และครั้งเดียวต่อผู้ใช้ต่อเบราว์เซอร์
  if (auto && (!w.updated || storage(() => localStorage.getItem(whatsNewKey())) === w.version)) return;
  $('#wn-title').textContent = `มีอะไรใหม่ใน v${w.version}`;
  $('#wn-list').innerHTML = w.items.map((i) => `<li><b>${esc(i.title)}</b><span>${esc(i.text)}</span></li>`).join('');
  $('#wn-more').href = `https://github.com/Sing254463/sentinel/blob/v${encodeURIComponent(w.version)}/CHANGELOG.md`;
  const d = $('#whatsnew');
  if (d.open) return;
  d.returnValue = '';
  d.addEventListener(
    'close',
    () => {
      storage(() => localStorage.setItem(whatsNewKey(), w.version));
      if (d.returnValue === 'tour') startTour();
    },
    { once: true },
  );
  d.showModal();
}
document.addEventListener('click', (e) => {
  if (e.target.closest('[data-whatsnew]')) showWhatsNew(false).catch(() => {});
});

/* ---------- ทัวร์แนะนำ: บอกทีละจุดว่าส่วนไหนทำอะไร ----------
   ข้ามส่วนที่ไม่เห็นบนหน้า (ไม่มีสิทธิ์ / โหมด desktop) ให้เอง · fresh = ของใหม่ในรุ่นนี้ */
const cardOf = (sel) => () => $(sel)?.closest('.card');
const TOUR = [
  { el: () => $('#live'), title: 'สถานะการเชื่อมต่อ', text: '"สด" = หน้านี้รับเหตุการณ์ใหม่ทันทีโดยไม่ต้องกดรีเฟรช ถ้าขึ้น "ขาดการเชื่อมต่อ" แปลว่าติดต่อ Sentinel ไม่ได้' },
  { el: () => $('#mode'), title: 'โหมดการทำงาน', text: () => `"บล็อกอัตโนมัติ" ตัดคำขออันตรายทิ้ง · "เฝ้าดูอย่างเดียว" บันทึกและแจ้งเตือนเฉย ๆ${can('defend') ? ' คลิกเพื่อสลับ' : ''} · มีผลเฉพาะเว็บที่วางหลังตัวดักจับของ Sentinel ไม่ใช่ server ที่ใช้ agent` },
  { el: () => $('#customer'), title: 'เลือกดูทีละลูกค้า', text: 'เลือกแล้วตัวเลข กราฟ ประวัติ และไฟล์ CSV จะเหลือเฉพาะลูกค้ารายนั้น · การแจ้งเตือนที่กระดิ่งยังขึ้นของทุกรายที่คุณดูแล' },
  { el: () => $('#range'), title: 'ช่วงเวลา', text: 'ดูย้อนหลังได้ตั้งแต่ 1 ชั่วโมงถึง 90 วัน มีผลกับทั้งหน้า' },
  { el: () => $('#bell'), title: 'กระดิ่งแจ้งเตือน', text: 'เหตุการณ์ระดับสูงขึ้นไป ตัวเลขสีแดงคือจำนวนที่ยังไม่ได้อ่าน · ปุ่มลำโพงข้าง ๆ เปิดเสียงเตือน' },
  { el: () => $('#kpis'), title: 'ตัวเลขสรุป', text: 'ภาพรวมของช่วงเวลาที่เลือก ดู "ระดับสูง / วิกฤต" ก่อน เพราะเป็นเรื่องที่ควรเข้าไปตรวจ' },
  { el: cardOf('#timeline'), title: 'ไทม์ไลน์การโจมตี', text: 'โดนโจมตีช่วงไหนมากน้อยแค่ไหน สีบอกความรุนแรง · ชี้ที่แท่งเพื่อดูจำนวน' },
  { el: cardOf('#types'), title: 'ประเภทการโจมตี', text: 'โดนแบบไหนบ่อยที่สุด คลิกที่แถบเพื่อกรองประวัติเฉพาะประเภทนั้น' },
  { el: cardOf('#topips'), title: 'IP ที่อันตรายที่สุด', text: () => `เรียงตามคะแนนความเสี่ยง คลิกแถวเพื่อดูทุกอย่างที่ IP นั้นทำ${can('defend') ? ' หรือกด "บล็อก"' : ''}` },
  { el: cardOf('#prio'), title: 'ควรป้องกันอะไรก่อน', text: 'สิ่งที่ควรแก้เป็นอันดับแรก จากการโจมตีที่เจอจริง คลิกเพื่ออ่านวิธีแก้' },
  { el: () => $('#vuln-card'), title: 'ข่าวช่องโหว่ใหม่', text: 'ช่องโหว่ที่เพิ่งประกาศและเกี่ยวกับซอฟต์แวร์ที่คุณใช้ · "ถูกโจมตีจริง" คือต้องรีบอัปเดต' },
  { el: cardOf('#feed'), title: 'ประวัติการโจมตี', text: 'ทุกเหตุการณ์ที่ตรวจพบ คลิกแถวเพื่อดูหลักฐานและวิธีป้องกัน · กรอง ค้นหา และส่งออก CSV ได้' },
  { el: () => $('#blocks-card'), title: 'IP ที่ถูกบล็อก', text: 'รายการ IP ที่ถูกบล็อกอยู่ทั้งแบบอัตโนมัติและบล็อกเอง · มีผลเฉพาะเว็บที่วางหลังตัวดักจับของ Sentinel' },
  { el: cardOf('#info'), title: 'สถานะระบบ', text: () => (scoped() ? 'ลูกค้าที่คุณดูแล ระยะเวลาที่เก็บประวัติ และเลขรุ่น' : 'Sentinel ตั้งค่าไว้อย่างไร แจ้งเตือนทางไหน เก็บประวัติกี่วัน และเป็นรุ่นอะไร') },
  { el: () => $('#alerts-card'), fresh: true, title: 'ตั้งค่าการแจ้งเตือน', text: 'ส่งเข้าอีเมล Office 365, Discord, Telegram, LINE หรือ webhook · เมื่อมีลูกค้าแล้ว เลือกที่ "ช่องทางของ" เพื่อส่งของแต่ละรายไปคนละที่ · server ที่เงียบเกินเวลาที่ตั้งไว้จะแจ้งด้วย' },
  { el: () => $('#backup-card'), fresh: true, title: 'สำรองข้อมูล', text: 'สำรองให้เองทุกวัน · ควรตั้งที่เก็บไปเครื่องอื่น เผื่อเครื่องนี้เสียหรือโดน ransomware' },
  { el: () => $('#users-card'), title: 'ผู้ใช้และสิทธิ์', text: 'เพิ่มคนในทีม เลือกบทบาท และกำหนดที่ "ลูกค้าที่ดูแล" ว่าใครเห็นลูกค้ารายไหน' },
  { el: () => $('#audit-card'), title: 'บันทึกการใช้งาน', text: 'ใครทำอะไร เมื่อไร เช่น login บล็อก IP หรือแก้การตั้งค่า' },
  { el: () => $('#scan-card'), title: 'ตรวจความปลอดภัยเว็บ', text: () => (can('scan') ? 'ใส่ URL แล้วกด "ตรวจ" เพื่อดูว่าเว็บขาดการป้องกันอะไร เปิดหน้าเว็บตามปกติ ไม่ได้โจมตี' : 'ผลตรวจว่าเว็บขาดการป้องกันอะไร และวิธีแก้') },
  { el: () => $('#exploit-card'), title: 'ยิงทดสอบช่องโหว่', text: 'ยิงโจมตีจริงเพื่อพิสูจน์ว่าเจาะได้ไหม ใช้กับเครื่องทดสอบที่ได้รับอนุญาตเท่านั้น · ปิดไว้เป็นค่าเริ่มต้น' },
  { el: () => $('#agents-card'), title: 'เชื่อมต่อ Server (Agent)', text: () => (can('agents') ? 'เพิ่ม server ลูกค้าที่นี่: สร้าง API key ของลูกค้า → ดาวน์โหลด agent → ดับเบิลคลิกบน server · ตารางบอกว่าเครื่องไหนออนไลน์ และซอฟต์แวร์ไหนบนเครื่องต้องอัปเดต' : 'server ที่ส่งข้อมูลเข้ามา เครื่องไหนขาดการติดต่อ และซอฟต์แวร์ไหนต้องอัปเดต') },
  { el: () => $('#user-menu'), fresh: true, title: 'บัญชีของคุณ', text: 'เปิด 2FA เปลี่ยนรหัสผ่าน และออกจากระบบ' },
  { el: () => $('#tour-open'), title: 'ดูทัวร์นี้อีกครั้ง', text: 'กดปุ่มนี้ได้ทุกเมื่อ' },
];
let tour = null; // { steps, i, back: element ที่ focus อยู่ก่อนเปิด }
const tourKey = () => `sentinel-tour-${state.me?.username || ''}`;

function startTour() {
  const steps = TOUR.filter((s) => {
    const el = s.el();
    return el && el.getClientRects().length > 0;
  });
  if (!steps.length || document.body.classList.contains('locked')) return;
  closeDrawer();
  if (!$('#notif').hidden) toggleNotif(false);
  tour = { steps, i: 0, back: document.activeElement };
  $('#tour').hidden = false;
  showTourStep();
  requestAnimationFrame(placeTour);
}

function endTour() {
  if (!tour) return;
  const { back } = tour;
  tour = null;
  $('#tour').hidden = true;
  storage(() => localStorage.setItem(tourKey(), '1'));
  back?.focus?.({ preventScroll: true });
}

function showTourStep() {
  const { steps, i } = tour;
  const s = steps[i];
  const el = s.el();
  $('#tour-n').textContent = `${i + 1} / ${steps.length}`;
  $('#tour-new').hidden = !s.fresh;
  $('#tour-title').textContent = s.title;
  $('#tour-text').textContent = typeof s.text === 'function' ? s.text() : s.text;
  $('[data-tour="back"]').style.visibility = i ? '' : 'hidden';
  $('#tour-next').textContent = i === steps.length - 1 ? 'เสร็จแล้ว' : 'ถัดไป →';
  const top = $('header.top');
  if (top.contains(el)) window.scrollTo(0, 0);
  else window.scrollTo(0, window.scrollY + el.getBoundingClientRect().top - top.getBoundingClientRect().height - 16);
  $('#tour-next').focus({ preventScroll: true });
}

// ตามตำแหน่งทุกเฟรม เพราะการ์ดด้านบนอาจโหลดข้อมูลเสร็จแล้วดันหน้าให้เลื่อน
function placeTour() {
  if (!tour) return;
  const r = tour.steps[tour.i].el().getBoundingClientRect();
  const vw = document.documentElement.clientWidth;
  const vh = window.innerHeight;
  const gap = 6;
  const a = { l: Math.max(r.left - gap, 2), t: Math.max(r.top - gap, 2), r: Math.min(r.right + gap, vw - 2), b: Math.min(r.bottom + gap, vh - 2) };
  const hole = $('#tour-hole').style;
  hole.left = `${a.l}px`;
  hole.top = `${a.t}px`;
  hole.width = `${Math.max(a.r - a.l, 0)}px`;
  hole.height = `${Math.max(a.b - a.t, 0)}px`;
  const box = $('#tour-box');
  const { width: w, height: h } = box.getBoundingClientRect();
  // ใต้จุดที่ชี้ -> เหนือ -> ไม่พอทั้งคู่ (การ์ดสูงกว่าจอ) วางทับมุมล่างขวา
  const y = a.b + 12 + h <= vh - 8 ? a.b + 12 : a.t - 12 - h >= 8 ? a.t - 12 - h : vh - h - 16;
  const x = y === vh - h - 16 ? a.r - w - 16 : a.l;
  box.style.left = `${Math.min(Math.max(x, 12), Math.max(vw - w - 12, 12))}px`;
  box.style.top = `${Math.max(y, 8)}px`;
  requestAnimationFrame(placeTour);
}

function moveTour(d) {
  if (!tour) return;
  const i = tour.i + d;
  if (i < 0) return;
  if (i >= tour.steps.length) return endTour();
  tour.i = i;
  showTourStep();
}

$('#tour').addEventListener('click', (e) => {
  const a = e.target.closest('[data-tour]')?.dataset.tour;
  if (a === 'end') endTour();
  else if (a) moveTour(a === 'next' ? 1 : -1);
});
$('#tour-open').addEventListener('click', startTour);
document.addEventListener('keydown', (e) => {
  if (!tour) return;
  if (e.key === 'Escape') endTour();
  else if (e.key === 'ArrowRight') moveTour(1);
  else if (e.key === 'ArrowLeft') moveTour(-1);
  else if (e.key === 'Tab') {
    // ให้ Tab วนอยู่ในกล่อง ไม่หลุดไปปุ่มด้านหลังที่มองไม่เห็น
    const f = [...$('#tour-box').querySelectorAll('button')].filter((b) => b.style.visibility !== 'hidden');
    const at = f.indexOf(document.activeElement);
    e.preventDefault();
    f[(at + (e.shiftKey ? -1 : 1) + f.length) % f.length].focus();
  }
});

/* ---------- boot ---------- */
async function refreshAll() {
  await loadBlocks();
  await Promise.all([loadOverview(), loadFeed()]);
}

async function boot() {
  const urlToken = new URLSearchParams(location.search).get('token');
  state.token = urlToken || storage(() => sessionStorage.getItem('sentinel-token')) || '';
  if (urlToken) storage(() => sessionStorage.setItem('sentinel-token', urlToken));
  applyTheme(storage(() => localStorage.getItem('sentinel-theme')));

  // โหมด server: ต้อง login ก่อน · แอป desktop: ผู้ใช้ local สิทธิ์เต็ม
  let a = await api('/api/auth');
  if (!a.serverMode && !a.user) {
    // แอป desktop ที่ตั้ง dashboard.token ไว้: api() จะถาม token แล้วลองใหม่
    await api('/api/me');
    a = await api('/api/auth');
  }
  applyAuth(a);
  if (a.serverMode && !a.user) return showLogin();
  if (a.user?.mustChange) return showPassword(true);
  if (a.user?.must2fa) return show2fa(true);
  const savedRange = storage(() => localStorage.getItem('sentinel-range'));
  if (savedRange && RANGE_TH[savedRange]) {
    state.range = savedRange;
    $('#range').querySelectorAll('button').forEach((x) => x.classList.toggle('on', x.dataset.range === savedRange));
  }

  state.defense = await api('/api/defense');
  renderTypeOptions();
  state.info = await api('/api/info');
  renderInfo();
  setupOsNotify();
  state.customer = storage(() => localStorage.getItem('sentinel-customer')) || '';
  await loadCustomers();
  await refreshAll();
  await loadNotifs();
  await loadCollector().catch(() => {});
  if (can('settings')) {
    loadAlerts().catch(() => {});
    loadBackup().catch(() => {});
  }
  if (state.serverMode && can('users')) loadUsers().then(() => loadAudit()).catch(() => {});
  loadScans().catch(() => {});
  if (can('exploit')) loadExploit().catch(() => {});
  loadKevStatus();
  loadVulns();
  loadSession().catch(() => {});
  connect();
  // เพิ่งอัปเดต -> "มีอะไรใหม่" (มีปุ่มไปทัวร์ต่อ) · ใช้ครั้งแรก -> เริ่มทัวร์เลย ครั้งเดียวต่อผู้ใช้
  await showWhatsNew(true).catch(() => {});
  if (!$('#whatsnew').open && !storage(() => localStorage.getItem(tourKey())) && !storage(() => localStorage.getItem(whatsNewKey()))) startTour();
  setInterval(() => collector?.agents.length && renderCollector(), 30_000); // อัปเดต "ติดต่อล่าสุด"
  setInterval(() => api('/api/info').then((i) => ((state.info = i), renderInfo())).catch(() => {}), 30_000);
  setInterval(() => renderFeed(), 60_000);
  setInterval(() => vuln.data && renderVulnStatus(vuln.data.status), 60_000); // "อัปเดตล่าสุด … ที่แล้ว"
}

boot().catch((err) => {
  document.querySelector('main').insertAdjacentHTML('afterbegin', `<div class="card" style="border-color:var(--sev-critical)">โหลดข้อมูลไม่สำเร็จ: ${esc(err.message)}</div>`);
});
