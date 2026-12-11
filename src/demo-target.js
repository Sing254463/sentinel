// เว็บแอปตัวอย่าง ("ร้านค้าเดโม") ไว้ให้ Sentinel ป้องกันระหว่างทดลองใช้
// ในการใช้งานจริง ให้ตั้ง sensor.upstream ไปที่แอปของคุณ และปิด demoTarget.enabled
import http from 'node:http';
import { config } from './config.js';

const PRODUCTS = [
  { id: 1, name: 'กาแฟคั่วเข้ม', price: 250 },
  { id: 2, name: 'ชาเขียวมัทฉะ', price: 320 },
  { id: 3, name: 'แก้วเซรามิก', price: 180 },
];

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

function page(title, inner) {
  return `<!doctype html><html lang="th"><head><meta charset="utf-8"><title>${title}</title></head>
<body style="font-family:system-ui,sans-serif;max-width:640px;margin:40px auto;padding:0 16px">
<h1>☕ ร้านค้าเดโม</h1><p style="color:#666">แอปตัวอย่างที่ถูกป้องกันโดย Sentinel</p>${inner}</body></html>`;
}

function readBody(req) {
  return new Promise((resolve) => {
    let b = '';
    req.on('data', (c) => (b += c));
    req.on('end', () => resolve(b));
  });
}

export function startDemoTarget() {
  const server = http.createServer(async (req, res) => {
    let url;
    try {
      url = new URL(req.url, 'http://demo');
    } catch {
      // คำขอที่ path เพี้ยน (เช่น payload แปลก ๆ จากตัวสแกน) ต้องไม่ทำให้ server ล่ม
      res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8' });
      return res.end('bad request');
    }
    const body = await readBody(req);
    const html = (status, s) => {
      res.writeHead(status, { 'content-type': 'text/html; charset=utf-8' });
      res.end(s);
    };
    const json = (status, o) => {
      res.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify(o));
    };

    if (url.pathname === '/') {
      return html(200, page('ร้านค้าเดโม', `<form action="/search"><input name="q" placeholder="ค้นหาสินค้า"><button>ค้นหา</button></form>
        <ul>${PRODUCTS.map((p) => `<li><a href="/product?id=${p.id}">${p.name}</a> — ${p.price} บาท</li>`).join('')}</ul><a href="/login">เข้าสู่ระบบ</a>`));
    }
    if (url.pathname === '/search') {
      const q = url.searchParams.get('q') || '';
      const hits = PRODUCTS.filter((p) => p.name.includes(q));
      return html(200, page('ค้นหา', `<p>ผลการค้นหา "${esc(q)}": ${hits.length} รายการ</p>`));
    }
    if (url.pathname === '/product') {
      const p = PRODUCTS.find((x) => String(x.id) === url.searchParams.get('id'));
      return p ? html(200, page(p.name, `<h2>${p.name}</h2><p>${p.price} บาท</p>`)) : html(404, page('ไม่พบ', 'ไม่พบสินค้า'));
    }
    if (url.pathname === '/login') {
      if (req.method === 'GET')
        return html(200, page('เข้าสู่ระบบ', '<form method="post"><input name="username"><input name="password" type="password"><button>เข้าสู่ระบบ</button></form>'));
      const p = new URLSearchParams(body);
      let user = p.get('username');
      let pass = p.get('password');
      if (!user && body.startsWith('{')) {
        try {
          ({ username: user, password: pass } = JSON.parse(body));
        } catch {}
      }
      return user === 'demo' && pass === 'demo1234' ? json(200, { ok: true }) : json(401, { ok: false, error: 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง' });
    }
    if (url.pathname === '/api/products') return json(200, PRODUCTS);
    if (url.pathname === '/api/chat' && req.method === 'POST') return json(200, { reply: 'สวัสดีครับ มีอะไรให้ช่วยเกี่ยวกับสินค้าไหมครับ' });
    if (url.pathname === '/api/fetch') return json(200, { ok: true, note: 'demo endpoint' });
    return html(404, page('404', 'ไม่พบหน้านี้'));
  });
  server.listen(config.demoTarget.port, '127.0.0.1');
  return server;
}
