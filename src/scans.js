// ตรวจการตั้งค่าความปลอดภัยของเว็บ (เปิดหน้าเว็บแบบปกติครั้งเดียว ไม่ส่งข้อมูลโจมตี)
// + นำเข้ารายงานจาก OWASP ZAP มาแสดงเป็นภาษาไทย และเก็บประวัติเทียบแต่ละรอบ
import http from 'node:http';
import https from 'node:https';
import { addColumn, db } from './db.js';
import { DEFENSE } from './defense.js';
import { cveReport, findCves, kevLoaded } from './kev.js';

db.exec(`
  CREATE TABLE IF NOT EXISTS scans (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts       INTEGER NOT NULL,
    kind     TEXT NOT NULL,          -- 'check' | 'zap'
    target   TEXT NOT NULL,
    score    INTEGER,
    grade    TEXT,
    counts   TEXT,                   -- JSON {high, medium, low, info, pass}
    findings TEXT NOT NULL,          -- JSON array
    meta     TEXT                    -- JSON
  );
  CREATE INDEX IF NOT EXISTS scans_target ON scans(target, kind, ts);
`);
addColumn('scans', 'created_by', 'TEXT'); // ใครตรวจ (v0.6.0) — ผู้ใช้ที่จำกัดลูกค้าเห็นเฉพาะผลที่ตัวเองตรวจ

/* ---------- ความรู้: คำอธิบายภาษาไทย + วิธีแก้ (Next.js / IIS) ---------- */
const NEXT_HEADERS = (lines) => `// next.config.ts
const nextConfig = {
  async headers() {
    return [{ source: "/(.*)", headers: [
${lines.map((l) => `      ${l},`).join('\n')}
    ] }];
  },
};`;
const IIS_HEADERS = (lines) => `<!-- web.config -->
<system.webServer>
  <httpProtocol>
    <customHeaders>
${lines.map((l) => `      ${l}`).join('\n')}
    </customHeaders>
  </httpProtocol>
</system.webServer>`;

export const KB = {
  https: {
    title: 'ไม่ได้ใช้ HTTPS',
    why: 'ข้อมูลที่รับส่ง (รวมถึงรหัสผ่านและ cookie) วิ่งเป็นข้อความธรรมดา คนที่อยู่ในเครือข่ายเดียวกัน เช่น Wi-Fi เดียวกัน ดักอ่านหรือแก้ไขได้',
    nextjs: 'ให้ reverse proxy / hosting ทำ HTTPS (เช่น IIS, nginx, AWS ALB) แล้ว redirect http → https',
    iis: 'IIS Manager → Bindings → เพิ่ม https พร้อมใบรับรอง แล้วใช้ URL Rewrite redirect http → https',
  },
  cert: {
    title: 'ใบรับรอง HTTPS มีปัญหา',
    why: 'เบราว์เซอร์จะขึ้นเตือน ผู้ใช้จะชินกับการกดข้ามคำเตือน ซึ่งทำให้ถูกหลอกด้วยเว็บปลอมได้ง่าย',
    nextjs: 'ต่ออายุ / เปลี่ยนใบรับรองที่ตัวที่ทำ HTTPS (proxy / hosting)',
    iis: 'IIS Manager → Server Certificates → นำเข้าใบใหม่ แล้วเปลี่ยนใน Bindings ของเว็บ',
  },
  hsts: {
    title: 'ไม่มี Strict-Transport-Security (HSTS)',
    why: 'เบราว์เซอร์ยังยอมเปิดแบบ http ได้ในครั้งแรก ทำให้ถูกดักเปลี่ยนเป็น http ได้',
    nextjs: NEXT_HEADERS(['{ key: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains" }']),
    iis: IIS_HEADERS(['<add name="Strict-Transport-Security" value="max-age=31536000; includeSubDomains" />']),
  },
  csp: {
    title: 'ไม่มี Content-Security-Policy (CSP)',
    why: 'CSP บอกเบราว์เซอร์ว่าโหลดสคริปต์/ไฟล์จากที่ไหนได้บ้าง ถ้าไม่มี เมื่อเกิดช่องโหว่ XSS สคริปต์ของผู้ไม่หวังดีจะทำงานได้เต็มที่',
    nextjs: NEXT_HEADERS([
      `{ key: "Content-Security-Policy", value: "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; connect-src 'self' <URL ของ API>; object-src 'none'; base-uri 'self'; frame-ancestors 'none'" }`,
    ]) + "\n// ตอน dev ต้องเพิ่ม 'unsafe-eval' ใน script-src (ดูคู่มือ Next.js: guides/content-security-policy)",
    iis: IIS_HEADERS([`<add name="Content-Security-Policy" value="default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'" />`]) +
      '\n<!-- เว็บ WebForms มักใช้ inline script: ต้องเพิ่ม script-src \'self\' \'unsafe-inline\' และทดสอบทุกหน้า -->',
  },
  'csp-weak': {
    title: 'CSP ยอมให้ inline script ทำงาน',
    why: "มี 'unsafe-inline' หรือ 'unsafe-eval' ใน script-src ทำให้ CSP กัน XSS ได้น้อยลง (แต่ยังดีกว่าไม่มี) — เว็บส่วนใหญ่จำเป็นต้องใช้ในช่วงแรก",
    nextjs: 'ถ้าต้องการเข้มงวด ใช้ CSP แบบ nonce ผ่าน proxy.ts ตามคู่มือ Next.js (guides/content-security-policy)',
    iis: 'ย้าย inline script ไปเป็นไฟล์ .js แยก แล้วเอา unsafe-inline ออก',
  },
  clickjacking: {
    title: 'ไม่กัน Clickjacking',
    why: 'เว็บอื่นเอาหน้าเว็บนี้ไปซ้อนแบบมองไม่เห็น แล้วหลอกให้ผู้ใช้กดปุ่มในหน้าเราได้ (เช่น ปุ่มยืนยัน / ลบ)',
    nextjs: NEXT_HEADERS(['{ key: "X-Frame-Options", value: "DENY" }', `// และ/หรือ CSP: frame-ancestors 'none'`]),
    iis: IIS_HEADERS(['<add name="X-Frame-Options" value="DENY" />']),
  },
  nosniff: {
    title: 'ไม่มี X-Content-Type-Options: nosniff',
    why: 'เบราว์เซอร์อาจเดาชนิดไฟล์เอง เช่น เอาไฟล์ข้อความที่ผู้ใช้อัปโหลดไปรันเป็นสคริปต์',
    nextjs: NEXT_HEADERS(['{ key: "X-Content-Type-Options", value: "nosniff" }']),
    iis: IIS_HEADERS(['<add name="X-Content-Type-Options" value="nosniff" />']),
  },
  referrer: {
    title: 'ไม่มี Referrer-Policy',
    why: 'เมื่อผู้ใช้กดลิงก์ออกไปเว็บอื่น URL เต็มของหน้าเรา (ซึ่งอาจมีข้อมูลใน query) อาจถูกส่งไปด้วย',
    nextjs: NEXT_HEADERS(['{ key: "Referrer-Policy", value: "strict-origin-when-cross-origin" }']),
    iis: IIS_HEADERS(['<add name="Referrer-Policy" value="strict-origin-when-cross-origin" />']),
  },
  permissions: {
    title: 'ไม่มี Permissions-Policy',
    why: 'ไม่ได้ปิดสิทธิ์ที่เว็บไม่ได้ใช้ เช่น กล้อง ไมค์ ตำแหน่ง — ถ้ามีสคริปต์แปลกปลอมจะขอสิทธิ์เหล่านี้ได้',
    nextjs: NEXT_HEADERS(['{ key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" }']),
    iis: IIS_HEADERS(['<add name="Permissions-Policy" value="camera=(), microphone=(), geolocation=()" />']),
  },
  'powered-by': {
    title: 'บอกเทคโนโลยีที่ใช้ (X-Powered-By)',
    why: 'ผู้ไม่หวังดีรู้ทันทีว่าเว็บใช้อะไร แล้วเลือกช่องโหว่ที่ตรงกับเทคโนโลยีนั้นมาลองได้เร็วขึ้น',
    nextjs: '// next.config.ts\nconst nextConfig = { poweredByHeader: false };',
    iis: '<!-- web.config -->\n<system.webServer>\n  <httpProtocol>\n    <customHeaders>\n      <remove name="X-Powered-By" />\n    </customHeaders>\n  </httpProtocol>\n</system.webServer>',
  },
  'server-version': {
    title: 'บอกเวอร์ชันของ server',
    why: 'header Server / X-AspNet-Version บอกเวอร์ชัน ทำให้รู้ว่าตรงกับช่องโหว่ที่เปิดเผยแล้วตัวไหน',
    nextjs: 'ปิดที่ reverse proxy (เช่น nginx: server_tokens off)',
    iis: '<!-- web.config -->\n<system.web>\n  <httpRuntime enableVersionHeader="false" />\n</system.web>\n<system.webServer>\n  <security>\n    <requestFiltering removeServerHeader="true" />  <!-- IIS 10+ -->\n  </security>\n</system.webServer>\n<!-- ASP.NET MVC: ใส่ MvcHandler.DisableMvcResponseHeader = true ใน Application_Start -->',
  },
  'cookie-httponly': {
    title: 'Cookie ไม่มี HttpOnly',
    why: 'JavaScript อ่าน cookie นี้ได้ ถ้าเป็น cookie ของ session แล้วเว็บมีช่องโหว่ XSS ผู้ไม่หวังดีจะขโมย session ไปสวมรอยได้',
    nextjs: "cookies().set('name', value, { httpOnly: true, secure: true, sameSite: 'lax' })",
    iis: '<!-- web.config -->\n<system.web>\n  <httpCookies httpOnlyCookies="true" requireSSL="true" sameSite="Lax" />\n</system.web>',
  },
  'cookie-secure': {
    title: 'Cookie ไม่มี Secure',
    why: 'cookie อาจถูกส่งผ่าน http ธรรมดา และถูกดักอ่านได้',
    nextjs: "cookies().set('name', value, { secure: true, httpOnly: true, sameSite: 'lax' })",
    iis: '<!-- web.config -->\n<system.web>\n  <httpCookies requireSSL="true" />\n</system.web>',
  },
  'cookie-samesite': {
    title: 'Cookie ไม่มี SameSite',
    why: 'เว็บอื่นอาจส่งคำขอมาที่เว็บเราพร้อม cookie ของผู้ใช้ได้ (CSRF)',
    nextjs: "cookies().set('name', value, { sameSite: 'lax', httpOnly: true, secure: true })",
    iis: '<!-- web.config (.NET 4.7.2+) -->\n<system.web>\n  <httpCookies sameSite="Lax" />\n</system.web>',
  },
  cors: {
    title: 'CORS เปิดกว้างเกินไป',
    why: 'อนุญาตให้ทุกเว็บเรียก API นี้ได้ ถ้า API ใช้ cookie หรือคืนข้อมูลส่วนตัว เว็บอื่นอาจดึงข้อมูลผู้ใช้ไปได้',
    nextjs: 'กำหนด Access-Control-Allow-Origin เป็นโดเมนของเว็บเราเท่านั้น ไม่ใช้ *',
    iis: 'ระบุ origin ที่อนุญาตเป็นรายการ (IIS CORS Module หรือในโค้ด) ไม่ใช้ *',
  },
  'error-page': {
    title: 'แสดงรายละเอียด error ให้ผู้ใช้เห็น',
    why: 'หน้า error แบบละเอียดบอก path ของไฟล์ เวอร์ชัน และบางครั้งคำสั่ง SQL — เป็นข้อมูลชั้นดีให้ผู้ไม่หวังดีวางแผนต่อ',
    nextjs: 'รันด้วย next build && next start (production) ไม่ใช้ next dev บน server จริง และทำหน้า error.tsx ของตัวเอง',
    iis: '<!-- web.config -->\n<system.web>\n  <customErrors mode="RemoteOnly" defaultRedirect="~/Error.aspx" />\n  <compilation debug="false" />\n</system.web>',
  },
  'dir-listing': {
    title: 'เปิดให้ดูรายชื่อไฟล์ในโฟลเดอร์ (Directory Browsing)',
    why: 'ใครก็เห็นไฟล์ทั้งหมดในโฟลเดอร์ รวมถึงไฟล์สำรอง ไฟล์ config ที่ไม่ได้ตั้งใจเปิดเผย',
    nextjs: 'ไม่ควรเกิดกับ Next.js — ตรวจ reverse proxy / static file server',
    iis: '<!-- web.config -->\n<system.webServer>\n  <directoryBrowse enabled="false" />\n</system.webServer>',
  },
  'dev-mode': {
    title: 'เว็บรันในโหมดพัฒนา (development)',
    why: 'โหมด dev แสดง error ละเอียด ช้ากว่า และเปิดความสามารถสำหรับนักพัฒนา — ใช้บนเครื่องตัวเองได้ แต่ห้ามใช้บน server จริง',
    nextjs: 'บน server ใช้ next build แล้ว next start',
    iis: '<compilation debug="false" /> ใน web.config',
  },
  // จาก ZAP (ไม่มีในการตรวจของ Sentinel เอง)
  timestamp: {
    title: 'พบตัวเลขที่ดูเหมือนเวลา (Timestamp Disclosure)',
    why: 'ส่วนใหญ่ ZAP แจ้งผิด เป็นตัวเลขธรรมดาในไฟล์ JavaScript ของ library — ถ้าไม่ใช่เวลาที่เป็นความลับ ไม่ต้องแก้',
    nextjs: 'ไม่ต้องแก้ (ตรวจดูว่าไม่ใช่ข้อมูลสำคัญ)',
    iis: 'ไม่ต้องแก้ (ตรวจดูว่าไม่ใช่ข้อมูลสำคัญ)',
  },
  comments: {
    title: 'พบคอมเมนต์ที่อาจบอกข้อมูลภายใน',
    why: 'ในไฟล์ที่ส่งให้เบราว์เซอร์มีคำอย่าง TODO, password, admin — ถ้ามาจาก library หรือโหมด dev ไม่ต้องกังวล ถ้ามาจากโค้ดของเราให้ลบออก',
    nextjs: 'next build จะตัดคอมเมนต์ออกเอง — ตรวจเฉพาะคอมเมนต์ในโค้ดของเรา',
    iis: 'ลบคอมเมนต์ <!-- --> ที่บอกข้อมูลภายในออกจากไฟล์ .aspx / .html',
  },
  csrf: {
    title: 'ฟอร์มไม่มี token กัน CSRF',
    why: 'เว็บอื่นหลอกให้เบราว์เซอร์ของผู้ใช้ส่งฟอร์มมาที่เว็บเราได้ โดยใช้สิทธิ์ของผู้ใช้คนนั้น',
    nextjs: 'Server Actions ของ Next.js ตรวจ Origin ให้แล้ว · ถ้าใช้ API แยก ให้ใช้ SameSite cookie หรือ token ใน header แทน cookie',
    iis: 'WebForms: ตั้ง Page.ViewStateUserKey = Session.SessionID ใน Page_Init · MVC: ใช้ @Html.AntiForgeryToken() + [ValidateAntiForgeryToken]',
  },
  cache: {
    title: 'หน้าเว็บอาจถูกเก็บใน cache',
    why: 'หน้าที่มีข้อมูลส่วนตัวอาจถูกเก็บไว้ในเครื่องที่ใช้ร่วมกันหรือ proxy',
    nextjs: 'หน้าที่มีข้อมูลส่วนตัว ส่ง Cache-Control: no-store',
    iis: 'Response.Cache.SetCacheability(HttpCacheability.NoCache) ในหน้าที่มีข้อมูลส่วนตัว',
  },
  'server-error': {
    title: 'เว็บเกิด error (5xx) ระหว่างใช้งาน',
    why: "คำขอนี้ทำให้โปรแกรมทำงานผิดพลาด ถ้าเกิดหลังกรอกข้อมูลแปลกๆ (เช่น เครื่องหมาย ' หรือ <) อาจแปลว่าโค้ดเอาข้อมูลจากผู้ใช้ไปใช้ตรงๆ โดยไม่ตรวจ — เช่น ต่อเป็นคำสั่ง SQL",
    nextjs: 'ดู log ของ next dev / server ณ เวลานั้น แล้วแก้ให้ตรวจข้อมูลก่อนใช้ (เช่น zod) และใช้ parameter ในคำสั่ง SQL',
    iis: 'ดู Event Viewer / log ของแอป ณ เวลานั้น · ใช้ SqlCommand + Parameters แทนการต่อข้อความ และตั้ง customErrors ไม่ให้แสดงรายละเอียด',
  },
  info: { title: '', why: 'ข้อมูลประกอบ ไม่ต้องแก้', nextjs: '', iis: '' },
};

// แหล่งอ้างอิงของแต่ละข้อ (OWASP / MDN / เอกสารทางการ) — แสดงในผลตรวจและรายงาน
const OWASP_CS = 'https://cheatsheetseries.owasp.org/cheatsheets/';
const MDN_H = 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/';
const REFS = {
  https: [OWASP_CS + 'Transport_Layer_Security_Cheat_Sheet.html'],
  cert: [OWASP_CS + 'Transport_Layer_Security_Cheat_Sheet.html'],
  hsts: [OWASP_CS + 'HTTP_Strict_Transport_Security_Cheat_Sheet.html', MDN_H + 'Strict-Transport-Security'],
  csp: [OWASP_CS + 'Content_Security_Policy_Cheat_Sheet.html', MDN_H + 'Content-Security-Policy'],
  'csp-weak': [OWASP_CS + 'Content_Security_Policy_Cheat_Sheet.html'],
  clickjacking: [OWASP_CS + 'Clickjacking_Defense_Cheat_Sheet.html', MDN_H + 'X-Frame-Options'],
  nosniff: [MDN_H + 'X-Content-Type-Options', 'https://owasp.org/www-project-secure-headers/'],
  referrer: [MDN_H + 'Referrer-Policy', 'https://owasp.org/www-project-secure-headers/'],
  permissions: [MDN_H + 'Permissions-Policy', 'https://owasp.org/www-project-secure-headers/'],
  'powered-by': ['https://owasp.org/www-project-secure-headers/', OWASP_CS + 'HTTP_Headers_Cheat_Sheet.html'],
  'server-version': ['https://owasp.org/www-project-secure-headers/', OWASP_CS + 'HTTP_Headers_Cheat_Sheet.html'],
  'cookie-httponly': [OWASP_CS + 'Session_Management_Cheat_Sheet.html', MDN_H + 'Set-Cookie'],
  'cookie-secure': [OWASP_CS + 'Session_Management_Cheat_Sheet.html', MDN_H + 'Set-Cookie'],
  'cookie-samesite': [OWASP_CS + 'Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html', MDN_H + 'Set-Cookie'],
  cors: ['https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS', OWASP_CS + 'HTTP_Headers_Cheat_Sheet.html'],
  'error-page': [OWASP_CS + 'Error_Handling_Cheat_Sheet.html'],
  'server-error': [OWASP_CS + 'Error_Handling_Cheat_Sheet.html', OWASP_CS + 'Input_Validation_Cheat_Sheet.html'],
  'dir-listing': ['https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information'],
  'dev-mode': ['https://nextjs.org/docs/app/guides/production-checklist'],
  csrf: [OWASP_CS + 'Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html'],
  cache: [OWASP_CS + 'Session_Management_Cheat_Sheet.html'],
};
for (const [id, refs] of Object.entries(REFS)) if (KB[id]) KB[id].refs = refs;

// ช่องโหว่จริงจากการทดสอบของ ZAP → ใช้คำแนะนำจาก defense.js
const ATTACK_KB = { sqli: 'sqli', xss: 'xss', path_traversal: 'path_traversal', cmd_injection: 'cmd_injection', ssrf: 'ssrf', xxe: 'xxe', nosqli: 'nosqli', crlf: 'crlf', open_redirect: 'open_redirect', deserialization: 'deserialization' };

/* ---------- การตรวจแบบเปิดหน้าเว็บปกติ ---------- */
const UA = 'Sentinel-SecurityCheck/1.0 (passive header check)';

function fetchOnce(target, timeoutMs) {
  return new Promise((resolve, reject) => {
    const u = new URL(target);
    const lib = u.protocol === 'https:' ? https : http;
    const req = lib.request(
      u,
      { method: 'GET', headers: { 'user-agent': UA, accept: 'text/html,*/*' }, timeout: timeoutMs, rejectUnauthorized: false },
      (res) => {
        let cert = null;
        if (u.protocol === 'https:') {
          const c = res.socket.getPeerCertificate?.();
          if (c && c.valid_to) {
            cert = {
              subject: c.subject?.CN || '',
              issuer: c.issuer?.O || c.issuer?.CN || '',
              validTo: Date.parse(c.valid_to),
              authorized: res.socket.authorized,
              error: res.socket.authorizationError ? String(res.socket.authorizationError) : '',
            };
          }
        }
        const chunks = [];
        let size = 0;
        res.on('data', (d) => {
          size += d.length;
          if (size <= 512 * 1024) chunks.push(d);
          else res.destroy();
        });
        const done = () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8'), cert });
        res.on('end', done);
        res.on('close', done);
      },
    );
    req.on('timeout', () => req.destroy(new Error('หมดเวลารอ (ไม่ตอบใน ' + timeoutMs / 1000 + ' วินาที)')));
    req.on('error', reject);
    req.end();
  });
}

function isLocal(host) {
  return /^(localhost|127\.\d+\.\d+\.\d+|\[::1\]|::1)$/i.test(host) || /\.localhost$/i.test(host);
}

// ตรวจจาก header ของคำตอบ — ใช้ทั้งการตรวจครั้งเดียว และการเฝ้าขณะใช้งาน (session.js)
// document = false -> เป็นไฟล์/ API ที่ไม่ใช่หน้าเว็บ: ตรวจเฉพาะ cookie และ CORS
export function headerFindings(h, { isHttps = false, document = true } = {}) {
  const out = [];
  const add = (id, severity, detail, evidence = '') => out.push({ id, severity, title: KB[id].title, detail, evidence });
  const pass = (title) => out.push({ id: 'pass', severity: 'pass', title });
  if (document) {
    if (isHttps) {
      if (!h['strict-transport-security']) add('hsts', 'low', 'ไม่พบ header Strict-Transport-Security');
      else pass('มี HSTS');
    }
    // CSP / clickjacking
    const csp = String(h['content-security-policy'] || '');
    if (!csp) add('csp', 'medium', 'ไม่พบ header Content-Security-Policy');
    else {
      pass('มี Content-Security-Policy');
      const script = (/script-src([^;]*)/i.exec(csp) || /default-src([^;]*)/i.exec(csp) || [])[1] || '';
      if (/'unsafe-inline'|'unsafe-eval'/.test(script) && !/'nonce-|'strict-dynamic'/.test(script)) add('csp-weak', 'info', 'script-src มี ' + (script.match(/'unsafe-(inline|eval)'/g) || []).join(' '));
    }
    if (!h['x-frame-options'] && !/frame-ancestors/i.test(csp)) add('clickjacking', 'medium', 'ไม่มีทั้ง X-Frame-Options และ CSP frame-ancestors');
    else pass('กัน Clickjacking แล้ว');

    if (String(h['x-content-type-options'] || '').toLowerCase() !== 'nosniff') add('nosniff', 'low', 'ไม่พบ X-Content-Type-Options: nosniff');
    else pass('มี X-Content-Type-Options: nosniff');
    if (!h['referrer-policy']) add('referrer', 'info', 'ไม่พบ header Referrer-Policy');
    else pass('มี Referrer-Policy');
    if (!h['permissions-policy']) add('permissions', 'info', 'ไม่พบ header Permissions-Policy');

    // การเปิดเผยข้อมูล
    if (h['x-powered-by']) add('powered-by', 'low', 'X-Powered-By: ' + h['x-powered-by'], String(h['x-powered-by']));
    else pass('ไม่บอก X-Powered-By');
    const ver = ['x-aspnet-version', 'x-aspnetmvc-version'].filter((k) => h[k]).map((k) => `${k}: ${h[k]}`);
    if (h.server && /\d/.test(h.server)) ver.unshift('Server: ' + h.server);
    if (ver.length) add('server-version', 'low', ver.join(' · '), ver.join(' · '));
  }

  // cookie
  const cookies = [].concat(h['set-cookie'] || []);
  for (const c of cookies) {
    const name = c.split('=')[0].trim();
    const attrs = c.toLowerCase();
    const sensitive = /sess|auth|token|login|asp\.net|aspxauth|jwt|sid/i.test(name);
    if (!/;\s*httponly/.test(attrs)) add('cookie-httponly', sensitive ? 'medium' : 'low', `cookie "${name}" ไม่มี HttpOnly${sensitive ? ' (ดูเหมือนเป็น cookie ของการล็อกอิน)' : ''}`, name);
    if (isHttps && !/;\s*secure/.test(attrs)) add('cookie-secure', 'low', `cookie "${name}" ไม่มี Secure`, name);
    if (!/;\s*samesite=/.test(attrs)) add('cookie-samesite', 'low', `cookie "${name}" ไม่มี SameSite`, name);
  }
  if (cookies.length && !out.some((f) => f.id.startsWith('cookie-'))) pass(`ตั้งค่า cookie ถูกต้อง (${cookies.length} ตัว)`);

  // CORS
  if (h['access-control-allow-origin'] === '*') {
    add('cors', String(h['access-control-allow-credentials']) === 'true' ? 'medium' : 'info', 'Access-Control-Allow-Origin: *');
  }

  return out;
}

export async function checkSite(input) {
  let target = String(input || '').trim();
  if (!/^https?:\/\//i.test(target)) target = 'http://' + target;
  let u;
  try {
    u = new URL(target);
  } catch {
    throw new Error('URL ไม่ถูกต้อง');
  }
  if (!/^https?:$/.test(u.protocol)) throw new Error('รองรับเฉพาะ http และ https');

  // ตามการ redirect เอง (สูงสุด 5 ครั้ง) เพื่อบันทึกเส้นทาง
  const chain = [];
  let res;
  let cur = u.href;
  for (let i = 0; i < 6; i++) {
    const t0 = Date.now();
    res = await fetchOnce(cur, 15000);
    chain.push({ url: cur, status: res.status, ms: Date.now() - t0 });
    if (res.status >= 300 && res.status < 400 && res.headers.location && i < 5) {
      cur = new URL(res.headers.location, cur).href;
      continue;
    }
    break;
  }
  const final = new URL(cur);
  const h = res.headers;
  const local = isLocal(final.hostname);
  const isHttps = final.protocol === 'https:';
  const out = [];
  const add = (id, severity, detail, evidence = '') => out.push({ id, severity, title: KB[id].title, detail, evidence });
  const pass = (title) => out.push({ id: 'pass', severity: 'pass', title });

  // HTTPS
  if (!isHttps) {
    if (local) out.push({ id: 'https', severity: 'info', title: KB.https.title, detail: 'เป็นเครื่องตัวเอง (localhost) จึงไม่จำเป็น แต่บน server จริงต้องใช้ HTTPS' });
    else add('https', 'medium', 'หน้าเว็บเปิดผ่าน http ธรรมดา');
  } else {
    pass('ใช้ HTTPS');
    if (res.cert) {
      const days = Math.floor((res.cert.validTo - Date.now()) / 86400000);
      if (days < 0) add('cert', 'high', `ใบรับรองหมดอายุแล้ว ${-days} วัน`, res.cert.subject);
      else if (!res.cert.authorized) add('cert', 'medium', `เบราว์เซอร์จะไม่เชื่อถือใบรับรองนี้ (${res.cert.error})`, res.cert.subject);
      else if (days < 30) add('cert', 'low', `ใบรับรองจะหมดอายุในอีก ${days} วัน`, res.cert.subject);
      else pass(`ใบรับรองใช้ได้ (เหลือ ${days} วัน · ออกโดย ${res.cert.issuer})`);
    }
  }
  // redirect ไปเว็บอื่น
  const hosts = [...new Set(chain.map((c) => new URL(c.url).host))];
  if (hosts.length > 1) out.push({ id: 'info', severity: 'info', title: 'มีการ redirect ไปโดเมนอื่น', detail: hosts.join(' → ') });

  out.push(...headerFindings(h, { isHttps }));

  // เนื้อหาหน้า
  const body = res.body || '';
  if (/<title>\s*Index of \/|\[To Parent Directory\]|<title>[^<]*- \/<\/title>/i.test(body)) add('dir-listing', 'medium', 'หน้านี้แสดงรายชื่อไฟล์ในโฟลเดอร์');
  if (/Server Error in '.*' Application|<b>\s*Stack Trace:|Exception Details:|at [\w.]+\(.*\) in [A-Z]:\\/i.test(body)) add('error-page', 'medium', 'หน้าเว็บแสดงรายละเอียด error ของ ASP.NET (stack trace)');
  else if (res.status >= 500) out.push({ id: 'info', severity: 'info', title: `หน้านี้ตอบ error ${res.status}`, detail: 'ตรวจว่าเว็บทำงานปกติก่อน ผลตรวจอาจไม่ครบ' });
  if (/<compilation[^>]+debug="true"/i.test(body) || /__nextjs|webpack-hmr|turbopack-hmr|\/_next\/static\/chunks\/[^"']*(?:react-refresh|hmr-client)/i.test(body) || /data-nextjs-dev/i.test(body)) {
    add('dev-mode', local ? 'info' : 'medium', local ? 'เป็นเครื่องตัวเอง ใช้โหมด dev ได้ตามปกติ' : 'เว็บบน server รันในโหมดพัฒนา');
  }
  if (/name="__VIEWSTATE"/i.test(body)) out.push({ id: 'info', severity: 'info', title: 'เว็บนี้เป็น ASP.NET WebForms', detail: 'ควรตรวจ web.config ด้วย: customErrors, compilation debug="false", httpCookies' });

  return finalize('check', final.href, out, { chain, status: res.status, server: h.server || '', headers: pickShown(h), cert: res.cert });
}

function pickShown(h) {
  const keys = ['server', 'x-powered-by', 'x-aspnet-version', 'content-security-policy', 'x-frame-options', 'x-content-type-options', 'strict-transport-security', 'referrer-policy', 'permissions-policy', 'access-control-allow-origin', 'set-cookie', 'cache-control'];
  const o = {};
  for (const k of keys) if (h[k] !== undefined) o[k] = Array.isArray(h[k]) ? h[k].map((c) => c.replace(/=([^;]{4})[^;]*/, '=$1…')) : h[k];
  return o;
}

/* ---------- นำเข้ารายงาน ZAP ---------- */
const ZAP_MAP = {
  10038: 'csp', 10055: 'csp-weak', 10020: 'clickjacking', 10021: 'nosniff', 10035: 'hsts', 10037: 'powered-by',
  10036: 'server-version', 10061: 'server-version', 10010: 'cookie-httponly', 10011: 'cookie-secure', 10054: 'cookie-samesite',
  10098: 'cors', 10096: 'timestamp', 10027: 'comments', 10202: 'csrf', 20012: 'csrf', 90022: 'error-page', 10023: 'error-page',
  10033: 'dir-listing', 10015: 'cache', 10049: 'cache', 10063: 'permissions', 10109: 'info', 10104: 'info',
  40012: 'xss', 40014: 'xss', 40016: 'xss', 40017: 'xss', 40026: 'xss',
  40018: 'sqli', 40019: 'sqli', 40020: 'sqli', 40021: 'sqli', 40022: 'sqli', 40024: 'sqli', 40027: 'sqli', 90018: 'sqli',
  6: 'path_traversal', 90020: 'cmd_injection', 40046: 'ssrf',
  90023: 'xxe', 40033: 'nosqli', 40003: 'crlf', 20019: 'open_redirect', 90002: 'deserialization',
};
const RISK = ['info', 'low', 'medium', 'high'];

const strip = (s) =>
  String(s || '')
    .replace(/<\/(p|div|li|br)>/gi, '\n')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&')
    .replace(/[ \t]+/g, ' ')
    .replace(/\n\s*\n+/g, '\n')
    .trim();

/**
 * ผูก CVE กับข้อค้นพบ แล้วเทียบกับรายการ CISA KEV
 * raise = true: ถ้ามี CVE ที่ถูกโจมตีจริงอยู่ใน KEV ให้ปรับเป็นระดับสูง (ใช้กับผลที่ยืนยันว่าเว็บมีช่องโหว่นั้น เช่น จาก ZAP)
 */
export function attachCves(f, cves, { raise = false } = {}) {
  if (!cves?.length) return f;
  f.cves = cveReport(cves);
  f.kevLoaded = kevLoaded();
  if (raise && f.cves.some((c) => c.kev) && f.severity !== 'high') {
    f.kevRaisedFrom = f.severity;
    f.severity = 'high';
  }
  return f;
}

function zapAlert({ pluginId, risk, name, desc, solution, urls, count, cwe, cveText }) {
  const id = ZAP_MAP[pluginId];
  const atk = ATTACK_KB[id];
  const kb = atk ? null : KB[id];
  const d = atk ? DEFENSE[atk] : null;
  const f = {
    id: id || 'zap-' + pluginId,
    pluginId,
    severity: RISK[risk] || 'info',
    title: d ? `${d.label}` : kb && kb.title ? kb.title : name,
    zapName: name,
    detail: urls.length ? `พบ ${count || urls.length} จุด` : '',
    urls: urls.slice(0, 20),
    count: count || urls.length,
    cwe,
    attack: atk || null,
    // ไม่รู้จัก → ใช้คำอธิบายภาษาอังกฤษของ ZAP
    why: d ? d.what : kb ? kb.why : strip(desc).slice(0, 600),
    defend: d ? d.defend : null,
    refs: d ? d.refs : null,
    fix: d ? null : kb ? null : strip(solution).slice(0, 600),
  };
  // ZAP มักใส่ CVE ไว้ใน reference / other info (เช่น ไลบรารี JS ที่มีช่องโหว่, Log4Shell, Spring4Shell)
  return attachCves(f, findCves(cveText), { raise: true });
}

export function parseZapReport(text) {
  const t = String(text || '').replace(/^﻿/, '').trim();
  const alerts = [];
  let site = '';
  let generated = '';

  if (t.startsWith('{')) {
    let j;
    try {
      j = JSON.parse(t);
    } catch {
      throw new Error('ไฟล์ JSON เสียหาย');
    }
    generated = j['@generated'] || '';
    for (const s of [].concat(j.site || [])) {
      site ||= s['@name'] || '';
      for (const a of s.alerts || []) {
        alerts.push(
          zapAlert({
            pluginId: Number(a.pluginid),
            risk: Number(a.riskcode),
            name: a.name || a.alert,
            desc: a.desc,
            solution: a.solution,
            urls: [...new Set((a.instances || []).map((i) => `${i.method || 'GET'} ${i.uri}${i.param ? ` (ช่อง: ${i.param})` : ''}`))],
            count: Number(a.count) || (a.instances || []).length,
            cwe: a.cweid,
            cveText: JSON.stringify(a),
          }),
        );
      }
    }
  } else if (/ZAP|OWASP/i.test(t.slice(0, 2000)) && /<table class="results">/i.test(t)) {
    site = strip((/Site:\s*([^<]*)/i.exec(t) || [])[1] || '');
    generated = strip((/Generated on\s*([^<]*)/i.exec(t) || [])[1] || '');
    for (const block of t.split(/<table class="results">/i).slice(1)) {
      const b = block.split(/<\/table>/i)[0];
      const pluginId = Number((/<a\s+id="(\d+)"/.exec(b) || [])[1]);
      const risk = Number((/class="risk-(\d)"/.exec(b) || [])[1] ?? 0);
      const name = strip((/<th class="risk-\d">([\s\S]*?)<\/th>/i.exec(b) || [])[1] || '');
      const rows = [...b.matchAll(/<td[^>]*class="indent(\d)"[^>]*>([\s\S]*?)<\/td>\s*<td[^>]*>([\s\S]*?)<\/td>/gi)];
      const field = (label) => strip((new RegExp(`<td[^>]*>\\s*${label}\\s*</td>\\s*<td[^>]*>([\\s\\S]*?)</td>`, 'i').exec(b) || [])[1] || '');
      const urls = [];
      let cur = null;
      for (const [, , k, v] of rows) {
        const key = strip(k);
        if (key === 'URL') {
          cur = { url: strip(v), method: 'GET', param: '' };
          urls.push(cur);
        } else if (cur && key === 'Method') cur.method = strip(v);
        else if (cur && key === 'Parameter') cur.param = strip(v);
      }
      if (!name) continue;
      alerts.push(
        zapAlert({
          pluginId,
          risk,
          name,
          desc: field('Description'),
          solution: field('Solution'),
          urls: [...new Set(urls.map((u) => `${u.method} ${u.url}${u.param ? ` (ช่อง: ${u.param})` : ''}`))],
          count: Number(field('Instances')) || urls.length,
          cwe: field('CWE Id'),
          cveText: b,
        }),
      );
    }
  } else {
    throw new Error('ไม่ใช่รายงานของ ZAP — ให้ใช้ Report → Generate Report แบบ Traditional HTML หรือ Traditional JSON');
  }
  if (!site) throw new Error('อ่านรายงานไม่ได้ (ไม่พบชื่อเว็บที่ตรวจ)');
  alerts.sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity]);
  return finalize('zap', site, alerts, { generated, source: 'OWASP ZAP' });
}

/* ---------- คะแนน + เก็บประวัติ + เทียบกับรอบก่อน ---------- */
const SEV_ORDER = { high: 0, medium: 1, low: 2, info: 3, pass: 4 };
const PENALTY = { high: 30, medium: 12, low: 4, info: 0, pass: 0 };

export function finalize(kind, target, findings, meta) {
  findings.sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity]);
  const counts = { high: 0, medium: 0, low: 0, info: 0, pass: 0 };
  for (const f of findings) counts[f.severity]++;
  // ปัญหาเดียวกันหลายจุดหักคะแนนครั้งเดียว
  const seen = new Set();
  let score = 100;
  for (const f of findings) {
    const k = f.id + f.severity;
    if (seen.has(k)) continue;
    seen.add(k);
    score -= PENALTY[f.severity];
  }
  score = Math.max(0, score);
  const grade = counts.high ? (score >= 50 ? 'D' : 'F') : score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  return { kind, target: normTarget(target), ts: Date.now(), score, grade, counts, findings, meta };
}

function normTarget(t) {
  try {
    const u = new URL(t);
    return u.origin + (u.pathname === '/' ? '' : u.pathname);
  } catch {
    return String(t);
  }
}

const keyOf = (f) => (f.severity === 'pass' ? null : `${f.id}|${f.zapName || f.title}|${f.evidence || ''}`);

/** @param {{by?: string, ownOnly?: boolean}} o ownOnly = เทียบกับผลก่อนหน้าเฉพาะของผู้ใช้คนนี้ */
export function saveScan(r, { by = '', ownOnly = false } = {}) {
  const prev = db
    .prepare(`SELECT findings FROM scans WHERE target = ? AND kind = ? ${ownOnly ? 'AND created_by = ?' : ''} ORDER BY ts DESC LIMIT 1`)
    .get(r.target, r.kind, ...(ownOnly ? [by] : []));
  let compare = null;
  if (prev) {
    const before = new Map(JSON.parse(prev.findings).map((f) => [keyOf(f), f]).filter(([k]) => k));
    const now = new Map(r.findings.map((f) => [keyOf(f), f]).filter(([k]) => k));
    compare = {
      fixed: [...before.keys()].filter((k) => !now.has(k)).map((k) => before.get(k).title),
      added: [...now.keys()].filter((k) => !before.has(k)).map((k) => now.get(k).title),
      remaining: [...now.keys()].filter((k) => before.has(k)).length,
    };
  }
  r.meta = { ...r.meta, compare };
  const info = db
    .prepare('INSERT INTO scans(ts, kind, target, score, grade, counts, findings, meta, created_by) VALUES(?,?,?,?,?,?,?,?,?)')
    .run(r.ts, r.kind, r.target, r.score, r.grade, JSON.stringify(r.counts), JSON.stringify(r.findings), JSON.stringify(r.meta), by || null);
  return { id: Number(info.lastInsertRowid), ...r };
}

/** by = เฉพาะผลที่ผู้ใช้คนนี้ตรวจ (ไม่ระบุ = ทั้งหมด) */
export function listScans({ by = null, limit = 50 } = {}) {
  return db
    .prepare(`SELECT id, ts, kind, target, score, grade, counts, created_by FROM scans ${by === null ? '' : 'WHERE created_by = ?'} ORDER BY ts DESC LIMIT ?`)
    .all(...(by === null ? [] : [by]), limit)
    .map((r) => ({ ...r, counts: JSON.parse(r.counts) }));
}

export function getScan(id) {
  const r = db.prepare('SELECT * FROM scans WHERE id = ?').get(id);
  if (!r) return null;
  return { ...r, counts: JSON.parse(r.counts), findings: JSON.parse(r.findings), meta: JSON.parse(r.meta || '{}') };
}

// ซอฟต์แวร์ที่เห็นจาก header ของเว็บที่เคยตรวจ -> ใช้เป็นคำที่เฝ้าในฟีดข่าวช่องโหว่โดยอัตโนมัติ
const TECH = [
  [/microsoft-iis/i, ['IIS', 'HTTP.sys']],
  [/asp\.net/i, ['ASP.NET', '.NET Framework']],
  [/kestrel/i, ['ASP.NET Core']],
  [/nginx/i, ['nginx']],
  [/apache/i, ['Apache HTTP Server']],
  [/next\.js/i, ['Next.js']],
  [/express/i, ['Express']],
  [/php/i, ['PHP']],
];
export function scanTech() {
  const found = new Set();
  for (const { meta } of db.prepare("SELECT meta FROM scans WHERE kind = 'check' ORDER BY ts DESC LIMIT 200").all()) {
    let h;
    try {
      h = JSON.parse(meta || '{}').headers || {};
    } catch {
      continue;
    }
    const text = [h.server, h['x-powered-by'], h['x-aspnet-version'] ? 'ASP.NET' : ''].filter(Boolean).join(' ');
    for (const [re, words] of TECH) if (re.test(text)) words.forEach((w) => found.add(w));
  }
  return [...found];
}

export function deleteScan(id) {
  return db.prepare('DELETE FROM scans WHERE id = ?').run(id).changes > 0;
}
