// ทำงานใน Electron (test/ui/run.mjs เป็นตัวเปิด) — พิมพ์ผลทีละบรรทัดเป็น JSON
const { app, BrowserWindow } = require('electron');
const fs = require('fs');
const path = require('path');
const { pathToFileURL } = require('url');

const ROOT = path.resolve(__dirname, '../..');
const VERSION = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;
const { UI_MODE: MODE, UI_SHOTS: SHOTS, UI_DATA, UI_PW: PW } = process.env;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
app.setPath('userData', UI_DATA);
const ok = (c, n, x = '') => process.stdout.write(`${JSON.stringify({ c: Boolean(c), n, x })}\n`);

app.whenReady().then(async () => {
  let code = 0;
  try {
    const T = await import(pathToFileURL(path.join(ROOT, 'src/totp.js')).href);
    const { qrRows } = await import(pathToFileURL(path.join(ROOT, 'src/qr.js')).href);
    const errs = [];
    const win = async (part, wd = 1200, ht = 900) => {
      const w = new BrowserWindow({ width: wd, height: ht, show: false, webPreferences: { partition: part, offscreen: true } });
      w.webContents.on('console-message', (e) => e.level === 'error' && !/401|403|400/.test(e.message) && errs.push(e.message));
      w.js = (c) => w.webContents.executeJavaScript(`(async()=>{${c}})()`);
      w.img = async () => {
        await sleep(400);
        return w.webContents.capturePage();
      };
      w.shot = async (n) => fs.writeFileSync(path.join(SHOTS, `${n}.png`), (await w.img()).toPNG());
      await w.loadURL('http://127.0.0.1:9790/');
      await sleep(500);
      return w;
    };
    const login = (w, u) => w.js(`const f=document.querySelector('#login-form');f.elements.username.value='${u}';f.elements.password.value='${PW}';f.requestSubmit()`);
    const quiet = (w) => w.js(`document.querySelector('[data-tour=end]')?.click();document.querySelector('#whatsnew').close()`);
    const vis = (w, s) => w.js(`const e=document.querySelector('${s}');return !!e&&e.getClientRects().length>0`);
    const txt = (w, s) => w.js(`return document.querySelector('${s}').innerText`);
    const submit = (w, v) =>
      w.js(`const f=document.querySelector('#tfa-form');for(const [k,x] of Object.entries(${JSON.stringify(v)}))f.elements[k].value=x;f.requestSubmit()`);
    const secret = async (w) => (await txt(w, '.tfa-key')).replace(/\s/g, '');
    // อ่านลาย QR ที่วาดบนจอกลับเป็นแถวของ 0/1 (ไม่รวมขอบขาว 4 ช่อง)
    const drawn = (w) =>
      w.js(`const n=document.querySelector('.tfa-qr').viewBox.baseVal.width-8,g=Array.from({length:n},()=>Array(n).fill('0'));
        for(const m of document.querySelector('.tfa-qr path').getAttribute('d').matchAll(/M(\\d+) (\\d+)h/g))g[m[2]-4][m[1]-4]='1';return g.map(r=>r.join('')).join()`);

    if (MODE === 'main') {
      const w = await win('a');
      ok(!(await vis(w, '#login-code')), 'หน้า login ปกติ ไม่มีช่องรหัส 2FA');
      await login(w, 'admin');
      await sleep(2500);
      await quiet(w);
      ok(
        /ถูกถอนแล้ว/.test(await txt(w, '#agents-body')) && /ต้องใช้ agent 1\.7/.test(await txt(w, '#agents-body')),
        'ตาราง agent: ถูกถอน / รุ่นเก่า',
        await txt(w, '#agents-body'),
      );
      await w.js(`window.scrollTo(0,document.querySelector('#agents-card').offsetTop-70)`);
      await w.shot('a1-agents');
      const feed = await txt(w, '#feed');
      ok(/ถูกเข้ารหัสจำนวนมาก/.test(feed) && /ถูกถอน/.test(feed), 'ขึ้นในประวัติ', feed.slice(0, 400));
      ok(!(await w.js('return window.__x')), 'ชื่อผู้ถอนไม่กลายเป็นโค้ด');
      await w.js(`[...document.querySelectorAll('#feed tr')].find(r=>/เรียกค่าไถ่/.test(r.innerText)&&/สำเนา/.test(r.innerText)).click()`);
      await sleep(700);
      const dt = await txt(w, '#d-body');
      ok(/ตัดเครื่องออกจากเครือข่าย/.test(dt) && /T1490/.test(dt) && /รายละเอียด/.test(dt), 'รายละเอียด ransomware + วิธีรับมือ + MITRE', dt.slice(0, 500));
      await w.shot('a2-ransom');
      await w.js(`document.querySelector('#scrim').click()`);
      ok(/ยังไม่เคย/.test(await txt(w, '#backup-body')), 'การ์ดสำรอง: ยังไม่เคย', await txt(w, '#backup-body'));
      await w.js(`document.querySelector('#backup-run').click()`);
      await sleep(2500);
      const bt = await txt(w, '#backup-body');
      ok(/เหตุการณ์/.test(bt) && /ไดรฟ์เดียวกับข้อมูลจริง/.test(bt), 'กดสำรองตอนนี้', bt);
      await w.js(`window.scrollTo(0,document.querySelector('#alerts-card').offsetTop-70)`);
      await w.shot('a3-backup');
      await w.js(`const f=document.querySelector('#alert-global');f.elements.agentSilentMin.value=20;f.requestSubmit()`);
      await sleep(700);
      ok((await w.js(`return (await (await fetch('/api/alerts')).json()).agentSilentMin`)) === 20, 'บันทึกเวลาเงียบ');
      await w.js(`const f=document.querySelector('#alert-global');f.elements.agentSilentMin.value=1;f.requestSubmit()`);
      await sleep(500);
      ok((await w.js(`return (await (await fetch('/api/alerts')).json()).agentSilentMin`)) === 20, 'ค่าที่ไม่ถูกต้องไม่ถูกบันทึก');
      await w.js(`document.querySelector('#require-2fa').click()`);
      await sleep(600);
      ok(!(await w.js(`return document.querySelector('#require-2fa').checked`)), 'บังคับไม่ได้ถ้าตัวเองยังไม่เปิด (สวิตช์เด้งกลับ)');
      await w.js(`document.querySelector('#me-btn').click();document.querySelector('#tfa-open').click()`);
      await sleep(300);
      ok(await vis(w, '#tfa-form'), 'เปิดหน้าตั้งค่า 2FA');
      await w.shot('a4-tfa1');
      await submit(w, { password: 'ผิด' });
      await sleep(600);
      ok(/ไม่ถูกต้อง/.test(await txt(w, '#tfa-err')), 'รหัสผ่านผิด');
      await submit(w, { password: PW });
      await sleep(800);
      const key = await secret(w);
      await w.shot('a5-qr');
      ok(/^[A-Z2-7]{32}$/.test(key) && (await drawn(w)) === qrRows(T.otpauth('admin', key)).join(), 'QR บนจอตรงกับกุญแจที่แสดง', key);
      const t0 = Math.floor(Date.now() / 30000);
      await submit(w, { code: T.codeAt(key, t0) });
      await sleep(800);
      const codes = (await txt(w, '.tfa-codes')).match(/[A-Z2-7]{5}-[A-Z2-7]{5}/g);
      ok(codes?.length === 10, 'แสดงรหัสสำรอง', codes);
      await w.shot('a6-codes');
      await w.js(`document.querySelector('#tfa-form').requestSubmit()`);
      await sleep(2500);
      await quiet(w);
      ok(/2FA/.test(await txt(w, '#users-body')) && (await w.js(`return document.querySelector('#tfa-open').textContent`)) === 'ปิด 2FA', 'เปิดแล้วขึ้นป้าย + เมนูเปลี่ยน');
      const w2 = await win('b', 420, 800);
      await login(w2, 'admin');
      await sleep(900);
      ok((await vis(w2, '#login-code')) && !(await txt(w2, '#login-err')), 'login: ขอรหัส 2FA');
      await w2.shot('a7-login');
      const code = (c) => w2.js(`const f=document.querySelector('#login-form');f.elements.code.value='${c}';f.requestSubmit()`);
      await code('000000');
      await sleep(700);
      ok(/2FA ไม่ถูกต้อง/.test(await txt(w2, '#login-err')), 'รหัสผิดบอกชัด');
      await code(codes[0]);
      await sleep(2500);
      ok(!(await vis(w2, '#auth')), 'เข้าด้วยรหัสสำรอง');
      await quiet(w2);
      ok(await w2.js(`return document.documentElement.scrollWidth<=innerWidth+1`), 'จอแคบไม่ล้น');
      await w.js(`document.querySelector('#require-2fa').click()`);
      await sleep(700);
      ok(await w.js(`return document.querySelector('#require-2fa').checked`), 'บังคับทุกคน');
      await w.js(`window.scrollTo(0,document.querySelector('#users-card').offsetTop-70)`);
      await w.shot('a8-users');
      const w3 = await win('c');
      await login(w3, 'it.one');
      await sleep(2000);
      ok((await vis(w3, '#tfa-form')) && !(await vis(w3, '#tfa-cancel')) && (await vis(w3, '#tfa-logout')), 'คนที่ยังไม่เปิดถูกพาไปตั้งค่า ข้ามไม่ได้');
      await w3.shot('a9-forced');
      await submit(w3, { password: PW });
      await sleep(800);
      const s3 = await secret(w3);
      await submit(w3, { code: T.codeAt(s3, Math.floor(Date.now() / 30000)) });
      await sleep(800);
      await w3.js(`document.querySelector('#tfa-form').requestSubmit()`);
      await sleep(2500);
      ok(!(await vis(w3, '#auth')) && !(await vis(w3, '#backup-card')), 'ตั้งเสร็จเข้าใช้ได้ · IT ไม่เห็นการ์ดสำรอง');
    } else {
      const st = `const d=document.querySelector('#whatsnew');return {open:d.open,t:d.innerText,tour:!document.querySelector('#tour').hidden}`;
      const walk = async (w, tag) => {
        const seen = [],
          bad = [];
        for (let k = 0; k < 40; k++) {
          await sleep(150);
          const r = await w.js(
            `const t=document.querySelector('#tour');if(t.hidden)return null;const b=document.querySelector('#tour-box').getBoundingClientRect(),h=document.querySelector('#tour-hole').getBoundingClientRect();return {t:document.querySelector('#tour-title').textContent,x:document.querySelector('#tour-text').textContent,inside:b.left>=0&&b.top>=0&&b.right<=innerWidth+1&&b.bottom<=innerHeight+1,hole:h.width>10&&h.height>10&&h.top<innerHeight&&h.bottom>0}`,
          );
          if (!r) break;
          seen.push(r);
          if (!r.inside || !r.hole || /undefined/.test(r.x)) bad.push(r);
          if (/สำรองข้อมูล/.test(r.t)) await w.shot(tag + '-tour');
          await w.js(`document.querySelector('[data-tour=next]').click()`);
        }
        ok(seen.length && !bad.length, `${tag}: ทัวร์ ${seen.length} จุด อยู่ในจอและชี้ถูก`, bad.slice(0, 3));
        return seen.map((s) => s.t);
      };
      const w = await win('a', 1200, 850);
      await login(w, 'admin');
      await sleep(2500);
      let r = await w.js(st);
      ok(r.open && r.t.includes(VERSION), `admin เห็น "มีอะไรใหม่" ${VERSION}`, r);
      await w.shot('wn8');
      await w.js(`document.querySelector('#whatsnew button[value=tour]').click()`);
      await sleep(400);
      const t = await walk(w, 'admin');
      ok(
        ['สำรองข้อมูล', 'บัญชีของคุณ', 'ตั้งค่าการแจ้งเตือน'].every((x) => t.includes(x)),
        'ทัวร์ของ admin ครบทุกส่วน',
        t,
      );
      w.webContents.reload();
      await sleep(2500);
      r = await w.js(st);
      ok(!r.open && !r.tour, 'โหลดใหม่ไม่ขึ้นอีก', r);
      const s = await win('b', 420, 800);
      await login(s, 'scoped.it');
      await sleep(2500);
      r = await s.js(st);
      const full = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version === '0.8.0'; // รุ่นนี้มีข้อที่ admin เห็นคนเดียว
      ok(r.open && (!full || !/สำรองข้อมูลให้เอง/.test(r.t)), 'ผู้ใช้จำกัดลูกค้า: เฉพาะเรื่องที่ใช้ได้', r);
      await s.js(`document.querySelector('#whatsnew button[value=tour]').click()`);
      await sleep(400);
      const t2 = await walk(s, 'mobile');
      ok(!t2.includes('สำรองข้อมูล') && !t2.includes('ตั้งค่าการแจ้งเตือน'), 'ทัวร์ข้ามส่วนที่ไม่มีสิทธิ์', t2);
    }
    ok(!errs.length, 'หน้าเว็บไม่มี error', errs);
  } catch (e) {
    ok(false, 'หยุดกลางทาง', e.stack);
    code = 1;
  }
  app.exit(code);
});
