// Sentinel Desktop — ห่อระบบทั้งหมดเป็นแอป Windows: หน้าต่างแดชบอร์ด + system tray + แจ้งเตือนของ Windows
import { app, BrowserWindow, Tray, Menu, Notification, nativeImage, nativeTheme, shell, dialog } from 'electron';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const APP_ID = 'com.sentinel.desktop';
const ICON = path.join(HERE, 'icon.png');
const TRAY = path.join(HERE, 'tray.png');
const TRAY_ALERT = path.join(HERE, 'tray-alert.png');

const SEV_RANK = { low: 1, medium: 2, high: 3, critical: 4 };
const SEV_TH = { low: 'ต่ำ', medium: 'กลาง', high: 'สูง', critical: 'วิกฤต' };
const ACT_TH = { blocked: 'บล็อกแล้ว', logged: 'บันทึกไว้', honeypot: 'ติดกับดัก', allowed: 'ปล่อยผ่าน' };

if (!app.requestSingleInstanceLock()) {
  app.quit();
  process.exit(0);
}
app.setAppUserModelId(APP_ID); // จำเป็นสำหรับ toast notification บน Windows

// เก็บ config.json และฐานข้อมูลไว้ที่ %APPDATA%\Sentinel (โฟลเดอร์ของโปรแกรมเขียนไม่ได้เมื่อติดตั้งเป็น exe)
process.env.SENTINEL_HOME ??= app.getPath('userData');
// แอป desktop = ผู้ใช้คนเดียว: ไม่ใช้โหมด server (login/RBAC) แม้ config จะเปิดไว้ — โหมดนั้นใช้กับ npm start บน server กลาง
process.env.SENTINEL_DESKTOP = '1';

let win = null;
let tray = null;
let quitting = false;
let dashboardUrl = '';
let unseen = 0;
let todayCount = 0;
let pausedUntil = 0;
let hintedTray = false;
let sentinel;
let mods;

/* ---------- หน้าต่างแดชบอร์ด ---------- */
function createWindow(show = true) {
  win = new BrowserWindow({
    width: 1440,
    height: 920,
    minWidth: 380,
    minHeight: 500,
    show: false,
    title: 'Sentinel',
    icon: ICON,
    backgroundColor: nativeTheme.shouldUseDarkColors ? '#0d0d0d' : '#f9f9f7',
    autoHideMenuBar: true,
    webPreferences: { contextIsolation: true, sandbox: true, nodeIntegration: false },
  });

  const token = mods.config.dashboard.token ? `&token=${encodeURIComponent(mods.config.dashboard.token)}` : '';
  win.loadURL(`${dashboardUrl}/?app=1${token}`);
  win.once('ready-to-show', () => show && win.show());

  // ลิงก์ภายนอก (เช่น เอกสาร OWASP) เปิดในเบราว์เซอร์ปกติ ไม่เปิดในแอป
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (/^https?:\/\//.test(url)) shell.openExternal(url);
    return { action: 'deny' };
  });
  win.webContents.on('will-navigate', (e, url) => {
    if (!url.startsWith(dashboardUrl)) {
      e.preventDefault();
      if (/^https?:\/\//.test(url)) shell.openExternal(url);
    }
  });

  win.on('focus', () => {
    unseen = 0;
    win.flashFrame(false);
    updateTray();
  });

  // ปิดหน้าต่าง = ซ่อนลง tray ระบบยังเฝ้าระวังต่อ
  win.on('close', (e) => {
    if (quitting) return;
    e.preventDefault();
    win.hide();
    if (!hintedTray) {
      hintedTray = true;
      notify({ title: 'Sentinel ยังเฝ้าระวังอยู่', body: 'แอปย่อลงไปที่ system tray (มุมขวาล่าง) — คลิกไอคอนโล่เพื่อเปิดอีกครั้ง', silent: true });
    }
  });
}

function showWindow(afterLoad) {
  if (!win) createWindow();
  if (win.isMinimized()) win.restore();
  win.show();
  win.focus();
  if (afterLoad) {
    const run = () => win.webContents.executeJavaScript(afterLoad).catch(() => {});
    if (win.webContents.isLoading()) win.webContents.once('did-finish-load', () => setTimeout(run, 600));
    else run();
  }
}

/* ---------- แจ้งเตือน Windows ---------- */
const live = new Set(); // กันไม่ให้ notification ถูก GC ก่อนผู้ใช้คลิก

function notify({ title, body, silent = false, onClick, urgency = 'normal' }) {
  if (!Notification.isSupported()) return;
  console.log(`[notify] ${title} | ${String(body).replace(/\n/g, ' / ')}`);
  // ไม่ใช้ timeoutType: 'never' — บน Windows จะทำให้แจ้งเตือนค้างบนจอจนกว่าจะคลิก
  // ปล่อยให้หายเองตามปกติ (ยังดูย้อนหลังได้ใน Action Center และกระดิ่งในแดชบอร์ด)
  const n = new Notification({ title, body, icon: ICON, silent, urgency });
  live.add(n);
  n.on('click', () => {
    live.delete(n);
    onClick ? onClick() : showWindow();
  });
  n.on('close', () => live.delete(n));
  n.show();
}

// รวบเหตุการณ์ที่เกิดติดกันเป็นแจ้งเตือนเดียว (กันแจ้งเตือนเด้งรัว)
let batch = [];
let blockBatch = [];
let batchTimer = null;

let batchStart = 0;

// debounce: รอให้เงียบ 1.5 วินาทีก่อนแจ้ง แต่ไม่รอนานเกิน 6 วินาที
function scheduleFlush() {
  const now = Date.now();
  if (!batchTimer) batchStart = now;
  clearTimeout(batchTimer);
  batchTimer = setTimeout(flushBatch, now - batchStart > 4500 ? 0 : 1500);
}

function queueEvent(e) {
  batch.push(e);
  scheduleFlush();
}

function queueBlock(b) {
  blockBatch.push(b);
  scheduleFlush();
}

function flushBatch() {
  batchTimer = null;
  const list = batch;
  const blocks = blockBatch;
  batch = [];
  blockBatch = [];
  if ((!list.length && !blocks.length) || Date.now() < pausedUntil || !mods.config.desktop.notify) return;
  const label = mods.labelOf;
  const critical = list.some((e) => e.severity === 'critical');
  const blockLine = blocks.length ? `⛔ บล็อกอัตโนมัติ ${blocks.length} IP${blocks.length <= 2 ? ` (${blocks.map((b) => b.ip).join(', ')})` : ''}` : '';

  if (!list.length) {
    notify({ title: blocks.length === 1 ? `⛔ บล็อก ${blocks[0].ip} อัตโนมัติ` : blockLine, body: blocks.length === 1 ? blocks[0].reason || '' : '', silent: true });
    return;
  }

  if (list.length === 1) {
    const e = list[0];
    const where = `${e.method || ''} ${safeDecode(e.path || '')}`.trim();
    notify({
      title: `${e.severity === 'critical' ? '🚨' : '⚠️'} ${SEV_TH[e.severity]}: ${label(e.type)}`,
      body: `${e.ip}${where ? ' → ' + where : ''}\n${ACT_TH[e.action] || e.action || ''}${blockLine ? '\n' + blockLine : ''}`,
      urgency: critical ? 'critical' : 'normal',
      onClick: () => showWindow(`openEvent(${Number(e.id)})`),
    });
    return;
  }

  const byType = new Map();
  for (const e of list) byType.set(e.type, (byType.get(e.type) || 0) + 1);
  const top = [...byType].sort((a, b) => b[1] - a[1]).slice(0, 3).map(([t, n]) => `${label(t)} ×${n}`);
  const ips = new Set(list.map((e) => e.ip)).size;
  notify({
    title: `${critical ? '🚨' : '⚠️'} ตรวจพบ ${list.length} เหตุการณ์ใหม่ จาก ${ips} IP`,
    body: top.join(' · ') + (blockLine ? `\n${blockLine}` : ''),
    urgency: critical ? 'critical' : 'normal',
    onClick: () => showWindow('toggleNotif(true)'),
  });
}

function safeDecode(s) {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

/* ---------- system tray ---------- */
function updateTray() {
  if (!tray) return;
  tray.setImage(nativeImage.createFromPath(unseen ? TRAY_ALERT : TRAY));
  const mode = mods.config.sensor.mode === 'block' ? 'บล็อกอัตโนมัติ' : 'เฝ้าดูอย่างเดียว';
  tray.setToolTip(`Sentinel — ${mode}\nวันนี้ ${todayCount} เหตุการณ์${unseen ? `\nยังไม่ได้ดู ${unseen} รายการ` : ''}`);
  tray.setContextMenu(buildMenu());
}

function buildMenu() {
  const c = mods.config;
  const paused = Date.now() < pausedUntil;
  const openAtLogin = loginItem();

  return Menu.buildFromTemplate([
    { label: 'เปิดแดชบอร์ด', click: () => showWindow(), accelerator: undefined },
    { label: 'เปิดในเบราว์เซอร์', click: () => shell.openExternal(dashboardUrl) },
    { label: 'ตรวจความปลอดภัยเว็บ…', click: () => showWindow("document.getElementById('scan-card').scrollIntoView({behavior:'smooth'});document.getElementById('scan-url').focus()") },
    { label: 'เชื่อมต่อ Server (Agent)…', click: () => showWindow("document.getElementById('agents-card').scrollIntoView({behavior:'smooth'})") },
    { type: 'separator' },
    {
      label: 'โหมดป้องกัน',
      submenu: [
        { label: 'บล็อกอัตโนมัติ', type: 'radio', checked: c.sensor.mode === 'block', click: () => setMode('block') },
        { label: 'เฝ้าดูอย่างเดียว (ไม่บล็อก)', type: 'radio', checked: c.sensor.mode === 'monitor', click: () => setMode('monitor') },
      ],
    },
    {
      label: 'การแจ้งเตือน Windows',
      submenu: [
        { label: 'เปิด', type: 'checkbox', checked: c.desktop.notify, click: (i) => (mods.updateConfig(['desktop', 'notify'], i.checked), updateTray()) },
        { type: 'separator' },
        {
          label: 'แจ้งเมื่อระดับ',
          submenu: ['critical', 'high', 'medium'].map((s) => ({
            label: s === 'critical' ? 'วิกฤตเท่านั้น' : s === 'high' ? 'สูงขึ้นไป' : 'กลางขึ้นไป',
            type: 'radio',
            checked: c.desktop.notifyMinSeverity === s,
            click: () => (mods.updateConfig(['desktop', 'notifyMinSeverity'], s), updateTray()),
          })),
        },
        {
          label: paused ? `หยุดแจ้งเตือนถึง ${new Date(pausedUntil).toLocaleTimeString('th-TH', { hour: '2-digit', minute: '2-digit' })} (คลิกเพื่อยกเลิก)` : 'หยุดแจ้งเตือน 1 ชั่วโมง',
          click: () => ((pausedUntil = paused ? 0 : Date.now() + 3600_000), updateTray()),
        },
        { label: 'ทดสอบการแจ้งเตือน', click: () => notify({ title: '✅ Sentinel', body: 'การแจ้งเตือน Windows ทำงานปกติ' }) },
      ],
    },
    {
      label: 'เปิดพร้อม Windows',
      type: 'checkbox',
      checked: openAtLogin,
      click: (i) => loginItem(i.checked),
    },
    { label: 'สร้างทางลัดบนเดสก์ท็อป', click: () => writeShortcut(path.join(app.getPath('desktop'), 'Sentinel.lnk')) },
    { type: 'separator' },
    ...(c.simulation.allowSpoofedIpFromLoopback
      ? [{ label: 'ทดสอบ: จำลองการโจมตี 1 รอบ', click: runSimulation }, { type: 'separator' }]
      : []),
    { label: 'แก้ไขไฟล์ตั้งค่า (config.json)', click: () => shell.openPath(mods.CONFIG_FILE) },
    { label: 'เปิดโฟลเดอร์ข้อมูล', click: () => shell.openPath(mods.HOME) },
    { type: 'separator' },
    { label: 'ออกจาก Sentinel', click: () => ((quitting = true), app.quit()) },
  ]);
}

/* ---------- วิธีเปิดแอป + ทางลัด ----------
   ถ้าเป็น exe ที่ build แล้ว: เปิด exe ตรงๆ
   ถ้ารันจากโค้ด (กรณีเครื่องเปิด Smart App Control ซึ่งบล็อก exe ที่ไม่ได้เซ็น): เปิดผ่าน electron.exe ที่เซ็นแล้ว */
function launchSpec() {
  if (app.isPackaged) return { target: process.env.PORTABLE_EXECUTABLE_FILE || process.execPath, args: [], icon: process.env.PORTABLE_EXECUTABLE_FILE || process.execPath };
  return { target: process.execPath, args: [app.getAppPath()], icon: path.join(ROOT, 'build', 'icon.ico') };
}

const quoteArgs = (args) => args.map((a) => (/\s/.test(a) ? `"${a}"` : a)).join(' ');

function writeShortcut(file) {
  const l = launchSpec();
  return shell.writeShortcutLink(file, fsExists(file) ? 'replace' : 'create', {
    target: l.target,
    args: quoteArgs(l.args),
    cwd: app.isPackaged ? path.dirname(l.target) : app.getAppPath(),
    icon: l.icon,
    iconIndex: 0,
    description: 'Sentinel — ระบบเฝ้าระวังการโจมตี',
    appUserModelId: APP_ID, // ทำให้ Windows แสดงชื่อ/ไอคอน Sentinel บนแจ้งเตือน
  });
}

function fsExists(p) {
  try {
    statSync(p);
    return true;
  } catch {
    return false;
  }
}

function ensureShortcuts() {
  if (process.platform !== 'win32') return;
  const startMenu = path.join(app.getPath('appData'), 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Sentinel.lnk');
  try {
    writeShortcut(startMenu);
  } catch (err) {
    console.warn('[shortcut] start menu:', err.message);
  }
  // ทางลัดบนเดสก์ท็อป: สร้างครั้งแรกครั้งเดียว ถ้าผู้ใช้ลบทิ้งจะไม่สร้างซ้ำ
  if (!mods.config.desktop.desktopShortcutCreated) {
    try {
      writeShortcut(path.join(app.getPath('desktop'), 'Sentinel.lnk'));
      mods.updateConfig(['desktop', 'desktopShortcutCreated'], true);
    } catch (err) {
      console.warn('[shortcut] desktop:', err.message);
    }
  }
}

function loginItem(openAtLogin) {
  const l = launchSpec();
  const opts = { path: l.target, args: [...l.args, '--hidden'] };
  if (openAtLogin === undefined) return app.getLoginItemSettings(opts).openAtLogin;
  app.setLoginItemSettings({ ...opts, openAtLogin });
}

function setMode(mode) {
  mods.updateConfig(['sensor', 'mode'], mode);
  mods.bus.emit('config', { mode });
  updateTray();
  notify({ title: 'Sentinel', body: mode === 'block' ? 'เปิดโหมดบล็อกอัตโนมัติแล้ว' : 'เปลี่ยนเป็นโหมดเฝ้าดูอย่างเดียว (ไม่บล็อก)', silent: true });
}

function runSimulation() {
  const script = path.join(ROOT, 'scripts', 'simulate.js');
  const child = spawn(process.execPath, [script, '--target', `http://127.0.0.1:${mods.config.sensor.port}`], {
    env: { ...process.env, ELECTRON_RUN_AS_NODE: '1' },
    stdio: 'ignore',
    windowsHide: true,
  });
  child.on('exit', (code) => code && notify({ title: 'Sentinel', body: `ตัวจำลองหยุดทำงาน (code ${code})`, silent: true }));
}

/* ---------- เริ่มต้น ---------- */
app.on('second-instance', () => showWindow());
app.on('before-quit', () => (quitting = true));
app.on('window-all-closed', () => {}); // มี listener แล้ว Electron จะไม่ปิดแอปเอง — อยู่ใน tray ต่อ

app.whenReady().then(async () => {
  Menu.setApplicationMenu(null);

  const [server, config, bus, defense, db] = await Promise.all([
    import('../src/server.js'),
    import('../src/config.js'),
    import('../src/bus.js'),
    import('../src/defense.js'),
    import('../src/db.js'),
  ]);
  mods = { ...config, bus: bus.bus, labelOf: defense.labelOf };

  try {
    sentinel = await server.startSentinel();
  } catch (err) {
    dialog.showErrorBox('Sentinel เริ่มทำงานไม่ได้', `${err.message}\n\nถ้าเปิด Sentinel ผ่าน "npm start" ไว้ ให้ปิดตัวนั้นก่อน\nหรือเปลี่ยนพอร์ตในไฟล์:\n${config.CONFIG_FILE}`);
    quitting = true;
    app.quit();
    return;
  }
  dashboardUrl = sentinel.dashboardUrl;
  // พอร์ตของตัวดักจับชน (เช่น เปิด API ของโปรเจกต์อื่นที่ 8080 ไว้) -> บอกผู้ใช้ แต่แอปยังใช้งานได้
  const sensorWarn = (sentinel.warnings || []).find((w) => w.includes('ตัวดักจับ'));
  if (sensorWarn) setTimeout(() => notify({ title: 'ตัวดักจับไม่ได้เปิด', body: `${sensorWarn}\nแดชบอร์ดและการตรวจเว็บยังใช้ได้ตามปกติ`, silent: true }), 2000);

  const midnight = new Date();
  midnight.setHours(0, 0, 0, 0);
  todayCount = db.overview(midnight.getTime(), 3600_000).kpi.events || 0;

  mods.bus.on('event', (e) => {
    todayCount++;
    const min = SEV_RANK[mods.config.desktop.notifyMinSeverity] ?? 3;
    if (SEV_RANK[e.severity] >= min) {
      const focused = isLooking();
      if (process.env.SENTINEL_DEBUG) console.log('[debug]', e.severity, { visible: win?.isVisible(), minimized: win?.isMinimized(), focused: win?.isFocused(), supported: Notification.isSupported() });
      if (!focused) {
        unseen++;
        queueEvent(e);
        if (win && e.severity === 'critical') win.flashFrame(true);
      }
    }
    updateTrayThrottled();
  });
  mods.bus.on('block', (b) => {
    if (b.auto && !isLooking()) queueBlock(b);
  });
  mods.bus.on('config', () => updateTray());
  // ข่าวช่องโหว่ใหม่ที่ตรงกับซอฟต์แวร์ที่เฝ้าไว้ (vulnfeed.js)
  mods.bus.on('vulnfeed', ({ alerts }) => {
    if (!alerts?.length || !mods.config.desktop.notify || Date.now() < pausedUntil) return;
    const top = alerts[0];
    notify({
      title: `🛡️ ช่องโหว่ใหม่ที่เกี่ยวกับระบบของคุณ${alerts.length > 1 ? ` (${alerts.length})` : ''}`,
      body: `${top.cve ? top.cve + ' ' : ''}${top.exploited ? '— ถูกโจมตีจริงแล้ว\n' : '\n'}${top.title}`.slice(0, 250),
      urgency: top.exploited ? 'critical' : 'normal',
      onClick: () => showWindow("document.getElementById('vuln-card').scrollIntoView({behavior:'smooth'})"),
    });
  });
  mods.bus.on('agent', ({ kind, agent }) => {
    if (!mods.config.desktop.notify || Date.now() < pausedUntil) return;
    const open = () => showWindow("document.getElementById('agents-card').scrollIntoView({behavior:'smooth'})");
    if (kind === 'offline') {
      notify({ title: `⚠️ ขาดการติดต่อกับ ${agent.name}`, body: `ไม่ได้รับข้อมูลจาก server ${agent.host || ''} เกิน 3 นาที — ตอนนี้ไม่มีใครเฝ้า server นี้`, onClick: open });
    } else {
      notify({ title: `✅ ${agent.name} เชื่อมต่อแล้ว`, body: `กำลังเฝ้า log ของ ${agent.host || agent.ip}`, silent: true, onClick: open });
    }
  });

  ensureShortcuts();

  tray = new Tray(nativeImage.createFromPath(TRAY));
  tray.on('click', () => showWindow());
  updateTray();

  const hidden = process.argv.includes('--hidden') || mods.config.desktop.startHidden;
  createWindow(!hidden);
  if (hidden) hintedTray = true;
});

// ผู้ใช้กำลังดูแดชบอร์ดอยู่หรือไม่ (ถ้าใช่ ใช้ toast ในหน้าแทน ไม่ต้องเด้งแจ้งเตือน Windows ซ้ำ)
// หมายเหตุ: บน Windows หน้าต่างที่ถูกย่ออาจยังรายงาน isFocused() = true จึงต้องเช็ก isMinimized ด้วย
function isLooking() {
  return Boolean(win && win.isVisible() && !win.isMinimized() && win.isFocused());
}

let trayTimer = null;
function updateTrayThrottled() {
  if (trayTimer) return;
  trayTimer = setTimeout(() => {
    trayTimer = null;
    updateTray();
  }, 1000);
}
