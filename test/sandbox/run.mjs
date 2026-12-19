// npm run test:sandbox [install|upgrade|shadow] — ติดตั้งจริงใน Windows Sandbox (เครื่องเปล่า ปิดแล้วหายหมด) ไม่แตะเครื่องนี้
// ต้องมี: Windows Sandbox, openssl (มากับ Git for Windows) และไฟล์ใน dist/ จาก npm run pack:web, npm run dist
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ROOT, TMP, dir, done, ok, sleep } from '../lib.mjs';

const OLD = '0.7.0'; // รุ่นที่ทดสอบอัปเดตจาก
const here = path.dirname(fileURLToPath(import.meta.url));
const app = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;
const agentVersion = (src) => /\$AgentVersion = '([\d.]+)'/.exec(src)[1];
const files = {
  install: [`Sentinel-Web-${app}.zip`],
  upgrade: [`Sentinel-Web-${OLD}.zip`, `Sentinel-Web-${app}.zip`, `Sentinel-${app}-portable.exe`],
  shadow: [],
};
const want = process.argv.slice(2).length ? process.argv.slice(2) : Object.keys(files);

const stopHere = (m) => {
  console.error(m);
  process.exit(1);
};
const open = () => /WindowsSandbox/i.test(execFileSync('tasklist', { encoding: 'utf8' }));
if (process.platform !== 'win32' || !fs.existsSync('C:/Windows/System32/WindowsSandbox.exe')) stopHere('ต้องเปิดฟีเจอร์ Windows Sandbox ก่อน (Windows Pro/Enterprise)');
if (open()) stopHere('Windows Sandbox เปิดอยู่ — ปิดก่อน (เปิดได้ทีละหน้าต่าง)');
for (const w of want) if (!files[w]) stopHere(`ไม่มีชุด ${w} — มี: ${Object.keys(files).join(', ')}`);
const missing = [...new Set(want.flatMap((w) => files[w]))].filter((f) => !fs.existsSync(path.join(ROOT, 'dist', f)));
if (missing.length) stopHere(`ไม่พบใน dist/: ${missing.join(', ')}\nรุ่นนี้สร้างด้วย npm run pack:web และ npm run dist · รุ่นเก่าดาวน์โหลดจากหน้า Releases`);

// ใบรับรองใช้ครั้งเดียว สร้างใหม่ทุกครั้ง อยู่แต่ในโฟลเดอร์ชั่วคราว
function makeCert(to) {
  const gitSsl = path.join(execFileSync('git', ['--exec-path'], { encoding: 'utf8' }).trim(), '../../bin/openssl.exe');
  const conf = path.join(TMP, 'openssl.cnf');
  fs.writeFileSync(
    conf,
    '[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n[ext]\nsubjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=critical,CA:TRUE\n',
  );
  execFileSync(
    fs.existsSync(gitSsl) ? gitSsl : 'openssl',
    ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-config', conf, '-keyout', path.join(to, 'key.pem'), '-out', path.join(to, 'cert.pem')],
    { stdio: 'pipe' },
  );
}

for (const name of want) {
  console.log(`\n== ${name} ==  (หน้าต่าง Sandbox จะเปิดและปิดเอง ใช้เวลา 5–20 นาที)`);
  const share = dir(name);
  const inn = dir(`${name}/in`);
  const out = dir(`${name}/out`);
  for (const f of ['common.ps1', 'overlay.mjs', `${name}.ps1`]) fs.copyFileSync(path.join(here, f), path.join(share, f));
  for (const f of files[name]) fs.copyFileSync(path.join(ROOT, 'dist', f), path.join(inn, f));
  if (name === 'shadow')
    for (const f of ['src', 'public', 'agent', 'package.json', 'config.example.json']) fs.cpSync(path.join(ROOT, f), path.join(share, 'app', f), { recursive: true }); // ไม่เปิดทั้ง repo ให้ Sandbox เห็น เพราะมี config.json จริง
  if (name === 'install') {
    makeCert(inn);
    fs.writeFileSync(path.join(inn, 'enter.txt'), '\r\n\r\n\r\n'); // กด Enter ผ่านคำถามของตัวติดตั้ง
  }
  const oldAgent = name === 'upgrade' ? agentVersion(execFileSync('git', ['show', `v${OLD}:agent/sentinel-agent.ps1`], { cwd: ROOT, encoding: 'utf8' })) : '';
  fs.writeFileSync(
    path.join(inn, 'versions.json'),
    JSON.stringify({ app, agent: agentVersion(fs.readFileSync(path.join(ROOT, 'agent/sentinel-agent.ps1'), 'utf8')), oldApp: OLD, oldAgent }),
  );

  const map = (host, box, ro) =>
    `<MappedFolder><HostFolder>${host.replace(/&/g, '&amp;')}</HostFolder><SandboxFolder>${box}</SandboxFolder><ReadOnly>${ro}</ReadOnly></MappedFolder>`;
  const wsb = path.join(TMP, `${name}.wsb`);
  fs.writeFileSync(
    wsb,
    `<Configuration><Networking>Enable</Networking><MappedFolders>${map(share, 'C:\\t', false)}${map(path.dirname(process.execPath), 'C:\\node', true)}</MappedFolders>` +
      `<LogonCommand><Command>powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\t\\${name}.ps1</Command></LogonCommand></Configuration>`,
  );
  spawn('WindowsSandbox.exe', [wsb], { detached: true, stdio: 'ignore' }).unref();

  const result = path.join(out, 'result.txt');
  const read = () =>
    fs.existsSync(result)
      ? fs
          .readFileSync(result, 'utf8')
          .replace(/^\ufeff/, '')
          .split(/\r?\n/)
      : [];
  let shown = 0;
  let finished = false;
  let closed = false;
  for (let i = 0; i < 30 * 60 && !finished; i++) {
    await sleep(1000);
    finished = fs.existsSync(path.join(out, 'done.txt'));
    const lines = read().slice(0, finished ? undefined : -1);
    for (; shown < lines.length; shown++) {
      const m = /^(PASS|FAIL)  ?(.*)/.exec(lines[shown]);
      if (m) ok(m[1] === 'PASS', m[2].trim());
    }
    closed = i > 120 && !finished && !open();
    if (closed) break;
  }
  ok(finished, `${name}: ทดสอบจนจบ`, `${closed ? 'หน้าต่าง Sandbox ถูกปิดก่อนจบ — รันชุดนี้ใหม่' : 'เกิน 30 นาที'} · ดูผลที่ ${out}`);
  for (let i = 0; i < 90 && open(); i++) await sleep(1000);
}
done();
