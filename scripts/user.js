// จัดการผู้ใช้ของโหมด server จาก command line (ใช้ตอนลืมรหัส admin หรือเข้าแดชบอร์ดไม่ได้)
//   npm run user -- list
//   npm run user -- add <username> <admin|it|dev|viewer>
//   npm run user -- reset <username>          ออกรหัสผ่านชั่วคราวใหม่ (ต้องเปลี่ยนตอน login)
//   npm run user -- role <username> <role>
//   npm run user -- scope <username> "ลูกค้า ก" "ลูกค้า ข"   ให้เห็นเฉพาะลูกค้าที่ระบุ (ใส่เครื่องหมายคำพูดรอบชื่อที่มีเว้นวรรค)
//   npm run user -- scope <username> --all                 ให้เห็นทุกลูกค้า
//   npm run user -- disable <username> | enable <username>
//   npm run user -- 2fa-off <username>        ปิด 2FA ให้คนที่มือถือหายและไม่มีรหัสสำรอง
// ใช้ไฟล์ตั้งค่า/ฐานข้อมูลเดียวกับ Sentinel (SENTINEL_HOME / SENTINEL_CONFIG) — รันขณะ Sentinel เปิดอยู่ก็ได้
import * as auth from '../src/auth.js';

const [cmd, name, arg, ...more] = process.argv.slice(2);
const roles = Object.keys(auth.ROLES).join('|');
const SYSTEM = { id: -1, username: 'cli', role: 'admin' };

function find(username) {
  const u = auth.listUsers().find((x) => x.username.toLowerCase() === String(username || '').toLowerCase());
  if (!u) throw new Error(`ไม่พบผู้ใช้ ${username}`);
  return u;
}

try {
  if (cmd === 'list' || !cmd) {
    const users = auth.listUsers();
    if (!users.length) console.log('ยังไม่มีผู้ใช้ — admin คนแรกจะถูกสร้างเองเมื่อเปิด Sentinel ในโหมด server');
    for (const u of users) console.log(`${u.username.padEnd(24)} ${auth.ROLES[u.role]?.label.padEnd(7)} ${u.disabled ? 'ระงับ' : 'ใช้งานได้'}${u.mustChange ? ' (ต้องเปลี่ยนรหัส)' : ''} · 2FA: ${u.twofa ? 'เปิด' : 'ปิด'} · ลูกค้า: ${u.customers ? u.customers.join(', ') || '(ไม่มี)' : 'ทุกลูกค้า'}`);
    if (!cmd) console.log(`\nคำสั่ง: list | add <user> <${roles}> | reset <user> | role <user> <${roles}> | scope <user> <ลูกค้า…|--all> | disable <user> | enable <user> | 2fa-off <user>`);
  } else if (cmd === 'add') {
    const r = await auth.createUser(name, arg);
    auth.audit(SYSTEM, 'user_create', { target: r.user.username, detail: `บทบาท ${auth.ROLES[arg].label} (command line)` });
    console.log(`สร้าง ${r.user.username} (${auth.ROLES[arg].label}) แล้ว — รหัสผ่านชั่วคราว: ${r.password}`);
  } else if (cmd === 'reset') {
    const r = await auth.resetPassword(find(name).id);
    auth.audit(SYSTEM, 'user_reset', { target: r.user.username, detail: 'command line' });
    console.log(`รหัสผ่านชั่วคราวใหม่ของ ${r.user.username}: ${r.password}  (ต้องเปลี่ยนตอน login · session เดิมถูกตัดแล้ว)`);
  } else if (cmd === '2fa-off') {
    const u = auth.reset2fa(find(name).id);
    auth.audit(SYSTEM, '2fa_reset', { target: u.username, detail: 'command line' });
    console.log(`ปิด 2FA ของ ${u.username} แล้ว — login ด้วยรหัสผ่านอย่างเดียวได้ แล้วเปิด 2FA ใหม่กับมือถือเครื่องใหม่`);
  } else if (cmd === 'scope') {
    const u = find(name);
    if (!arg) throw new Error('ระบุชื่อลูกค้าอย่างน้อย 1 ราย หรือ --all');
    const r = auth.updateUser(u.id, { customers: arg === '--all' ? null : [arg, ...more] }, SYSTEM);
    const list = r.customers ? r.customers.join(', ') : 'ทุกลูกค้า';
    auth.audit(SYSTEM, 'user_update', { target: r.username, detail: `ลูกค้า: ${list} (command line)` });
    console.log(`${r.username}: เห็น ${list}`);
  } else if (cmd === 'role' || cmd === 'disable' || cmd === 'enable') {
    const u = find(name);
    const change = cmd === 'role' ? { role: arg } : { disabled: cmd === 'disable' };
    const r = auth.updateUser(u.id, change, SYSTEM);
    auth.audit(SYSTEM, 'user_update', { target: r.username, detail: `${cmd} ${arg || ''} (command line)`.trim() });
    console.log(`${r.username}: ${auth.ROLES[r.role].label}, ${r.disabled ? 'ระงับ' : 'ใช้งานได้'}`);
  } else {
    throw new Error(`ไม่รู้จักคำสั่ง ${cmd} — ใช้ list | add | reset | role | scope | disable | enable | 2fa-off`);
  }
} catch (err) {
  console.error(`✖ ${err.message}`);
  process.exitCode = 1;
}
