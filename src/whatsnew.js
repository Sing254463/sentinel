// หน้าต่าง "มีอะไรใหม่" — แสดงครั้งเดียวต่อผู้ใช้หลังอัปเดต (ติดตั้งใหม่ไม่แสดง) และเปิดดูเองได้จากการ์ดสถานะระบบ
// ออกรุ่นใหม่: เพิ่มรายการของรุ่นนั้นไว้บนสุดของ NOTES — ถ้าไม่มีของรุ่นปัจจุบัน หน้าต่างจะไม่ขึ้น
// คนที่ข้ามรุ่นจะเห็นของทุกรุ่นที่ข้ามมา
import fs from 'node:fs';
import path from 'node:path';
import { ROOT, config } from './config.js';
import { getMeta, setMeta } from './db.js';

export const VERSION = (() => {
  try {
    return JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;
  } catch {
    return '';
  }
})();

const keeps = () => (config.storage.retentionDays > 0 ? `ตอนนี้ระบบนี้เก็บประวัติ ${config.storage.retentionDays} วัน` : 'ตอนนี้ระบบนี้เก็บประวัติไว้ตลอด');

// perm = แสดงเฉพาะคนที่มีสิทธิ์ใช้ · server = เฉพาะเวอร์ชัน Web
const NOTES = [
  {
    version: '0.8.0',
    items: [
      { title: 'แจ้งเตือนเมื่อ server เงียบ หรือมีคนถอน agent', text: 'ผู้โจมตีมักปิดตัวเฝ้าระวังก่อนลงมือ · ค่าเริ่มต้น 10 นาที ปรับได้ที่การ์ด "ตั้งค่าการแจ้งเตือน"' },
      { title: 'จับสัญญาณเรียกค่าไถ่', text: 'สำเนาสำรองของ Windows ถูกลบ, ไฟล์ในโฟลเดอร์เว็บถูกเข้ารหัสจำนวนมาก, พบไฟล์เรียกค่าไถ่ · ต้องติดตั้ง agent 1.7.0 ทับของเดิม' },
      { title: 'login สองชั้น (2FA)', text: 'กดชื่อบัญชีมุมขวาบน → "เปิดใช้ 2FA" แล้วสแกนด้วยแอป Authenticator · admin บังคับทุกคนได้ที่การ์ด "ผู้ใช้และสิทธิ์"', server: true },
      { title: 'สำรองข้อมูลให้เองทุกวัน', text: 'การ์ด "สำรองข้อมูล" · ควรตั้งที่เก็บไปเครื่องอื่น เผื่อเครื่องนี้เสียหรือโดน ransomware', perm: 'settings' },
    ],
  },
  {
    version: '0.7.0',
    items: [
      { title: 'รู้ว่า server ลูกค้าเครื่องไหนต้องอัปเดต', text: 'agent รายงานรุ่น Windows, .NET และ Node.js แล้ว Sentinel เทียบกับช่องโหว่ที่แก้แล้ว · ดูได้ที่การ์ด "เชื่อมต่อ Server (Agent)"' },
      { title: 'ต้องติดตั้ง agent 1.6.0 ทับของเดิม', text: 'ดาวน์โหลดจากการ์ดเดียวกัน แล้วดับเบิลคลิกบน server แต่ละเครื่อง · แจ้งลูกค้าก่อนว่าเก็บรุ่นซอฟต์แวร์เพิ่ม ถ้าลูกค้าไม่ต้องการ ติดตั้งด้วย -NoInventory', perm: 'agents' },
      { title: 'แจ้งเตือนเมื่อมีช่องโหว่ร้ายแรง', text: 'แจ้งครั้งเดียวต่อปัญหา ไปช่องทางของลูกค้ารายนั้น · เฉพาะระดับวิกฤตหรือที่ถูกโจมตีจริงแล้ว' },
      { title: 'บอกรุ่น Node.js ของ Sentinel เอง', text: 'การ์ด "สถานะระบบ" บอกว่าต้องอัปเดตหรือไม่', perm: 'settings', server: true },
    ],
  },
  {
    version: '0.6.1',
    items: [
      { title: 'แก้ช่องโหว่ร้ายแรงของ Node.js (CVE-2026-143945)', text: () => (process.versions.electron ? 'แอปนี้เปลี่ยนไปใช้ Electron รุ่นที่แก้แล้ว' : 'Sentinel ไม่เปิดทำงานบน Node.js 26.0.0–26.15.0') + ' · เว็บของลูกค้าที่ใช้ Node.js หรือ Next.js ต้องเช็กด้วย node -v และอัปเดตเองด้วย' },
      { title: 'ตรวจจับ JSON ซ้อนลึกผิดปกติ', text: 'บล็อกให้เฉพาะเว็บที่วางหลังตัวดักจับของ Sentinel ส่วน server ที่ใช้ agent มองไม่เห็นการโจมตีแบบนี้ เพราะ log ของ IIS ไม่เก็บเนื้อหาคำขอ' },
      { title: 'เฝ้าข่าวช่องโหว่ของ Node.js', text: 'เพิ่มในรายการซอฟต์แวร์ที่เฝ้าให้แล้ว ลบออกได้ที่การ์ด "ข่าวช่องโหว่ใหม่"', perm: 'settings' },
    ],
  },
  {
    version: '0.6.0',
    items: [
      { title: 'เลือกดูทีละลูกค้า', text: 'ตัวเลือกบนแถบด้านบน มีผลกับตัวเลข กราฟ ประวัติ และไฟล์ CSV · จะเห็นเมื่อมีลูกค้าอย่างน้อย 1 ราย' },
      { title: 'แจ้งเตือนแยกช่องทางต่อลูกค้า', text: 'การ์ด "ตั้งค่าการแจ้งเตือน" → "ช่องทางของ" → เลือกลูกค้า แล้วกรอกแค่ปลายทาง เช่น กลุ่ม LINE ของทีมที่ดูแล', perm: 'settings' },
      { title: 'จำกัดผู้ใช้ให้เห็นเฉพาะลูกค้าที่ดูแล', text: 'การ์ด "ผู้ใช้และสิทธิ์" → คอลัมน์ "ลูกค้าที่ดูแล"', perm: 'users', server: true },
      { title: 'ดูย้อนหลังได้ 90 วัน', text: () => `ปุ่ม "90 วัน" บนแถบด้านบน · ${keeps()}` },
      { title: 'เก็บประวัติ 90 วันเป็นค่าเริ่มต้น', text: 'เครื่องที่ตั้งไว้ 30 วันถูกปรับเป็น 90 ให้ครั้งเดียว ถ้าต้องการ 30 วันตามเดิม แก้ storage.retentionDays ใน config.json แล้วเริ่ม Sentinel ใหม่', perm: 'settings' },
      { title: 'เร็วขึ้น', text: 'เปิดแดชบอร์ดครั้งแรกไม่ค้าง และหน้าภาพรวมเร็วขึ้นมากเมื่อประวัติเยอะ' },
    ],
  },
];

// 'before-0.6.0' (ฐานข้อมูลที่ยังไม่เคยจดเลขรุ่น) และค่าว่าง นับเป็นรุ่นเก่าสุด
const num = (v) => (/^\d+\.\d+\.\d+/.test(v || '') ? v.split('.').reduce((n, x) => n * 1000 + (parseInt(x, 10) || 0), 0) : 0);

/** จำรุ่นที่เปิดล่าสุด เพื่อแยก "เพิ่งอัปเดต" ออกจาก "ติดตั้งใหม่" — เรียกตอนเริ่มโปรแกรม */
export function recordVersion() {
  const prev = getMeta('app_version');
  if (!VERSION || prev === VERSION) return;
  if (prev) {
    setMeta('updated_from', prev);
    setMeta('updated_to', VERSION);
  }
  setMeta('app_version', VERSION);
}

/** @param {(perm: string) => boolean} can */
export function whatsNew(can, server) {
  if (NOTES[0].version !== VERSION) return { version: VERSION, updated: false, items: [] };
  const updated = getMeta('updated_to') === VERSION;
  const from = updated ? num(getMeta('updated_from')) : 0;
  const items = NOTES.filter((n) => n.version === VERSION || (updated && num(n.version) > from))
    .flatMap((n) => n.items)
    .filter((i) => (!i.perm || can(i.perm)) && (!i.server || server))
    .map((i) => ({ title: i.title, text: typeof i.text === 'function' ? i.text() : i.text }));
  return { version: VERSION, updated, items };
}
