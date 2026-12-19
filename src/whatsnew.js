// หน้าต่าง "มีอะไรใหม่" — แสดงครั้งเดียวต่อผู้ใช้หลังอัปเดต (ติดตั้งใหม่ไม่แสดง) และเปิดดูเองได้จากการ์ดสถานะระบบ
// ออกรุ่นใหม่: แก้ NOTES ให้ตรงกับเลขรุ่นใน package.json — ถ้าไม่ตรง หน้าต่างจะไม่ขึ้น (ไม่แสดงของรุ่นเก่าผิดรุ่น)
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
const NOTES = {
  version: '0.6.0',
  items: [
    { title: 'เลือกดูทีละลูกค้า', text: 'ตัวเลือกบนแถบด้านบน มีผลกับตัวเลข กราฟ ประวัติ และไฟล์ CSV · จะเห็นเมื่อมีลูกค้าอย่างน้อย 1 ราย' },
    { title: 'แจ้งเตือนแยกช่องทางต่อลูกค้า', text: 'การ์ด "ตั้งค่าการแจ้งเตือน" → "ช่องทางของ" → เลือกลูกค้า แล้วกรอกแค่ปลายทาง เช่น กลุ่ม LINE ของทีมที่ดูแล', perm: 'settings' },
    { title: 'จำกัดผู้ใช้ให้เห็นเฉพาะลูกค้าที่ดูแล', text: 'การ์ด "ผู้ใช้และสิทธิ์" → คอลัมน์ "ลูกค้าที่ดูแล"', perm: 'users', server: true },
    { title: 'ดูย้อนหลังได้ 90 วัน', text: () => `ปุ่ม "90 วัน" บนแถบด้านบน · ${keeps()}` },
    { title: 'เก็บประวัติ 90 วันเป็นค่าเริ่มต้น', text: 'เครื่องที่ตั้งไว้ 30 วันถูกปรับเป็น 90 ให้ครั้งเดียว ถ้าต้องการ 30 วันตามเดิม แก้ storage.retentionDays ใน config.json แล้วเริ่ม Sentinel ใหม่', perm: 'settings' },
    { title: 'เร็วขึ้น', text: 'เปิดแดชบอร์ดครั้งแรกไม่ค้าง และหน้าภาพรวมเร็วขึ้นมากเมื่อประวัติเยอะ' },
  ],
};

/** จำรุ่นที่เปิดล่าสุด เพื่อแยก "เพิ่งอัปเดต" ออกจาก "ติดตั้งใหม่" — เรียกตอนเริ่มโปรแกรม */
export function recordVersion() {
  const prev = getMeta('app_version');
  if (!VERSION || prev === VERSION) return;
  if (prev) setMeta('updated_to', VERSION);
  setMeta('app_version', VERSION);
}

/** @param {(perm: string) => boolean} can */
export function whatsNew(can, server) {
  if (NOTES.version !== VERSION) return { version: VERSION, updated: false, items: [] };
  const items = NOTES.items
    .filter((i) => (!i.perm || can(i.perm)) && (!i.server || server))
    .map((i) => ({ title: i.title, text: typeof i.text === 'function' ? i.text() : i.text }));
  return { version: VERSION, updated: getMeta('updated_to') === VERSION, items };
}
