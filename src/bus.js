import { EventEmitter } from 'node:events';

// ช่องทางกระจายเหตุการณ์ภายในระบบ (ใช้ส่งต่อไปยังแดชบอร์ดแบบเรียลไทม์)
export const bus = new EventEmitter();
bus.setMaxListeners(200);

// สถิติที่เก็บในหน่วยความจำ (รีเซ็ตเมื่อรีสตาร์ต)
export const runtime = {
  startedAt: Date.now(),
  blockedRequests: 0,
  alertsSent: 0,
  alertErrors: 0,
};
