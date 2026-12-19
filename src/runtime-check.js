// ตรวจว่า Node.js ที่ใช้รัน Sentinel มีช่องโหว่ที่เจาะผ่านหน้า login ได้หรือไม่
// CVE-2026-143945: JSON.parse ของ V8 ใน Node.js 26.0.0–26.15.0 — ส่ง JSON มาก็รันโค้ดบนเครื่องได้โดยไม่ต้อง login (22.x / 24.x ไม่โดน)
// https://nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability

/** @returns {string} ข้อความบอกปัญหา หรือ '' ถ้าใช้ได้ */
export function unsafeRuntime(version = process.versions.node) {
  const m = /^v?(\d+)\.(\d+)\.(\d+)(-.+)?$/.exec(version);
  if (!m) return '';
  const [major, minor] = [Number(m[1]), Number(m[2])];
  // รุ่นทดลองของ 27 แก้ใน alpha.0.4.0 — รุ่นทดลองไม่ควรใช้กับงานจริงอยู่แล้ว จึงไม่รับทุกตัว
  const bad = (major === 26 && (minor < 15 || (minor === 15 && m[3] === '0') || (minor === 15 && m[4]))) || (major === 27 && m[4]);
  if (!bad) return '';
  return (
    `Node.js ${version} มีช่องโหว่ร้ายแรง CVE-2026-143945 (ถูกเจาะได้โดยไม่ต้อง login) — Sentinel ไม่เปิดทำงานบนรุ่นนี้\n` +
    '    วิธีแก้: ติดตั้ง Node.js 26.15.1 ขึ้นไป (หรือ 24.x รุ่นล่าสุด) จาก https://nodejs.org แล้วเปิด Sentinel ใหม่ — ข้อมูลเดิมไม่หาย'
  );
}
