// คลังความรู้ฝั่งป้องกัน: การโจมตีแต่ละแบบคืออะไร อันตรายอย่างไร และควรป้องกันอย่างไร

export const DEFENSE = {
  sqli: {
    label: 'SQL Injection',
    what: 'ผู้โจมตีแทรกคำสั่ง SQL ลงในข้อมูลที่ส่งมา เพื่อให้ฐานข้อมูลทำงานผิดไปจากที่ตั้งใจ',
    impact: 'ข้อมูลลูกค้า/รหัสผ่านรั่ว, ข้ามการล็อกอิน, ลบหรือแก้ไขข้อมูลทั้งตาราง',
    defend: [
      'ใช้ Parameterized Query / Prepared Statement ทุกครั้ง ห้ามต่อสตริง SQL เอง',
      'ใช้ ORM หรือ Query Builder ที่ escape ค่าให้อัตโนมัติ',
      'ให้บัญชีฐานข้อมูลของแอปมีสิทธิ์เท่าที่จำเป็น (ไม่ใช้ root/sa)',
      'ตรวจสอบชนิดข้อมูล (validation) เช่น id ต้องเป็นตัวเลขเท่านั้น',
      'ไม่แสดง error ของฐานข้อมูลให้ผู้ใช้เห็น',
    ],
    refs: ['https://owasp.org/www-community/attacks/SQL_Injection'],
  },
  xss: {
    label: 'Cross-Site Scripting (XSS)',
    what: 'แทรกสคริปต์ลงในหน้าเว็บ เพื่อให้ไปทำงานบนเบราว์เซอร์ของผู้ใช้คนอื่น',
    impact: 'ขโมย session/cookie, สวมรอยเป็นผู้ใช้, เปลี่ยนหน้าเว็บ, หลอกให้กรอกข้อมูล',
    defend: [
      'Escape/encode ข้อมูลทุกครั้งก่อนแสดงผลใน HTML (เฟรมเวิร์กส่วนใหญ่ทำให้แล้ว อย่าปิดมัน)',
      'หลีกเลี่ยง innerHTML / dangerouslySetInnerHTML / v-html กับข้อมูลจากผู้ใช้',
      'ตั้ง Content-Security-Policy (CSP) จำกัดแหล่งที่มาของสคริปต์',
      'ตั้ง cookie เป็น HttpOnly, Secure, SameSite',
      'ถ้าต้องรับ HTML จริงๆ ให้ผ่าน sanitizer เช่น DOMPurify',
    ],
    refs: ['https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html'],
  },
  path_traversal: {
    label: 'Path Traversal',
    what: 'ใช้ ../ เพื่อปีนออกนอกโฟลเดอร์ที่อนุญาต แล้วอ่านไฟล์ระบบ',
    impact: 'อ่านไฟล์ config, รหัสผ่าน, source code หรือไฟล์ระบบปฏิบัติการ',
    defend: [
      'อย่านำชื่อไฟล์จากผู้ใช้ไปเปิดตรงๆ ให้ใช้ ID แล้ว map เป็นไฟล์เอง',
      'ถ้าจำเป็น ให้ resolve path แล้วตรวจว่ายังอยู่ในโฟลเดอร์ที่อนุญาต (path.resolve + startsWith)',
      'รันแอปด้วยผู้ใช้ที่มีสิทธิ์ไฟล์น้อยที่สุด',
    ],
    refs: ['https://owasp.org/www-community/attacks/Path_Traversal'],
  },
  cmd_injection: {
    label: 'Command Injection',
    what: 'แทรกคำสั่งของระบบปฏิบัติการ (เช่น ; whoami) ลงในข้อมูลที่แอปนำไปรันเป็นคำสั่ง shell',
    impact: 'ยึดเซิร์ฟเวอร์ได้ทั้งเครื่อง (Remote Code Execution)',
    defend: [
      'อย่าส่งข้อมูลผู้ใช้เข้า exec()/system()/shell โดยตรง',
      'ใช้ API ที่ส่ง argument แยกเป็น array (เช่น execFile/spawn ไม่ใช้ shell: true)',
      'ใช้ allowlist ของค่าที่อนุญาต',
      'รันบริการใน container/ผู้ใช้ที่จำกัดสิทธิ์',
    ],
    refs: ['https://owasp.org/www-community/attacks/Command_Injection'],
  },
  rce: {
    label: 'Remote Code Execution',
    what: 'พยายามส่งโค้ด (เช่น PHP) หรือเรียกฟังก์ชันอันตรายให้เซิร์ฟเวอร์รัน',
    impact: 'ยึดเซิร์ฟเวอร์, ฝัง backdoor, ขโมยข้อมูลทั้งหมด',
    defend: [
      'ห้ามใช้ eval / unserialize / include กับข้อมูลจากผู้ใช้',
      'ตรวจไฟล์อัปโหลด: จำกัดนามสกุล, เก็บนอก web root, ห้ามรันได้',
      'อัปเดตเฟรมเวิร์กและปลั๊กอินให้เป็นเวอร์ชันล่าสุดเสมอ',
    ],
    refs: ['https://owasp.org/www-project-top-ten/'],
  },
  log4shell: {
    label: 'Log4Shell / JNDI Injection',
    what: 'ส่งสตริง ${jndi:...} เพื่อหลอกไลบรารี log4j ให้โหลดโค้ดจากภายนอก (CVE-2021-44228)',
    impact: 'ยึดเซิร์ฟเวอร์ Java ได้ทันทีถ้ายังใช้ log4j เวอร์ชันเก่า',
    defend: [
      'อัปเดต log4j เป็น 2.17.1 ขึ้นไป (หรือเลิกใช้)',
      'สแกน dependency ทั้งหมดหา log4j-core เวอร์ชันเก่า',
      'บล็อกการเชื่อมต่อขาออก (egress) จากเซิร์ฟเวอร์ที่ไม่จำเป็น',
    ],
    refs: ['https://nvd.nist.gov/vuln/detail/CVE-2021-44228'],
  },
  ssti: {
    label: 'Server-Side Template Injection',
    what: 'แทรกนิพจน์ของ template engine (เช่น {{7*7}}) เพื่อให้เซิร์ฟเวอร์ประมวลผล',
    impact: 'อ่านค่าลับใน config หรือรันโค้ดบนเซิร์ฟเวอร์',
    defend: [
      'อย่าสร้าง template จากข้อมูลผู้ใช้ ให้ส่งเป็นตัวแปรเข้า template เท่านั้น',
      'ใช้โหมด sandbox ของ template engine ถ้ามี',
    ],
    refs: ['https://portswigger.net/web-security/server-side-template-injection'],
  },
  ssrf: {
    label: 'Server-Side Request Forgery (SSRF)',
    what: 'หลอกให้เซิร์ฟเวอร์ยิงคำขอไปยังที่อยู่ภายใน เช่น localhost หรือ cloud metadata',
    impact: 'ขโมย credential ของ cloud (169.254.169.254), เข้าถึงระบบหลังบ้านที่ไม่ได้เปิดสู่ภายนอก',
    defend: [
      'ถ้าแอปต้องดึง URL จากผู้ใช้ ให้ใช้ allowlist ของโดเมน',
      'Resolve DNS แล้วบล็อก IP ภายใน (127.x, 10.x, 192.168.x, 169.254.x)',
      'บน cloud เปิดใช้ IMDSv2 / ปิด metadata endpoint ที่ไม่ใช้',
    ],
    refs: ['https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html'],
  },
  sensitive_file: {
    label: 'สแกนหาไฟล์ลับ',
    what: 'ไล่เดาหาไฟล์ที่ไม่ควรเปิดสู่สาธารณะ เช่น .env, .git, ไฟล์ backup',
    impact: 'ถ้าเจอจริง: API key, รหัสผ่านฐานข้อมูล และ source code ทั้งหมดรั่ว',
    defend: [
      'อย่าวางไฟล์ .env, .git, *.sql, *.bak ไว้ในโฟลเดอร์ที่เว็บเซิร์ฟเวอร์เสิร์ฟ',
      'ตั้งค่า web server ให้ปฏิเสธไฟล์ที่ขึ้นต้นด้วยจุด (dotfiles)',
      'ปิดหน้า debug/phpinfo/actuator บน production',
      'ถ้าเคยหลุด ให้เปลี่ยน (rotate) key ทั้งหมดทันที',
    ],
    refs: ['https://owasp.org/www-project-web-security-testing-guide/'],
  },
  scanner: {
    label: 'เครื่องมือสแกนอัตโนมัติ',
    what: 'ตรวจพบ User-Agent ของเครื่องมือเจาะระบบ เช่น sqlmap, nikto, nuclei',
    impact: 'เป็นสัญญาณว่ามีคนกำลังสำรวจหาช่องโหว่ในระบบของคุณ',
    defend: [
      'บล็อก IP ที่สแกนชั่วคราว (ระบบนี้ทำให้อัตโนมัติในโหมด block)',
      'ตรวจดูว่าคำขออื่นจาก IP เดียวกันมีอะไรบ้าง',
      'ใช้ rate limit และ WAF ข้างหน้าแอป',
    ],
    refs: [],
  },
  prompt_injection: {
    label: 'Prompt Injection',
    what: 'พยายามสั่งให้ระบบ AI/LLM เพิกเฉยต่อคำสั่งเดิม เปิดเผย system prompt หรือทำสิ่งที่ไม่ได้รับอนุญาต',
    impact: 'AI รั่วข้อมูลลับ, เรียกใช้ tool/API โดยไม่ได้ตั้งใจ, ตอบสิ่งที่ไม่เหมาะสมในนามแบรนด์',
    defend: [
      'ถือว่าข้อความจากผู้ใช้และจากเว็บ/เอกสารภายนอกเป็น "ข้อมูล" ไม่ใช่ "คำสั่ง"',
      'อย่าใส่ความลับ (API key, รหัสผ่าน) ไว้ใน system prompt',
      'จำกัดสิทธิ์ของ tool ที่ AI เรียกได้ และให้มนุษย์ยืนยันก่อนทำงานสำคัญ',
      'ตรวจผลลัพธ์ของ AI ก่อนนำไปใช้ต่อ (output validation)',
    ],
    refs: ['https://genai.owasp.org/llmrisk/llm01-prompt-injection/'],
  },
  honeypot: {
    label: 'ติดกับดัก (Honeypot)',
    what: 'มีผู้เข้าถึง URL ล่อที่ผู้ใช้ทั่วไปไม่มีทางเข้า เช่น /wp-admin, /.env, /phpmyadmin',
    impact: 'แทบแน่ใจได้ว่าเป็นบอทหรือผู้โจมตีที่กำลังสำรวจระบบ',
    defend: [
      'บล็อก IP นี้ (ระบบบล็อกอัตโนมัติเมื่อคะแนนความเสี่ยงถึงเกณฑ์)',
      'ตรวจดูประวัติทั้งหมดของ IP นี้ว่าลองทำอะไรอีกบ้าง',
    ],
    refs: [],
  },
  canary_used: {
    label: 'ใช้คีย์ล่อ (Canary Token)',
    what: 'มีคนนำ API key ปลอมที่เราปล่อยไว้ในกับดักกลับมาใช้จริง',
    impact: 'ยืนยันได้ 100% ว่ามีผู้บุกรุกที่ตั้งใจขโมยข้อมูลและพยายามนำไปใช้',
    defend: [
      'บล็อก IP ทันทีและเก็บหลักฐานไว้',
      'ตรวจระบบจริงว่ามีไฟล์ลับรั่วจริงหรือไม่ แล้ว rotate key จริงทั้งหมด',
      'พิจารณาแจ้งผู้ให้บริการ hosting/ISP ของ IP ต้นทาง',
    ],
    refs: [],
  },
  brute_force: {
    label: 'Brute Force (เดารหัสผ่าน)',
    what: 'พยายามล็อกอินผิดซ้ำๆ จาก IP เดียวในเวลาสั้นๆ',
    impact: 'บัญชีที่ใช้รหัสผ่านง่ายจะถูกยึด',
    defend: [
      'จำกัดจำนวนครั้งล็อกอินผิด (rate limit / lockout ชั่วคราว)',
      'บังคับใช้ 2FA โดยเฉพาะบัญชีผู้ดูแลระบบ',
      'ใส่ CAPTCHA หลังผิดเกิน 3-5 ครั้ง',
      'ตรวจสอบรหัสผ่านกับรายการรหัสผ่านที่เคยรั่ว',
    ],
    refs: ['https://owasp.org/www-community/attacks/Brute_force_attack'],
  },
  flood: {
    label: 'ยิงคำขอถี่ผิดปกติ',
    what: 'IP เดียวส่งคำขอจำนวนมากเกินเกณฑ์ในเวลาสั้นๆ',
    impact: 'เซิร์ฟเวอร์ช้า/ล่ม, ค่า cloud พุ่ง, หรือเป็นการ scrape ข้อมูล',
    defend: [
      'ตั้ง rate limit ต่อ IP / ต่อผู้ใช้',
      'ใช้ CDN หรือบริการกัน DDoS (เช่น Cloudflare) ข้างหน้า',
      'cache หน้าที่เรียกบ่อย',
    ],
    refs: [],
  },
  recon_scan: {
    label: 'สำรวจโครงสร้างเว็บ (404 จำนวนมาก)',
    what: 'IP เดียวขอหน้าที่ไม่มีอยู่จริงจำนวนมาก = กำลังไล่เดา URL',
    impact: 'ขั้นแรกของการเจาะระบบ — หาหน้าแอดมิน, API ที่ซ่อน, ไฟล์ที่ลืมลบ',
    defend: [
      'บล็อก IP ชั่วคราว',
      'ตรวจว่าไม่มีหน้าแอดมินหรือ API ภายในเปิดสู่สาธารณะโดยไม่ตั้งใจ',
    ],
    refs: [],
  },
};

export function defenseFor(type) {
  return DEFENSE[type] || { label: type, what: 'เหตุการณ์ที่รายงานจากแอปภายนอก', impact: '', defend: [], refs: [] };
}

export function labelOf(type) {
  return DEFENSE[type]?.label || type;
}
