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
  powershell: {
    label: 'คำสั่ง PowerShell / Fileless',
    what: 'คำขอมีคำสั่ง PowerShell หรือคำสั่งฝังตัว (เช่น powershell -enc …, IEX(New-Object Net.WebClient).DownloadString, FromBase64String) — มักเป็นขั้นตอนหลังเจาะ RCE สำเร็จ (เช่น NemesIIS) เพื่อโหลดมัลแวร์/ปิดแอนตี้ไวรัส/ยึดเครื่อง',
    impact: 'ถ้าคำสั่งทำงานได้ = ผู้โจมตีรันโค้ดบนเครื่องแล้ว (วาง backdoor, ขโมยข้อมูล, ฝัง ransomware)',
    defend: [
      'ถือว่าเครื่องอาจถูกยึดแล้ว — ตรวจหา process ลูกของ w3wp.exe (powershell.exe/cmd.exe), ไฟล์ .aspx แปลก ๆ, งานตั้งเวลา/บริการใหม่',
      'อัปเดตแพตช์ของช่องโหว่ต้นทาง (เช่น NemesIIS/iis2bleed) และสร้าง ASP.NET machine key ใหม่',
      'เปิด PowerShell Script Block Logging + Constrained Language Mode และจำกัดสิทธิ์ของ application pool',
      'บล็อกการเชื่อมต่อขาออก (egress) จากเซิร์ฟเวอร์เว็บที่ไม่จำเป็น เพื่อตัด download cradle',
    ],
    refs: ['https://attack.mitre.org/techniques/T1059/001/'],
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
  nextjs_bypass: {
    label: 'ข้าม Middleware ของ Next.js (CVE-2025-29927)',
    what: 'ส่ง header x-middleware-subrequest ที่ปกติ Next.js ใช้ภายใน เพื่อหลอกให้ข้าม middleware — ถ้าใช้ middleware ตรวจการล็อกอิน จะเข้าหน้าที่ต้องล็อกอินได้เลย',
    impact: 'เข้าหน้า admin / หน้าที่ต้องล็อกอินได้โดยไม่ต้องมีบัญชี',
    defend: [
      'อัปเดต Next.js เป็นเวอร์ชันที่แก้แล้ว (12.3.5, 13.5.9, 14.2.25, 15.2.3 ขึ้นไป)',
      'ถ้ายังอัปเดตไม่ได้ ให้ reverse proxy (IIS/nginx) ตัด header x-middleware-subrequest ที่มาจากภายนอกทิ้ง',
      'อย่าใช้ middleware เป็นด่านตรวจสิทธิ์ด่านเดียว ให้ตรวจสิทธิ์ซ้ำใน API / server action ด้วย',
    ],
    refs: ['https://nvd.nist.gov/vuln/detail/CVE-2025-29927', 'https://nextjs.org/blog/cve-2025-29927'],
  },
  deserialization: {
    label: 'Insecure Deserialization / Prototype Pollution',
    what: 'ส่งข้อมูลที่ถูกออกแบบมาให้ตอนโปรแกรมแปลงกลับเป็น object แล้วไปเรียกโค้ดอันตราย — รวมถึงช่องโหว่ React Server Components (React2Shell, CVE-2025-55182) และ ViewState / BinaryFormatter ของ ASP.NET',
    impact: 'รันคำสั่งบน server ได้ (RCE) = ยึดเครื่องทั้งเครื่อง',
    defend: [
      'อัปเดต React / Next.js เป็นเวอร์ชันที่แก้ช่องโหว่ React Server Components แล้ว',
      'ASP.NET: ห้ามใช้ BinaryFormatter / LosFormatter กับข้อมูลจากผู้ใช้ และอย่าเปิด Json.NET TypeNameHandling',
      'WebForms: เปิด ViewState MAC และใช้ machineKey ที่สุ่มเอง ไม่คัดลอกจากเว็บ/ตัวอย่างบนอินเทอร์เน็ต',
      'JavaScript: ตรวจ/ตัด key __proto__, constructor, prototype ก่อน merge object',
    ],
    refs: [
      'https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html',
      'https://nvd.nist.gov/vuln/detail/CVE-2025-55182',
    ],
  },
  json_nesting: {
    label: 'JSON ซ้อนลึกผิดปกติ',
    what: 'ส่ง JSON ที่ซ้อนกันหลายร้อยชั้นเพื่อโจมตีตัวอ่าน JSON ของ server — รวมถึงช่องโหว่ JSON.parse ของ Node.js 26 (CVE-2026-143945) ซึ่งใช้ try/catch กันไม่ได้',
    impact: 'ทำให้เว็บล่ม และใน Node.js 26.0.0–26.15.0 อาจรันโค้ดบน server ได้โดยไม่ต้อง login',
    defend: [
      'เช็กด้วย node -v ถ้าเป็น 26.0.0–26.15.0 ให้อัปเดตเป็น 26.15.1 ขึ้นไปทันที แล้วเริ่มเว็บใหม่ — เป็นวิธีแก้เดียว (22.x และ 24.x ไม่โดน CVE นี้)',
      'จำกัดขนาดเนื้อหาคำขอให้เท่าที่ใช้จริง เช่น express.json({ limit: "100kb" })',
      'ถ้าเว็บใช้ JSON ซ้อนลึกจริง เพิ่ม sensor.maxJsonDepth ใน config.json',
    ],
    refs: ['https://nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability', 'https://nvd.nist.gov/vuln/detail/CVE-2026-143945'],
  },
  xxe: {
    label: 'XML External Entity (XXE)',
    what: 'ส่ง XML ที่มี entity อ้างถึงไฟล์หรือ URL ภายนอก เพื่อให้ตัวอ่าน XML ของ server ไปอ่านไฟล์ลับมาให้',
    impact: 'อ่านไฟล์บน server (เช่น web.config), เรียก URL ภายในเครือข่าย (SSRF), ทำให้ระบบค้าง',
    defend: [
      'ปิด DTD / external entity ในตัวอ่าน XML (.NET: XmlReaderSettings.DtdProcessing = Prohibit)',
      'ถ้าไม่จำเป็นต้องรับ XML ให้ใช้ JSON แทน',
    ],
    refs: ['https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html'],
  },
  nosqli: {
    label: 'NoSQL Injection',
    what: 'ส่ง operator ของ MongoDB ($ne, $gt, $regex) มาแทนค่าปกติ เช่น password[$ne]=x เพื่อให้เงื่อนไขเป็นจริงเสมอ',
    impact: 'ล็อกอินโดยไม่รู้รหัสผ่าน, ดึงข้อมูลเกินสิทธิ์',
    defend: ['ตรวจชนิดข้อมูลให้เป็น string/number ตามที่คาดไว้ (เช่น zod) ก่อนใช้ใน query', 'ไม่ส่ง object จาก request เข้า query ตรงๆ'],
    refs: ['https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05.6-Testing_for_NoSQL_Injection'],
  },
  crlf: {
    label: 'CRLF / Header Injection',
    what: 'แทรกตัวขึ้นบรรทัดใหม่ (%0d%0a) เพื่อเพิ่ม header ปลอมในคำตอบของ server เช่น Set-Cookie หรือ Location',
    impact: 'ฝัง cookie ให้เหยื่อ, redirect ไปเว็บปลอม, ทำให้ cache เก็บหน้าที่ถูกแก้',
    defend: ['ไม่เอาข้อมูลจากผู้ใช้ไปใส่ใน header ตรงๆ หรือตัด \\r \\n ออกก่อน', 'ใช้ฟังก์ชัน redirect / set cookie ของเฟรมเวิร์ก ซึ่ง encode ให้แล้ว'],
    refs: ['https://owasp.org/www-community/vulnerabilities/CRLF_Injection'],
  },
  open_redirect: {
    label: 'Open Redirect',
    what: 'ใส่ URL ของเว็บอื่นในพารามิเตอร์อย่าง ?redirect= / ?next= เพื่อให้เว็บเราพาผู้ใช้ไปเว็บปลอม',
    impact: 'ใช้ชื่อเว็บเราหลอก phishing (ลิงก์ดูน่าเชื่อเพราะขึ้นต้นด้วยโดเมนเรา)',
    defend: ['redirect ได้เฉพาะ path ภายใน (ขึ้นต้นด้วย / แต่ไม่ใช่ //) หรือโดเมนที่อยู่ในรายการอนุญาต'],
    refs: ['https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html'],
  },
  jwt_none: {
    label: 'ปลอม JWT (alg: none)',
    what: 'ส่ง JWT ที่ตั้ง alg เป็น none (ไม่มีลายเซ็น) หวังว่า server จะยอมรับ แล้วแก้ข้อมูลใน token เป็น admin',
    impact: 'สวมรอยเป็นผู้ใช้คนอื่น / ได้สิทธิ์ admin',
    defend: ['ตอนตรวจ token ให้ระบุ algorithm ที่ยอมรับไว้ชัดเจน (เช่น HS256) และปฏิเสธ none', 'ใช้ไลบรารี JWT เวอร์ชันล่าสุด'],
    refs: ['https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html'],
  },
  exploit_probe: {
    label: 'สแกนหาช่องโหว่ที่รู้จัก',
    what: 'บอทยิงไปที่ URL ของซอฟต์แวร์ที่มีช่องโหว่ดัง เช่น Telerik UI, SharePoint (ToolShell), Exchange, webshell ที่มีคนฝังไว้ — เพื่อดูว่าเว็บเรามีของเหล่านี้ไหม',
    impact: 'ถ้าเว็บมีซอฟต์แวร์นั้นและยังไม่อัปเดต อาจถูกยึดเครื่องได้ทันที',
    defend: [
      'ตรวจว่าเว็บใช้ซอฟต์แวร์ที่ถูกสแกนหรือไม่ (เช่น Telerik ในเว็บ WebForms เก่า) ถ้าใช้ ให้อัปเดตเป็นเวอร์ชันล่าสุด',
      'ลบไฟล์/หน้าที่ไม่ได้ใช้ออกจาก server',
      'ถ้าไม่มีซอฟต์แวร์นั้นอยู่ (ได้ 404) ส่วนใหญ่เป็นบอทสุ่มยิง — บล็อก IP ที่ยิงถี่ได้',
    ],
    refs: ['https://www.cisa.gov/known-exploited-vulnerabilities-catalog'],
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

  /* ---------- จาก agent: ไฟล์บนเว็บ server (FIM) ---------- */
  webshell_file: {
    label: 'ไฟล์สคริปต์ใหม่บนเว็บ (สงสัย Web Shell)',
    what: 'มีไฟล์ที่รันโค้ดได้ (.aspx, .ashx, .asmx, .php ฯลฯ) ถูกสร้างหรือแก้ในโฟลเดอร์เว็บ นอกรอบ deploy ปกติ — ระดับวิกฤตเมื่อเนื้อไฟล์มีรูปแบบของ web shell หรืออยู่ในโฟลเดอร์อัปโหลด',
    impact: 'ถ้าเป็น web shell ผู้โจมตีสั่งงาน server ได้ทุกอย่างผ่านเบราว์เซอร์ และกลับเข้ามาได้เรื่อย ๆ แม้ปิดช่องโหว่เดิมแล้ว',
    defend: [
      'เปิดดูไฟล์ทันที (อย่ารันหรือเปิดผ่านเว็บ) — ถ้าไม่ใช่ไฟล์ของทีม ให้ย้ายออกไปเก็บเป็นหลักฐาน แล้วลบออกจากเว็บ',
      'ดูประวัติใน Sentinel ว่ามีการโจมตีเว็บก่อนหน้านั้นจาก IP ใด และมีใครเรียกไฟล์นี้ผ่านเว็บแล้วหรือยัง',
      'ปิดสิทธิ์รันสคริปต์ในโฟลเดอร์อัปโหลด (IIS: Handler Mappings → ยกเลิก Script/Execute ของโฟลเดอร์ uploads)',
      'ตั้งสิทธิ์ให้ App Pool เขียนได้เฉพาะโฟลเดอร์ที่จำเป็น โฟลเดอร์โค้ดให้อ่านอย่างเดียว',
      'ถ้ายืนยันว่าถูกเจาะ: เปลี่ยนรหัสผ่าน/คีย์ทั้งหมดบน server และพิจารณา deploy ใหม่จาก Git ที่สะอาด',
    ],
    refs: ['https://attack.mitre.org/techniques/T1505/003/', 'https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-205a'],
  },
  vulnerable_software: {
    label: 'ซอฟต์แวร์บน server มีช่องโหว่ร้ายแรง',
    what: 'รุ่นของ Node.js, .NET หรือ Windows ที่ agent รายงานมา ตรงกับช่องโหว่ระดับวิกฤตหรือที่ยืนยันแล้วว่าถูกโจมตีจริง — เป็นการแจ้งว่าต้องอัปเดต ไม่ใช่การโจมตีที่เกิดขึ้นแล้ว',
    impact: 'ผู้โจมตีอาจเจาะ server ผ่านช่องโหว่นี้ได้ แม้โค้ดของเว็บจะเขียนดี',
    defend: [
      'อัปเดตเป็นรุ่นที่ระบุในรายละเอียด แล้วเริ่มเว็บ / รีสตาร์ตเครื่องใหม่ — ลงรุ่นใหม่อย่างเดียวแต่ไม่เริ่มใหม่ เว็บยังใช้รุ่นเดิมอยู่',
      'Node.js: ติดตั้งรุ่นล่าสุดของสายเดิมทับ (ไม่ต้องเปลี่ยนสายถ้ายังได้รับการสนับสนุน)',
      'Windows / .NET Framework: ติดตั้งผ่าน Windows Update แล้วรีสตาร์ต',
      'ทดสอบบนเครื่อง staging และนัดเวลากับลูกค้าก่อน',
    ],
    refs: ['https://nodejs.org/en/blog/vulnerability', 'https://dotnet.microsoft.com/platform/support/policy', 'https://msrc.microsoft.com/update-guide'],
  },
  web_config_change: {
    label: 'web.config / DLL บนเว็บถูกแก้',
    what: 'ไฟล์ตั้งค่าของเว็บ (web.config) หรือ DLL ในโฟลเดอร์ bin ถูกสร้าง/แก้นอกรอบ deploy',
    impact: 'ผู้โจมตีใช้ web.config หรือ DLL (IIS module) ฝังตัว ดักรหัสผ่านของผู้ใช้ หรือเปิดทางลับ ซึ่งตรวจยากกว่า web shell',
    defend: [
      'เทียบไฟล์กับเวอร์ชันใน Git — ถ้าทีมไม่ได้แก้ ให้ถือว่าเป็นเหตุการณ์ความปลอดภัย',
      'ตรวจ IIS Manager → Modules / Handler Mappings ว่ามีรายการแปลกปลอมไหม',
      'แก้ web.config ผ่าน pipeline (GitLab) เท่านั้น ไม่แก้บน server ตรง ๆ',
    ],
    refs: ['https://attack.mitre.org/techniques/T1505/004/'],
  },
  web_file_change: {
    label: 'ไฟล์บนเว็บเปลี่ยนแปลง',
    what: 'ไฟล์ในโฟลเดอร์เว็บถูกแก้ ลบ หรือมีการ deploy (ไฟล์เปลี่ยนพร้อมกันจำนวนมาก)',
    impact: 'ส่วนใหญ่เป็นงานปกติของทีม แต่ใช้ตรวจย้อนหลังได้ว่าไฟล์ไหนเปลี่ยนเมื่อไร',
    defend: ['ตรวจว่าตรงกับรอบ deploy ของทีมหรือไม่ — ถ้าไม่มีใครแก้ ให้ตรวจไฟล์นั้นทันที'],
    refs: [],
  },
  compromise_chain: {
    label: '⚠ น่าจะถูกเจาะสำเร็จ (เหตุการณ์ต่อเนื่อง)',
    what: 'Sentinel เชื่อมเหตุการณ์หลายจุดเข้าด้วยกัน เช่น มีการโจมตีเว็บที่เซิร์ฟเวอร์ตอบรับ แล้วตามด้วยไฟล์สคริปต์ใหม่บนเว็บ หรือมีคนเรียกไฟล์ที่สงสัยว่าเป็น web shell ผ่านเว็บ',
    impact: 'มีโอกาสสูงที่ผู้โจมตีเข้ามาใน server ได้แล้ว และกำลังใช้ web shell สั่งงาน',
    defend: [
      'บล็อก IP ที่เกี่ยวข้องที่ firewall / IIS ทันที',
      'แยกไฟล์ที่สงสัยออกไปเก็บเป็นหลักฐาน แล้วลบออกจากเว็บ',
      'ตรวจ Windows Event Log ช่วงเวลาเดียวกัน: user ใหม่, service ใหม่, scheduled task ใหม่',
      'เปลี่ยนรหัสผ่าน/connection string/คีย์ที่อยู่บน server ทั้งหมด',
      'แจ้งหัวหน้าทีม/ผู้รับผิดชอบตามขั้นตอนรับมือเหตุการณ์ (incident response)',
    ],
    refs: ['https://attack.mitre.org/techniques/T1505/003/'],
  },

  /* ---------- จาก agent: Windows Event Log ---------- */
  win_logon_fail: {
    label: 'ล็อกอิน Windows ผิดหลายครั้ง',
    what: 'มีการล็อกอินเข้า server (RDP, SMB, ฯลฯ) ด้วยรหัสผ่านผิดซ้ำ ๆ จาก IP เดียว (Event 4625)',
    impact: 'ถ้าเดารหัสผ่านถูก ผู้โจมตีจะได้สิทธิ์เข้า server โดยตรง',
    defend: [
      'อย่าเปิด RDP (3389) สู่อินเทอร์เน็ต — ใช้ VPN หรือ RD Gateway',
      'ตั้ง Account Lockout Policy และใช้รหัสผ่านยาว/MFA สำหรับบัญชีผู้ดูแล',
      'บล็อก IP ต้นทางที่ Windows Firewall',
    ],
    refs: ['https://attack.mitre.org/techniques/T1110/'],
  },
  win_user_created: {
    label: 'สร้างบัญชีผู้ใช้ใหม่บน server',
    what: 'มีการสร้าง local user ใหม่บน server (Event 4720)',
    impact: 'ผู้โจมตีมักสร้างบัญชีไว้เป็นประตูหลังเพื่อกลับเข้ามาภายหลัง',
    defend: ['ยืนยันกับทีมว่ามีคนสร้างจริง — ถ้าไม่มี ให้ปิดบัญชีทันทีและตรวจว่าสร้างจาก process ใด'],
    refs: ['https://attack.mitre.org/techniques/T1136/001/'],
  },
  win_admin_added: {
    label: 'เพิ่มผู้ใช้เข้ากลุ่ม Administrators',
    what: 'มีบัญชีถูกเพิ่มเข้ากลุ่มผู้ดูแลระบบ (Event 4732 / 4728 / 4756)',
    impact: 'ได้สิทธิ์สูงสุดบน server หรือโดเมน',
    defend: ['ยืนยันกับทีมทันที — ถ้าไม่มีใครทำ ให้ถอดออกจากกลุ่ม ปิดบัญชี และตรวจทั้งเครื่อง'],
    refs: ['https://attack.mitre.org/techniques/T1098/'],
  },
  win_service_installed: {
    label: 'ติดตั้ง Windows Service ใหม่',
    what: 'มี service ใหม่ถูกติดตั้งบน server (Event 7045) — ระดับวิกฤตเมื่อ service รัน PowerShell/cmd หรือไฟล์ในโฟลเดอร์ชั่วคราว',
    impact: 'ผู้โจมตีใช้ service เพื่อรันโค้ดด้วยสิทธิ์ SYSTEM และเริ่มเองทุกครั้งที่เปิดเครื่อง',
    defend: ['ตรวจ ImagePath ของ service ว่าเป็นโปรแกรมที่ทีมติดตั้งหรือไม่ ถ้าไม่ใช่ให้หยุดและลบ service พร้อมเก็บไฟล์เป็นหลักฐาน'],
    refs: ['https://attack.mitre.org/techniques/T1543/003/'],
  },
  win_task_created: {
    label: 'สร้าง Scheduled Task ใหม่',
    what: 'มี scheduled task ใหม่บน server (Event 4698)',
    impact: 'ใช้ฝังตัวให้โค้ดของผู้โจมตีรันซ้ำตามเวลา',
    defend: ['เปิด Task Scheduler ตรวจคำสั่งของ task — ถ้าไม่รู้จัก ให้ปิดและเก็บเป็นหลักฐาน'],
    refs: ['https://attack.mitre.org/techniques/T1053/005/'],
  },
  win_log_cleared: {
    label: 'ล้าง Security Log',
    what: 'มีคนล้าง Windows Security Event Log (Event 1102)',
    impact: 'สัญญาณชัดว่ามีคนพยายามลบร่องรอย — แทบไม่เกิดในงานปกติ',
    defend: ['ถือเป็นเหตุการณ์ความปลอดภัยทันที ตรวจว่าใครล้าง และส่ง log ไปเก็บนอกเครื่อง (เช่น Sentinel/SIEM) เสมอ'],
    refs: ['https://attack.mitre.org/techniques/T1070/001/'],
  },
  win_defender_off: {
    label: 'ปิดการป้องกันของ Microsoft Defender',
    what: 'Real-time protection หรือการตั้งค่าสำคัญของ Defender ถูกปิด/เปลี่ยน (Event 5001 / 5010 / 5012)',
    impact: 'ผู้โจมตีปิดแอนตี้ไวรัสก่อนวางมัลแวร์หรือ web shell',
    defend: ['เปิดกลับทันที เปิด Tamper Protection และตรวจว่าใคร/อะไรปิด'],
    refs: ['https://attack.mitre.org/techniques/T1562/001/'],
  },
  win_malware: {
    label: 'Defender พบมัลแวร์',
    what: 'Microsoft Defender ตรวจพบไฟล์อันตรายบน server (Event 1116 / 1117)',
    impact: 'มีไฟล์อันตรายถูกนำเข้ามาแล้ว — ถ้าอยู่ในโฟลเดอร์เว็บอาจเป็น web shell',
    defend: ['ดูชื่อและที่อยู่ไฟล์ในรายละเอียด ตรวจว่า Defender กักกัน (quarantine) สำเร็จ และหาว่าไฟล์เข้ามาทางไหน'],
    refs: [],
  },
  win_ps_suspicious: {
    label: 'PowerShell น่าสงสัยบน server',
    what: 'Windows บันทึกสคริปต์ PowerShell ที่มีลักษณะอันตราย (Event 4104 ระดับ Warning) — เช่น ถอดรหัส base64, ดาวน์โหลดแล้วรัน, เรียก API ระดับต่ำ',
    impact: 'มักเป็นขั้นตอนหลังเจาะสำเร็จ: ดาวน์โหลดเครื่องมือ ขโมยรหัสผ่าน หรือปิดการป้องกัน',
    defend: ['ดูสคริปต์ในรายละเอียดว่าใครรันและรันจาก process ใด ถ้าไม่ใช่งานของทีมให้ถือว่าเป็นเหตุการณ์ความปลอดภัย'],
    refs: ['https://attack.mitre.org/techniques/T1059/001/'],
  },
};

export function defenseFor(type) {
  return DEFENSE[type] || { label: type, what: 'เหตุการณ์ที่รายงานจากแอปภายนอก', impact: '', defend: [], refs: [] };
}

export function labelOf(type) {
  return DEFENSE[type]?.label || type;
}
