# 🛡️ Sentinel — ระบบเฝ้าระวังการโจมตีเว็บ

ระบบฝั่ง **ป้องกัน** ที่วางไว้หน้าเว็บแอปของคุณ เพื่อ:

1. **ตรวจจับการเจาะ** — SQL Injection, XSS, Path Traversal, Command Injection, **PowerShell / fileless / LOLBins**, Log4Shell, SSRF, SSTI, Deserialization, Prompt Injection (สำหรับแอป AI), บอทสแกน, Brute force, ยิงคำขอถี่, ไล่หา URL — รวมถึงช่องโหว่ IIS/ASP.NET ล่าสุดอย่าง **NemesIIS** และ **iis2bleed**
2. **วางกับดัก** — URL ล่อ (`/.env`, `/wp-admin`, `/phpmyadmin` …) และ **คีย์ล่อ (canary token)** ถ้าผู้บุกรุกขโมยคีย์ปลอมไปลองใช้ ระบบจะจับได้ทันที
3. **ป้องกัน** — บล็อกคำขออันตราย และบล็อก IP อัตโนมัติเมื่อคะแนนความเสี่ยงถึงเกณฑ์
4. **เก็บประวัติ** — บันทึกทุกเหตุการณ์ลง SQLite พร้อมหลักฐาน (ปิดบังรหัสผ่าน/โทเคนให้อัตโนมัติ)
5. **แจ้งเตือน** — อีเมล Office 365, Discord, Telegram, LINE Messaging API หรือ webhook ของคุณเอง · ตั้งค่าได้บนแดชบอร์ด และแยกระดับความรุนแรงต่อช่องทางได้
8. **รู้ว่าถูกเจาะสำเร็จหรือยัง** — agent เฝ้าไฟล์ในโฟลเดอร์เว็บ (จับ web shell / web.config ถูกแก้) อ่าน Windows Event Log ที่สำคัญ แล้ว**เชื่อมเหตุการณ์**กับการโจมตีเว็บ · จับ**สัญญาณเรียกค่าไถ่ (ransomware)** และแจ้งเมื่อ server เงียบหรือมีคนถอน agent · ทุกเหตุการณ์ติดรหัส **MITRE ATT&CK**
6. **แดชบอร์ดเว็บแบบสด** — กราฟไทม์ไลน์, ประเภทการโจมตี, IP อันตราย, ประวัติพร้อมตัวกรอง, **วิธีป้องกันของการโจมตีแต่ละแบบ (ภาษาไทย)**, จัดการบล็อก, ส่งออก CSV
7. **ตามข่าวช่องโหว่ + อัปเดตตัวตรวจจับเอง** — ดึง CVE ใหม่จาก NVD / CISA KEV / GitHub Advisories / ข่าวความปลอดภัย แล้ว **ดึงลายเซ็นของ CVE ที่ถูกโจมตีจริงมาเพิ่มเข้าตัวตรวจจับอัตโนมัติ** โดยไม่ต้องอัปเดตโปรแกรม
9. **ใช้ได้ 2 แบบจากโค้ดชุดเดียว** — **แอป desktop (.exe)** สำหรับคนเดียว และ **เวอร์ชัน Web (โหมด server)** สำหรับทีม IT/Dev หลายคน: HTTPS, login แยกคน + 2FA, บทบาท (Admin / IT / Dev / Viewer), บันทึกการใช้งาน (audit log) และ API key แยกต่อลูกค้า

> 📄 ดูสิ่งที่เปลี่ยนในแต่ละรุ่นได้ที่ [CHANGELOG.md](CHANGELOG.md) · ส่วนที่ยังไม่ได้ทดสอบกับของจริงอยู่ที่ [docs/roadmap.md](docs/roadmap.md#เหลือทดสอบ-v080)

### ดาวน์โหลด — เลือกแบบที่ตรงกับการใช้งาน
ที่หน้า [Releases](https://github.com/Sing254463/sentinel/releases) มีไฟล์ให้เลือก:

| ไฟล์ | ใช้เมื่อ |
|---|---|
| **`Sentinel-Web-<เวอร์ชัน>.zip`** | ติดตั้งบน **server กลางของบริษัท** ให้ทีม IT/Dev หลายคนเข้าดูผ่านเบราว์เซอร์ และรับข้อมูลจาก agent บน server ลูกค้า — มี login, บทบาท, HTTPS → [วิธีติดตั้ง](#ติดตั้งเวอร์ชัน-web-บน-server-กลาง) |
| **`Sentinel-<เวอร์ชัน>-portable.exe`** | ใช้**คนเดียว**บนเครื่องตัวเอง — เฝ้า server ส่วนตัว, ลองระบบ, ทดสอบ · ดับเบิลคลิกเปิดได้เลย ไม่มี login |

**agent ไม่ได้แจกแยกในหน้า Release** — ดาวน์โหลดจากในตัว Sentinel (การ์ด "เชื่อมต่อ Server (Agent)" → ⬇ ดาวน์โหลด agent ที่ตั้งค่าแล้ว) ได้ไฟล์ที่ตั้งค่าที่อยู่ server และ key มาให้แล้ว

ไม่มี dependency ภายนอก ต้องการแค่ **Node.js 22.13 ขึ้นไป** ยกเว้น 26.0.0–26.15.0 ที่มีช่องโหว่ร้ายแรง (ใช้ `node:sqlite` ที่มีในตัว)

```
ผู้ใช้/ผู้โจมตี ──► [Sentinel :8080] ──► แอปของคุณ (:3000)
                        │  ตรวจ · บล็อก · กับดัก
                        ▼
                   SQLite (data/sentinel.db) ──► แดชบอร์ด :9000  +  แจ้งเตือน Discord/Telegram/LINE
                        ▲
   access log (Nginx/Apache) ┘   แอปอื่นส่งเหตุการณ์ผ่าน /api/ingest ┘
```

## เริ่มต้นใช้งาน (ลองเล่นใน 1 นาที)

```bash
cd D:\Projects\sentinel
npm start                # เปิดระบบ + แอปเดโม
```

เปิดอีกหน้าต่างหนึ่ง:

```bash
npm run simulate         # ยิงการโจมตีจำลองครบทุกแบบ 1 รอบ
npm run simulate:live    # หรือยิงสุ่มต่อเนื่อง ไว้ดูแดชบอร์ดขยับสดๆ
```

แล้วเปิด **http://127.0.0.1:9000**

> ตัวจำลองยิงได้เฉพาะ `localhost` และใช้ IP ปลอมจากช่วงที่สงวนไว้สำหรับการทดสอบ (203.0.113.x, 198.51.100.x, 192.0.2.x)

## แอป Desktop (Windows)

```bash
npm install        # ครั้งแรกครั้งเดียว
npm run app        # เปิดแอป — ครั้งแรกจะสร้างไอคอน "Sentinel" บนเดสก์ท็อปและ Start Menu ให้
```

หลังจากนั้นดับเบิลคลิกไอคอน **Sentinel** บนเดสก์ท็อปได้เลย

- **หน้าต่างแดชบอร์ด** ในตัว ไม่ต้องเปิดเบราว์เซอร์ (แต่ยังเปิดผ่านเบราว์เซอร์ที่ http://127.0.0.1:9000 ได้เหมือนเดิม)
- **แจ้งเตือนของ Windows** เมื่อพบการโจมตีระดับสูงขึ้นไป — ถ้าเกิดหลายเหตุการณ์ติดกัน จะรวบเป็นแจ้งเตือนเดียว · คลิกแจ้งเตือนเพื่อเปิดรายละเอียดเหตุการณ์นั้น
- **กระดิ่งแจ้งเตือน** ในแดชบอร์ด เก็บรายการแจ้งเตือนย้อนหลังพร้อมจำนวนที่ยังไม่ได้อ่าน
- **ปิดหน้าต่าง = ย่อลง system tray** ระบบยังเฝ้าระวังต่อ · คลิกขวาที่ไอคอนโล่เพื่อ: สลับโหมดบล็อก/เฝ้าดู, ตั้งระดับการแจ้งเตือน, หยุดแจ้งเตือน 1 ชั่วโมง, เปิดพร้อม Windows, ยิงทดสอบ, แก้ไฟล์ตั้งค่า
- ไฟล์ตั้งค่าและฐานข้อมูลของแอปอยู่ที่ `%APPDATA%\Sentinel\` (แยกจาก `config.json` ในโฟลเดอร์โปรเจกต์ที่ใช้กับ `npm start`)

> **ไฟล์ตั้งค่า:** `config.example.json` คือแม่แบบที่อยู่ใน git · `config.json` คือไฟล์ที่ใช้จริง (มี API key / token แจ้งเตือน) อยู่ใน `.gitignore` จึงไม่ถูก push ขึ้น GitHub/GitLab — ถ้ายังไม่มี Sentinel จะคัดลอกจากแม่แบบให้เองตอนรันครั้งแรก · ถ้าจะเพิ่มค่าตั้งใหม่ที่ควรแชร์ ให้แก้ใน `config.example.json`

### สร้างไฟล์ `.exe` (Windows portable)

ทำให้ Sentinel เป็นไฟล์ `.exe` ไฟล์เดียว เอาไปวางเครื่องไหนก็ดับเบิลคลิกเปิดได้ โดยไม่ต้องติดตั้ง Node.js

```bash
npm install          # ครั้งแรกครั้งเดียว (ต้องมี Node.js ≥ 22.13)
npm run dist         # สร้างไอคอน แล้ว build ด้วย electron-builder --win
```

- ผลลัพธ์อยู่ที่ **`dist/Sentinel-<เวอร์ชัน>-portable.exe`** (เช่น `dist/Sentinel-0.2.0-portable.exe`) — เป็น **portable** (ไฟล์เดียว ไม่มีตัวติดตั้ง)
- รุ่นที่ build คือ Windows x64 · ปรับ target/ไอคอน/ไฟล์ที่รวมเข้าไปได้ที่ `build` ใน `package.json`
- `config.json` จริงและโฟลเดอร์ `data/` **ไม่ถูกรวมเข้า exe** (ตอนรันแอปใช้ `%APPDATA%\Sentinel\`) — ปลอดภัย ไม่ติด API key/token ไปกับไฟล์ที่แจกจ่าย
- ฟีเจอร์ **ยิงทดสอบช่องโหว่** เรียก `nuclei` ซึ่งเป็นโปรแกรมภายนอก — ตัว exe **ไม่ได้รวม nuclei** มาด้วย เครื่องปลายทางต้องติดตั้ง nuclei เองถ้าจะใช้ฟีเจอร์นี้

#### เรื่อง exe กับ Smart App Control

เครื่องที่เปิด **Smart App Control** ของ Windows 11 จะบล็อก exe ที่ไม่ได้เซ็นด้วยใบรับรอง
ทางลัดที่แอปสร้างให้ (`npm run app`) จึงเปิดผ่าน `electron.exe` (ซึ่งเซ็นแล้ว) แทน — หน้าตาและการทำงานเหมือนกันทุกอย่าง
ไฟล์ portable exe ยังนำไปใช้บนเครื่องที่ไม่ได้เปิด Smart App Control ได้

> ไม่แนะนำให้ปิด Smart App Control เพื่อรัน exe — บน Windows 11 ปิดแล้วจะเปิดกลับไม่ได้ถ้าไม่รีเซ็ตเครื่อง

## เวอร์ชัน Web (โหมด server) — ให้ทีมหลายคนเข้าดูผ่านเบราว์เซอร์

ใช้โค้ดชุดเดียวกับแอป desktop แต่รันบน **server กลาง 1 เครื่อง** แล้วให้ทีมเปิดผ่านเบราว์เซอร์

| | แอป Desktop (.exe) | เวอร์ชัน Web (โหมด server) |
|---|---|---|
| คนใช้ | คนเดียว บนเครื่องตัวเอง | ทีม IT / Dev หลายคนพร้อมกัน |
| Login / บทบาท | ไม่มี | ✅ บัญชีแยกคน + บทบาท |
| บันทึกว่าใครทำอะไร | — | ✅ audit log |
| HTTPS | ไม่จำเป็น (127.0.0.1) | ✅ บังคับ |

### ติดตั้งเวอร์ชัน Web บน server กลาง
> 📘 **คู่มือทีละขั้น: [docs/web-install.md](docs/web-install.md)** — ติดตั้ง, เข้าใช้งานครั้งแรก, เพิ่ม server ลูกค้า, ใช้งานประจำวัน, อัปเดต, แก้ปัญหา

ต้องมี: Windows Server (หรือ Windows 10+), **Node.js 22.13+** ([nodejs.org](https://nodejs.org) รุ่น LTS) และ**ใบรับรอง HTTPS** ของชื่อโดเมน server นี้

1. ดาวน์โหลด `Sentinel-Web-<เวอร์ชัน>.zip` แตกแล้วเปลี่ยนชื่อโฟลเดอร์เป็น `C:\Sentinel`
2. เปิด PowerShell แบบ **Administrator** ในโฟลเดอร์นั้น แล้วรันแบบใดแบบหนึ่ง:

```powershell
# ใบรับรอง .pfx (export จาก IIS / Windows) — จะถามรหัสผ่านของไฟล์
powershell -ExecutionPolicy Bypass -File .\server\install-server.ps1 -PfxFile C:\certs\sentinel.pfx -PublicUrl https://sentinel.example.com:9100
# ใบรับรอง PEM (เช่น Let's Encrypt)
powershell -ExecutionPolicy Bypass -File .\server\install-server.ps1 -CertFile C:\certs\fullchain.pem -KeyFile C:\certs\privkey.pem -PublicUrl https://sentinel.example.com:9100
# มี IIS / Nginx ทำ HTTPS อยู่ข้างหน้าแล้ว
powershell -ExecutionPolicy Bypass -File .\server\install-server.ps1 -BehindProxy
```

ตัวติดตั้งจะ: ตรวจรุ่น Node และใบรับรอง → ตั้งค่าโหมด server ใน `config.json` → จำกัดสิทธิ์ `config.json` และ `data\` ให้เฉพาะ Administrators/SYSTEM → เปิด Windows Firewall พอร์ต 9000 (แดชบอร์ด) และ 9100 (agent) → ตั้งให้ Sentinel เริ่มเองตอนเปิดเครื่อง (Task Scheduler, รีสตาร์ตเองถ้าหลุด) → แสดง **รหัส admin ครั้งแรก**

- `-PublicUrl` = ที่อยู่ที่ agent บน server ลูกค้าใช้ส่งข้อมูลกลับมา — ฝังลงในไฟล์ agent ที่ดาวน์โหลดจากแดชบอร์ด
- เปลี่ยนพอร์ตได้ด้วย `-Port` / `-CollectorPort` · log อยู่ที่ `data\sentinel.log` · ถอนการติดตั้ง: `-Uninstall` (เก็บข้อมูลและ config ไว้)
- อัปเดตรุ่น: ดู[ขั้นตอนอัปเดต](docs/web-install.md#6-อัปเดตเป็นรุ่นใหม่) (ผู้ใช้ key และประวัติไม่หาย)

### ตั้งค่าเอง (แทนตัวติดตั้ง)
`npm run setup:server -- --pfx C:\certs\sentinel.pfx --pfx-pass "..." --public-url https://sentinel.example.com:9100` ตั้งค่าให้เหมือนตัวติดตั้ง (แต่ไม่ตั้ง firewall / Task Scheduler) หรือแก้ `config.json` เอง:

```jsonc
{
  "server": { "enabled": true, "behindProxy": false, "sessionHours": 12 },
  "dashboard": { "host": "0.0.0.0", "port": 9000 },
  // HTTPS: ใบรับรองแบบ PEM ...
  "tls": { "certFile": "C:/certs/sentinel.crt", "keyFile": "C:/certs/sentinel.key" },
  // ... หรือ PFX (แบบที่ export จาก IIS / Windows)
  // "tls": { "pfxFile": "C:/certs/sentinel.pfx", "passphrase": "..." },
  "collector": { "enabled": true, "port": 9100, "publicUrl": "https://sentinel.example.com:9100" }
}
```

- **ต้องมี HTTPS** — ถ้าแดชบอร์ดเปิดให้เครื่องอื่นเข้าแต่ไม่มีใบรับรอง Sentinel จะไม่ยอมเริ่ม (กันรหัสผ่านวิ่งผ่านเครือข่ายแบบอ่านได้) · ใบรับรองใช้กับทั้งแดชบอร์ดและพอร์ตรับข้อมูลจาก agent · รับเฉพาะ TLS 1.2 ขึ้นไป
- **มี reverse proxy อยู่แล้ว** (IIS / Nginx / Caddy ทำ HTTPS ให้): ตั้ง `server.behindProxy = true` และ `dashboard.host = "127.0.0.1"` — Sentinel จะอ่าน IP ผู้ใช้จาก `X-Forwarded-For` ที่ proxy เติมให้
- `collector.publicUrl` = ที่อยู่ที่ agent บน server ลูกค้าใช้ส่งข้อมูลกลับมา (ฝังในไฟล์ agent ที่ดาวน์โหลดจากแดชบอร์ด)
- แอป desktop ไม่ใช้โหมดนี้แม้ตั้งไว้ใน config (ใช้คนเดียว ไม่มี login)

### admin คนแรก
เปิดครั้งแรก Sentinel สร้างบัญชี `admin` พร้อมรหัสผ่านชั่วคราว แสดงบนหน้าจอ และบันทึกไว้ที่ `initial-admin-password.txt` ข้าง `config.json` → login แล้วระบบบังคับตั้งรหัสใหม่ จากนั้นลบไฟล์นั้นให้เอง

จากนั้น admin เพิ่มคนในทีมได้ที่การ์ด **"ผู้ใช้และสิทธิ์"** — ระบบออกรหัสชั่วคราวให้ (แสดงครั้งเดียว) และบังคับให้เจ้าของบัญชีตั้งรหัสใหม่ตอน login ครั้งแรก

### บทบาท
| บทบาท | ทำอะไรได้ |
|---|---|
| **Admin** | ทุกอย่าง รวมถึงจัดการผู้ใช้, ตั้งค่าแจ้งเตือน, ดู audit log |
| **IT** | ดูทุกอย่าง, บล็อก/ปลดบล็อก IP, สลับโหมด, จัดการ agent และ API key ของลูกค้า, ตรวจความปลอดภัยเว็บ |
| **Dev** | ดูเหตุการณ์, ตรวจความปลอดภัยเว็บ, ยิงทดสอบช่องโหว่ (เฉพาะเป้าใน `exploit.allowedTargets`) |
| **Viewer** | ดูอย่างเดียว |

ตรวจสิทธิ์ที่ server ทุกคำขอ (ปุ่มที่ไม่มีสิทธิ์ถูกซ่อนด้วย แต่ถึงยิง API ตรงก็ถูกปฏิเสธ) · เปลี่ยนบทบาท / ระงับบัญชี / รีเซ็ตรหัส → คนนั้นถูกออกจากระบบทันที · ระบบกันไม่ให้เหลือ admin ที่ใช้งานได้ 0 คน

### จำกัดผู้ใช้ให้เห็นเฉพาะลูกค้าที่ดูแล
การ์ด **"ผู้ใช้และสิทธิ์"** → เลือก **เฉพาะลูกค้าที่เลือก** ตอนเพิ่มผู้ใช้ หรือกดที่คอลัมน์ **ลูกค้าที่ดูแล** ของผู้ใช้ที่มีอยู่แล้ว (คนนั้นถูกออกจากระบบทันที)
- **เห็น:** เหตุการณ์, กราฟ, CSV, การแจ้งเตือนสด, agent และ API key ของลูกค้าที่ดูแลเท่านั้น · ผลตรวจเว็บเฉพาะที่ตัวเองตรวจ · ข่าวช่องโหว่
- **ไม่เห็น:** ลูกค้ารายอื่น รวมถึงเหตุการณ์ที่ไม่ระบุลูกค้า (มาจาก key กลาง ตัวดักจับ หรือไฟล์ log บนเครื่องนี้)
- **สิทธิ์ที่ถูกตัดออก** แม้บทบาทจะมี เพราะมีผลกับทุกลูกค้า: บล็อก IP, สลับโหมด, เปิด/ปิดรับข้อมูล, key กลาง, เฝ้าเว็บขณะใช้งาน, ยิงทดสอบช่องโหว่
- Admin เห็นทุกลูกค้าเสมอ จำกัดไม่ได้

### ความปลอดภัยของการ login
- รหัสผ่านเก็บแบบ scrypt · อย่างน้อย 10 ตัว และห้ามมีชื่อผู้ใช้อยู่ในนั้น
- ใส่รหัสผิด 5 ครั้ง (ต่อชื่อผู้ใช้) หรือ 20 ครั้ง (ต่อ IP) ใน 15 นาที → ล็อก 15 นาที
- **2FA** ด้วยแอป Authenticator (Microsoft / Google / อื่น ๆ): เมนูบัญชีมุมขวาบน → **เปิดใช้ 2FA** · ได้รหัสสำรอง 10 ชุด ใช้ได้ครั้งละรหัส · admin บังคับทุกคนได้ที่การ์ด "ผู้ใช้และสิทธิ์" · รหัสผ่านถูกแต่รหัส 2FA ผิด 3 ครั้ง ระบบแจ้งเตือนว่ารหัสผ่านน่าจะหลุด · กุญแจเข้ารหัสด้วย `server.secretKey` ใน config.json (สร้างให้เอง ถ้าหายต้องปิดแล้วเปิด 2FA ใหม่ทุกบัญชี)
- session เก็บใน cookie `HttpOnly` + `SameSite=Strict` + `Secure` หมดอายุตาม `server.sessionHours` (ค่าเริ่มต้น 12 ชั่วโมง)
- **audit log** บันทึก: login สำเร็จ/ล้มเหลว, บล็อก/ปลดบล็อก, สลับโหมด, แก้ตั้งค่าแจ้งเตือน (บันทึกแค่ช่องทาง ไม่บันทึกค่าลับ), ยิงทดสอบช่องโหว่, จัดการผู้ใช้และ API key, การถูกปฏิเสธสิทธิ์ · เก็บ 365 วัน (`storage.auditRetentionDays`)

### ลืมรหัส admin / จัดการผู้ใช้จาก command line
รันบน server กลาง (ใช้ฐานข้อมูลเดียวกัน รันขณะ Sentinel เปิดอยู่ได้):

```bash
npm run user -- list
npm run user -- reset admin            # ออกรหัสชั่วคราวใหม่
npm run user -- 2fa-off admin          # ปิด 2FA (มือถือหายและไม่มีรหัสสำรอง)
npm run user -- add somchai.it it      # admin | it | dev | viewer
npm run user -- role somchai.it viewer
npm run user -- scope somchai.it "บริษัท ก" "บริษัท ข"   # เห็นเฉพาะลูกค้าที่ระบุ (--all = ทุกลูกค้า)
npm run user -- disable somchai.it
```

### สำรองข้อมูล
Sentinel สำรองฐานข้อมูลและ `config.json` ให้เอง (ทั้งเวอร์ชัน Web และแอป desktop) ตาม `backup` ใน config.json: `{ "enabled": true, "dir": "data/backups", "everyHours": 24, "keep": 7 }` · ทุกชุดถูกเปิดตรวจว่าสมบูรณ์ก่อนนับว่าสำเร็จ · สำรองไม่สำเร็จจะแจ้งเตือน · **ตั้ง `dir` ไปเครื่องอื่น** เพราะ ransomware เข้ารหัสทั้งดิสก์ · กู้คืนด้วย `npm run restore` ([ขั้นตอน](docs/web-install.md#7-สำรองข้อมูล--ถอนการติดตั้ง))

### API key แยกต่อลูกค้า
การ์ด **"เชื่อมต่อ Server (Agent)"** → **API key ของลูกค้า** → ใส่ชื่อลูกค้า → **สร้าง key** → กด **⬇ ดาวน์โหลด agent ที่ตั้งค่าแล้ว** — ได้ไฟล์ เช่น `sentinel-agent-acme.exe` ที่ฝังที่อยู่ของ Sentinel และ key ของลูกค้ารายนั้นไว้แล้ว เอาไปวางบน server ลูกค้าแล้ว**ดับเบิลคลิก**
- ⚠️ **ไฟล์ที่ดาวน์โหลดมี API key** — ห้ามใส่ใน Git / ห้ามส่งต่อ · ติดตั้งเสร็จลบทิ้งได้ (agent เก็บสำเนาไว้ที่ `C:\ProgramData\SentinelAgent\` ที่จำกัดสิทธิ์แล้ว) · ไฟล์ถูกสร้างในเบราว์เซอร์ของคนที่กด (server ไม่มี key เต็ม) ต้องมีสิทธิ์จัดการ agent (Admin/IT) และทุกครั้งที่ดาวน์โหลดถูกบันทึกใน audit log
- ทำไฟล์หายหลังซ่อน key ไปแล้ว → สร้าง key ใหม่แล้วลบอันเดิม (ระบบไม่เก็บ key เต็ม)
- ข้อมูลที่ส่งมาด้วย key ของลูกค้าจะติดชื่อลูกค้า เช่น agent `บริษัท ก/WEB01`, แหล่งข้อมูล `agent:บริษัท ก/WEB01` — ยึดตาม key ไม่ใช่ชื่อที่ agent บอกมาเอง (ปลอมไม่ได้) เครื่องชื่อซ้ำกันของคนละลูกค้าจึงไม่ปนกัน
- ดูทีละลูกค้าได้จากตัวเลือกบนแถบด้านบนของแดชบอร์ด · ส่งแจ้งเตือนแยกช่องทางได้ ([วิธีตั้ง](#แยกช่องทางตามลูกค้า))
- key หลุด → **ปิด** หรือ **ลบ** เฉพาะ key ของลูกค้ารายนั้น ลูกค้ารายอื่นไม่กระทบ
- ระบบเก็บแค่ hash ของ key — แสดง key เต็มครั้งเดียวตอนสร้าง
- **key กลาง** (`ingest.apiKey` แบบเดิม) ยังใช้ได้เพื่อให้ agent ที่ติดตั้งไว้แล้วทำงานต่อ · เมื่อย้ายทุกเครื่องไปใช้ key ของลูกค้าแล้ว กด **ปิด** key กลางได้ (`ingest.sharedKey = false`) หรือกด **สร้างใหม่** ถ้าสงสัยว่าหลุด

## ใช้กับแอปจริง

แก้ `config.json`:

```jsonc
"sensor": {
  "host": "0.0.0.0",                     // รับคำขอจากภายนอก
  "port": 8080,
  "upstream": "http://127.0.0.1:3000",   // แอปจริงของคุณ เช่น pos-system
  "mode": "monitor",                     // แนะนำ: เริ่มจาก monitor ดูสัก 1-2 วันก่อน แล้วค่อยเปลี่ยนเป็น block
  "trustProxy": false                    // true ถ้ามี Nginx/Cloudflare อยู่หน้า Sentinel อีกชั้น
},
"demoTarget": { "enabled": false },
"simulation": { "allowSpoofedIpFromLoopback": false }
```

จากนั้นให้ผู้ใช้เข้าเว็บผ่านพอร์ตของ Sentinel (หรือชี้ Nginx/โดเมนมาที่ Sentinel) แทนที่จะเข้าแอปตรงๆ

| โหมด | พฤติกรรม |
|---|---|
| `monitor` | บันทึก + แจ้งเตือนอย่างเดียว ไม่บล็อกอะไรเลย (ปลอดภัยสำหรับช่วงแรก) |
| `block` | ตัดคำขอที่ระดับ `blockSeverity` ขึ้นไป + บล็อก IP อัตโนมัติเมื่อคะแนน ≥ `autoBlockScore` |

## ตั้งค่าการแจ้งเตือน

ตั้งค่าได้ที่การ์ด **"ตั้งค่าการแจ้งเตือน"** บนแดชบอร์ด (บันทึกลง `config.json` → `alerts` ให้เอง ไม่ต้องรีสตาร์ต) · แต่ละช่องทางมีปุ่ม **บันทึกและทดสอบ**

| ช่องทาง | ต้องใส่ |
|---|---|
| Office 365 (อีเมล) | `tenantId`, `clientId`, `clientSecret`, `from` (กล่องจดหมายผู้ส่ง), `to` (ผู้รับ) — ดูวิธีตั้งค่าด้านล่าง |
| Discord | `discord.webhookUrl` — Server Settings → Integrations → Webhooks |
| Telegram | `telegram.botToken` (จาก @BotFather) + `telegram.chatId` |
| LINE | `line.channelAccessToken` + `line.to` (userId/groupId) จาก LINE Messaging API — LINE Notify ปิดบริการแล้ว |
| Webhook | `webhook.url` — ส่ง JSON ของเหตุการณ์ (มีรหัส MITRE ใน `event.mitre`) ไปให้ระบบของคุณเอง |

- `minSeverity` ระดับต่ำสุดที่จะแจ้ง (ค่าเริ่มต้น `high`) · **แต่ละช่องทางตั้ง `minSeverity` ของตัวเองได้** เช่น Discord ทีมรับตั้งแต่ระดับกลาง อีเมลหัวหน้ารับเฉพาะวิกฤต (`""` = ตามค่ารวม)
- `cooldownSec` ไม่แจ้งซ้ำสำหรับ IP + ประเภทเดิมภายในเวลานี้ (กันแจ้งเตือนรัว) — ถ้าเหตุการณ์ใหม่ระดับสูงกว่าเดิม จะแจ้งทันทีเสมอ
- ค่าลับ (secret / token / webhook URL) ไม่ถูกส่งกลับไปแสดงบนหน้าเว็บ — เว้นช่องว่างไว้ = ใช้ค่าเดิม

### อีเมลผ่าน Office 365 (Microsoft Graph)

Sentinel ส่งอีเมลผ่าน **Microsoft Graph** ไม่ใช้ SMTP (Exchange Online เลิกรองรับ SMTP AUTH ด้วยรหัสผ่านแล้ว) — admin ของ Microsoft 365 ทำครั้งเดียว:

1. Microsoft Entra admin center → **App registrations** → **New registration** (ตั้งชื่อเช่น *Sentinel Alerts*)
2. คัดลอก **Directory (tenant) ID** และ **Application (client) ID** จากหน้า Overview
3. **Certificates & secrets** → New client secret → คัดลอกช่อง **Value** (แสดงครั้งเดียว) · จดวันหมดอายุไว้ด้วย หมดอายุแล้วอีเมลจะหยุดส่ง
4. **API permissions** → Add → Microsoft Graph → **Application permissions** → **Mail.Send** → **Grant admin consent**
5. แนะนำ: จำกัดให้แอปส่งได้เฉพาะกล่องจดหมายผู้ส่ง ด้วย **RBAC for Applications** ใน Exchange Online — ค่าเริ่มต้นของ Mail.Send ส่งในนามใครก็ได้ในองค์กร

ถ้าทดสอบแล้วไม่ผ่าน ข้อความผิดพลาดจะบอกสาเหตุเป็นภาษาไทย เช่น Client Secret ผิด/หมดอายุ, ยังไม่ได้ Grant admin consent, ไม่พบกล่องจดหมายผู้ส่ง

### แยกช่องทางตามลูกค้า
การ์ด **"ตั้งค่าการแจ้งเตือน"** → เลือกลูกค้าที่ **"ช่องทางของ"** → กรอกปลายทาง → **บันทึกและทดสอบ**
- กรอกแค่**ปลายทาง** (อีเมลผู้รับ, Chat ID, groupId, webhook URL) ช่องอื่นเว้นว่างไว้จะใช้ค่าเดียวกับช่องทางกลาง เช่น ใช้บอต LINE ตัวเดิมแต่ส่งคนละกลุ่ม
- ปกติส่ง**ทั้ง**ช่องทางของลูกค้าและช่องทางกลาง · ติ๊ก **"ส่งเฉพาะช่องทางของลูกค้ารายนี้"** ถ้าไม่ต้องการให้เข้าช่องทางกลาง
- ลูกค้าที่ไม่ได้ตั้ง หรือตั้งไม่ครบ ส่งเข้าช่องทางกลาง — การแจ้งเตือนไม่หายไปเงียบ ๆ
- การบล็อก IP อัตโนมัติและข่าวช่องโหว่เป็นเรื่องของทั้งระบบ ส่งเข้าช่องทางกลางเท่านั้น
- เก็บใน `config.json` → `alerts.customers` (รายการ `{ "name": "บริษัท ก", "only": false, "line": { "to": "C…" } }`)

## ตรวจความปลอดภัยเว็บ

การ์ด **"ตรวจความปลอดภัยเว็บ"** ในแดชบอร์ด (หรือคลิกขวาที่ไอคอนโล่ → ตรวจความปลอดภัยเว็บ…)

- **ใส่ URL แล้วกด "ตรวจ"** เช่น `http://localhost:3000` ระหว่างที่รัน `npm run dev` อยู่
  Sentinel เปิดหน้าเว็บแบบปกติ 1 ครั้ง (ไม่ส่งข้อมูลโจมตี ใช้กับเว็บไหนก็ได้) แล้วตรวจ: HTTPS และใบรับรอง, HSTS, CSP, การกัน clickjacking,
  nosniff, Referrer/Permissions-Policy, header ที่บอกเทคโนโลยี/เวอร์ชัน (X-Powered-By, Server, X-AspNet-Version), การตั้งค่า cookie,
  CORS, หน้า error ของ ASP.NET, directory listing, โหมด dev
- **▶ เฝ้าขณะใช้งาน**: Sentinel เปิดทางผ่านที่ `http://127.0.0.1:8090` (ไปยังเว็บที่ใส่ไว้) ให้คุณเปิดเว็บผ่านลิงก์นั้นแล้วใช้งานตามปกติ
  ทุกหน้าที่เปิดจะถูกตรวจ header/cookie, ทุกคำขอถูกตรวจหารูปแบบการโจมตี (โหมดเฝ้าดูอย่างเดียว ไม่บล็อก) และดูว่าเว็บตอบอย่างไร —
  ถ้ากรอกข้อมูลแปลกๆ แล้วเว็บพัง (5xx) จะขึ้นเป็นข้อระดับสูงว่า "มีโอกาสเป็นช่องโหว่" · กด **หยุดและสรุปผล** เพื่อบันทึกเป็นประวัติ
  (ข้อจำกัด: ถ้าเว็บเรียก API คนละพอร์ต/โดเมน API ต้องอนุญาต origin `http://127.0.0.1:8090` ด้วย ไม่งั้นข้อมูลจะไม่ขึ้นตอนทดสอบ)
- **นำเข้ารายงาน ZAP**: ลากไฟล์รายงาน (Traditional HTML หรือ JSON) มาวาง → แสดงเป็นภาษาไทยพร้อมวิธีแก้
- ทุกข้อมีคำอธิบายว่าทำไมต้องสนใจ และโค้ดแก้ให้คัดลอกได้ทั้งแบบ **Next.js** (`next.config.ts`) และ **IIS / ASP.NET** (`web.config`)
- **🖨 พิมพ์รายงาน**: เปิดรายงานแบบ A4 ในเบราว์เซอร์ (สรุปผล, รายละเอียด+วิธีแก้, ช่องลงชื่อผู้ตรวจ/ผู้อนุมัติ) แล้วพิมพ์หรือบันทึกเป็น PDF
- ให้เกรด A–F และ **เทียบกับการตรวจครั้งก่อนของเว็บเดียวกัน** ว่าแก้ไปกี่ข้อ พบใหม่กี่ข้อ — ประวัติเก็บในฐานข้อมูลเดียวกับประวัติการโจมตี

### เทียบกับรายการ CISA KEV (ช่องโหว่ที่ถูกโจมตีจริง)

Sentinel ดาวน์โหลด [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (รายการ CVE ที่หน่วยงาน CISA ของสหรัฐฯ ยืนยันว่ามีคนใช้โจมตีจริง)
มาเก็บไว้ที่ `data/cisa-kev.json` ตอนเปิดโปรแกรม และอัปเดตทุก 24 ชั่วโมง — ไม่ต้องใช้ key และไม่ส่งข้อมูลใดๆ ของเราออกไป ถ้าไม่มีอินเทอร์เน็ตจะใช้รายการเดิมที่เก็บไว้

- **การโจมตีที่ตรวจจับได้** ที่เล็ง CVE ในรายการ (เช่น Log4Shell, Telerik, SharePoint ToolShell, Citrix, Fortinet) ขึ้นป้าย **CISA KEV** ในตาราง
  และในรายละเอียดบอกชื่อซอฟต์แวร์ วันที่ CISA ยืนยัน ว่าเคยใช้ใน ransomware หรือไม่ และสิ่งที่ CISA ให้ทำ — ข้อความแจ้งเตือน (LINE/Discord/Telegram) ก็บอกด้วย
- **รายงาน ZAP** ที่มี CVE (เช่น ไลบรารี JS เก่าที่มีช่องโหว่) ถ้า CVE นั้นอยู่ใน KEV จะปรับข้อนั้นเป็น **ระดับสูง** อัตโนมัติ เพราะควรแก้ก่อน
- ปิดได้ใน `config.json`: `"kev": { "enabled": false }` · เปลี่ยนรอบอัปเดตด้วย `refreshHours`

ถ้าพอร์ตของแอปเดโม (3000) หรือตัวดักจับ (8080) ถูกโปรแกรมอื่นใช้อยู่ Sentinel จะข้ามส่วนนั้นแล้วเปิดต่อได้ตามปกติ

### ข่าวช่องโหว่ใหม่ (CVE + ข่าว จากหลายแหล่ง)

การ์ด **ข่าวช่องโหว่ใหม่** บนแดชบอร์ดรวมช่องโหว่ที่เพิ่งประกาศจากหลายแหล่ง อัปเดตเองทุก 3 ชั่วโมง (หรือกด "อัปเดตตอนนี้")

| แหล่ง | ได้อะไร |
|---|---|
| [NVD](https://nvd.nist.gov/) | CVE ใหม่ทั้งหมดในช่วง 14 วัน — เก็บตัวที่คะแนน 7.0 ขึ้นไป (ใช้คะแนนจากผู้ผลิตด้วย ถ้า NVD ยังประเมินไม่เสร็จ), ถูกโจมตีจริง หรือตรงกับซอฟต์แวร์ที่เฝ้า |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | CVE ที่เพิ่งถูกยืนยันว่ามีคนใช้โจมตีจริง |
| [GitHub Advisories](https://github.com/advisories) | ช่องโหว่ในไลบรารี (npm, NuGet, pip …) ระดับสูง/วิกฤต |
| ข่าว RSS (CISA, BleepingComputer, The Hacker News) | ข่าวที่มักมาก่อนและมี "ชื่อเล่น" ของช่องโหว่ เช่น NemesIIS, IIS2Bleed — ผูกกับ CVE ที่ข่าวพูดถึง |

- **ซอฟต์แวร์ที่เฝ้า** (ค่าเริ่มต้น: IIS, HTTP.sys, ASP.NET, .NET Framework, Next.js) แก้ได้บนการ์ดเลย — ระบบเพิ่มให้เองจาก header ของเว็บที่เคยตรวจ (เช่น `Server: Microsoft-IIS`) และเมื่อมี agent ส่ง log ของ IIS มา
- แท็บ **เกี่ยวกับระบบของฉัน / ถูกโจมตีจริง / สำคัญ · ที่ต้องรู้** · ค้นด้วยเลข CVE หรือชื่อเล่นได้
  - แท็บ **สำคัญ** กรองให้เหลือเฉพาะที่ยืนยันได้ว่าควรรู้: **ถูกโจมตีจริง / ใช้ใน ransomware / เป็นข่าว / วิกฤตที่มีแพตช์แล้ว** (ตัด CVE ไลบรารีเล็ก ๆ ที่ยังไม่มีสัญญาณว่าสำคัญออก) เรียงล่าสุดก่อน แบ่งหน้า แต่ละรายการมีป้ายบอกเหตุผล (ข่าว / มีแพตช์แล้ว / ถูกโจมตีจริง)
- **แจ้งเตือน** (LINE/Discord/Telegram/webhook + Windows) เมื่อมีรายการใหม่ที่ตรงกับซอฟต์แวร์ที่เฝ้า และ ถูกโจมตีจริง / ระดับวิกฤต / มีข่าวพูดถึง — รวมเป็นข้อความเดียวต่อรอบ และรอบแรกที่เปิดโปรแกรมจะไม่แจ้งเตือนย้อนหลัง
- **อัปเดตตัวตรวจจับอัตโนมัติ (สำคัญ):** CVE ที่ **ถูกโจมตีจริง + ตรงกับซอฟต์แวร์ที่เฝ้า** Sentinel จะ **ดึงลายเซ็นตรวจจับ** จาก [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) (ฐานข้อมูลลายเซ็นช่องโหว่สาธารณะ) มาเพิ่มเข้าตัวตรวจจับเอง — ถ้ามีใครยิง CVE นั้นมาที่เว็บหลังตัวดักจับ (หรือเจอใน log) จะถูกจับ บล็อก และขึ้นป้าย CISA KEV ทันที **โดยไม่ต้องอัปเดตโปรแกรม** · รายการที่ดักได้แล้วจะมีป้าย **🛡️ ตรวจจับได้แล้ว** ในการ์ด
  - มีกฎในตัวสำหรับ NemesIIS (CVE-2026-142748) และ iis2bleed (CVE-2026-145705) เป็นพื้นฐานอยู่แล้ว · ลายเซ็นที่ดึงมาเก็บที่ `data/sig-rules.json` ปิดได้ด้วย `sigFeed.enabled`
- เก็บไว้ที่ `data/vuln-feed.json` ไม่มีอินเทอร์เน็ตก็ยังดูรายการเดิมได้ · ดาวน์โหลดอย่างเดียว ไม่ส่งข้อมูลของเราออกไป
- ตั้งค่าใน `config.json` → `vulnFeed`: `days` (ย้อนหลังกี่วัน), `refreshHours`, `watch`, `alert`, `rss` (เพิ่มฟีดข่าวเองได้)
  และ `nvdApiKey` ([ขอฟรี](https://nvd.nist.gov/developers/request-an-api-key) — ไม่ใส่ก็ได้ แต่ NVD จำกัด 5 คำขอ/30 วินาที การโหลดครั้งแรกจึงใช้เวลาราว 1 นาที)

## ⚡ ยิงทดสอบช่องโหว่ (Active) — สำหรับ IT/Dev ตรวจก่อน deploy

การ์ด **ข่าวช่องโหว่ใหม่** บอกว่า "มีช่องโหว่อะไรบ้าง" ส่วนการ์ด **ยิงทดสอบช่องโหว่** ตอบว่า "ระบบของเราโดนตัวไหนจริง ๆ" — ยิง payload จริงไปที่เป้าหมายเพื่อ **ยืนยันว่าเจาะได้จริง** จะได้อุดก่อน deploy หรือก่อนส่งมอบให้ลูกค้า (ก่อน Hacker มาถึง)

> ⚠️ **ใช้กับ staging / UAT ที่คุณได้รับอนุญาตให้ทดสอบเท่านั้น** — การยิงแบบนี้รันโค้ด/อัปโหลดไฟล์จริงบนเป้าหมาย การยิงระบบที่ไม่ได้รับอนุญาตผิดกฎหมาย

- **Engine: [nuclei](https://github.com/projectdiscovery/nuclei)** (ProjectDiscovery) — ยิงจริงและยืนยันช่องโหว่จริง ใช้ฐานลายเซ็นเดียวกับที่ฟีดดึงมาอัปเดตตัวตรวจจับ มีคนดูแล template ให้ตลอด ต้องติดตั้ง nuclei แยก (การ์ดจะแสดงวิธีติดตั้ง เช่น `winget install ProjectDiscovery.nuclei` ให้เองถ้ายังไม่พบ)
- **เป้าหมายคือยืนยันเพื่อเอาไปแก้** ไม่ได้ฝัง backdoor ค้างไว้ — ผลที่พบจะเข้า **ประวัติการตรวจ** และ **พิมพ์รายงาน PDF** ได้ พร้อมวิธีแก้ (ภาษาไทย) และป้าย CISA KEV / ใช้ใน ransomware
- **ด่านกันพลาด 4 ชั้น:** ต้องเปิด `exploit.enabled` · เป้าหมายต้องอยู่ใน `allowedTargets` (allowlist ของ host ที่อนุญาต) · ต้องติ๊กยืนยันสิทธิ์ทุกครั้ง · บันทึก log ทุกการยิงที่ `data/exploit-runs.log`
- **เปิดใช้:** ใน `config.json` → `exploit` ตั้ง `"enabled": true` แล้วใส่ host ของ staging ใน `allowedTargets` เช่น

  ```json
  "exploit": {
    "enabled": true,
    "allowedTargets": ["staging.myapp.local", "http://10.0.0.5:8080"],
    "severity": "critical,high",
    "onlyFeedCves": false,
    "rateLimit": 150,
    "timeoutMin": 20
  }
  ```

  ปรับได้: `nucleiPath` (ชี้ที่ตั้ง nuclei เองถ้าไม่ได้อยู่ใน PATH), `tags` (จำกัดชนิด เช่น `"iis,aspnet"`), `onlyFeedCves` (ยิงเฉพาะ CVE ที่อยู่ในฟีด = ถูกโจมตีจริง + ตรงกับซอฟต์แวร์ที่เฝ้า), `rateLimit` (ลดลงถ้า staging บอบบาง), `timeoutMin` (หยุดถ้ายิงเกินเวลา)
- 📋 **ขั้นตอนเปิดใช้งานจริง (checklist):** ดู [`docs/exploit-go-live.md`](docs/exploit-go-live.md) — ติดตั้ง nuclei → เปิดใน `config.json` → ยิงทดสอบรอบแรก

## เฝ้า server โดยไม่ต้องติดตั้ง Sentinel บน server (Agent) — แนะนำ

```
[Server IIS]  sentinel-agent.exe ──(บรรทัด log ใหม่ ผ่านเครือข่ายบริษัท)──►  [เครื่องคุณ] Sentinel
              อ่าน log อย่างเดียว                                           ตรวจจับ + แจ้งเตือน Windows + แดชบอร์ด
```

1. เปิดแอป Sentinel → การ์ด **"เชื่อมต่อ Server (Agent)"** (ล่างสุดของแดชบอร์ด หรือคลิกขวาที่ไอคอนโล่) → **เปิดรับข้อมูลจาก server**
2. กด **⬇ ดาวน์โหลด agent ที่ตั้งค่าแล้ว** (ฝังที่อยู่ของ Sentinel + API key ไว้ในไฟล์แล้ว) แล้วคัดลอกไปไว้บน server
3. บน server: **ดับเบิลคลิก** `sentinel-agent.exe` → กด **Yes** ที่ Windows ถามสิทธิ์ Administrator
4. agent ทดสอบการเชื่อมต่อ แล้วติดตั้งให้ทำงานเบื้องหลัง **เริ่มเองทุกครั้งที่ server เปิดเครื่อง** (Task Scheduler, รันเป็น SYSTEM, รีสตาร์ตเองถ้าหลุด) → ขึ้นกล่องสรุปผลเป็นภาษาไทย กด OK → ลบไฟล์ที่ดาวน์โหลดมาทิ้งได้
   - ไม่สำเร็จ → กล่องบอกว่าไม่สำเร็จ และหน้าต่างสีดำยังเปิดไว้ให้อ่านรายละเอียด
   - server มีหลายเว็บใน IIS → agent แสดงรายชื่อเว็บแล้วให้พิมพ์ชื่อเว็บที่จะเฝ้า (พิมพ์ผิดจะถามใหม่)

หรือรันจาก PowerShell / Command Prompt แบบ Administrator: `.\sentinel-agent.exe -Test` · `-Install` · `-Uninstall` (ตัวเลือกอื่นใส่ต่อท้ายได้ เช่น `-Site "Default Web Site"`, `-WebRoot "D:\sites\myweb"`, `-NoFim`)

รายละเอียด
- agent เป็นไฟล์ `.exe` ไฟล์เดียว (ข้างในฝังสคริปต์ PowerShell ตัวทำงานไว้) ใช้ได้กับ Windows Server 2012 R2 ขึ้นไปที่มี PowerShell 5.1 + .NET Framework 4 ไม่ต้องติดตั้ง Node
- **exe ยังไม่ได้เซ็นด้วยใบรับรอง (code signing):** ไฟล์ที่ดาวน์โหลดผ่านเบราว์เซอร์จะขึ้น "Windows protected your PC" → กด **Run anyway** (ถ้าไม่เห็นปุ่ม ให้กด **More info** ก่อน) · เครื่อง Windows 11 ที่เปิด **Smart App Control** หรือ server ที่บริษัทตั้ง **App Control (WDAC)** ไว้จะบล็อก exe ที่ไม่ได้เซ็น — กรณีนั้นใช้สคริปต์ล้วนแทน: `https://<Sentinel>/agent/sentinel-agent.ps1` แล้วรัน `powershell -ExecutionPolicy Bypass -File .\sentinel-agent.ps1 -Collector ... -ApiKey ... -Install`
- อ่าน log อย่างเดียว ไม่แก้ IIS / web.config / ไม่กระทบการ deploy ผ่าน GitLab
- ถ้าเครื่องคุณปิดอยู่ agent จะจำตำแหน่งไว้ แล้วส่งย้อนหลังให้เมื่อเครื่องกลับมาออนไลน์ — ปิดไปหลายวันก็ส่งไล่ทีละวันจนครบ (เวลาในประวัติเป็นเวลาจริงตาม log) ตราบใดที่ไฟล์ log ของ IIS วันนั้นยังไม่ถูกลบ
- **ประวัติเก็บที่เครื่องที่รัน Sentinel** ไม่ใช่บน server: แอป desktop → `%APPDATA%\Sentinel\data\sentinel.db`, `npm start` → `data\sentinel.db` ในโฟลเดอร์โปรเจกต์ (ไม่ขึ้น git) · ค่าเริ่มต้นลบเหตุการณ์ที่เก่ากว่า 90 วัน ตั้ง `storage.retentionDays` เป็น `0` เพื่อเก็บไว้ตลอด
- เลิกใช้แล้ว ให้รัน `-Uninstall` บน server ด้วย ไม่งั้น agent จะพยายามส่งต่อไปเรื่อยๆ (เบามาก แต่ไม่มีประโยชน์)
- ถ้า agent เงียบเกิน 3 นาที แดชบอร์ดขึ้น "ขาดการติดต่อ" · เงียบเกิน 10 นาที (`alerts.agentSilentMin`) ส่งแจ้งเตือนไปช่องทางของลูกค้ารายนั้น และบอกอีกครั้งเมื่อกลับมา · ถอนด้วย `-Uninstall` แจ้งทันทีพร้อมชื่อบัญชีที่สั่ง (agent 1.7)
- เครื่องคุณเปิดพอร์ต 9100 เพื่อรับข้อมูลเท่านั้น (ต้องมี API key) แดชบอร์ดยังดูได้เฉพาะเครื่องคุณ
- **ไฟล์ที่ตั้งค่าแล้ว (มี key) ห้ามใส่ใน Git** · ถ้าอยากให้ agent อยู่ใน repo ของเว็บ (เช่น `tools\sentinel-agent\`) ให้ใช้**ไฟล์เปล่า** (ในแดชบอร์ด: "ใช้ไฟล์เปล่า") แล้วใส่ `-Collector` / `-ApiKey` ตอน `-Install` — **ห้ามใส่ใน `public\`** (Next.js เปิดให้ดาวน์โหลดได้)
  ตอน `-Install` agent จะคัดลอกตัวเองไปไว้ที่ `C:\ProgramData\SentinelAgent\` และเก็บ config/API key/state/log ไว้ที่นั่น (จำกัดสิทธิ์ให้ Administrators/SYSTEM) — การ deploy ทับโฟลเดอร์เว็บไม่กระทบ agent
- อัปเดต agent: รัน `-Install` ซ้ำจากไฟล์เวอร์ชันใหม่ — ไฟล์เปล่าใช้ค่าเดิมที่ติดตั้งไว้ · ไฟล์ที่ตั้งค่าแล้วใช้ค่าที่ฝังมา (ดาวน์โหลดใหม่ = เปลี่ยนที่อยู่/key ได้ในตัว)
- ถอนการติดตั้ง: `.\sentinel-agent.exe -Uninstall` (ไฟล์ไหนก็ได้ รวมถึงไฟล์เปล่า · ลบ task และโฟลเดอร์ ProgramData ให้)
- ต้องมี **PowerShell 5.1** (มีในตัว Windows Server 2016 ขึ้นไป · Server 2012/2012 R2 ติดตั้ง WMF 5.1 เพิ่ม)
- **ส่งผ่านอินเทอร์เน็ต (server ลูกค้าอยู่นอกบริษัท) ต้องใช้ HTTPS** — ตั้ง `tls` ใน config (ดู [เวอร์ชัน Web](#เวอร์ชัน-web-โหมด-server--ให้ทีมหลายคนเข้าดูผ่านเบราว์เซอร์)) แล้วใช้ `-Collector https://...` · agent 1.3 เปิด TLS 1.2 ให้เอง (Windows Server 2012/2016 ใช้ TLS 1.0 เป็นค่าเริ่มต้น) และเตือนถ้าส่งแบบ `http://` ออกนอกวง LAN
  ใบรับรองต้องเป็นที่เชื่อถือของ server ลูกค้า: ใช้ CA สาธารณะ (เช่น Let's Encrypt) หรือ CA ของบริษัท — ถ้าไม่เชื่อถือ `-Test` จะบอกวิธีแก้
- แยกข้อมูลตามลูกค้าด้วย [API key ต่อลูกค้า](#api-key-แยกต่อลูกค้า)

ข้อจำกัดเหมือนโหมดอ่าน log: ไม่เห็น POST body, ช้ากว่าเหตุการณ์จริงราว 1 นาที (IIS เขียน log เป็นช่วงๆ), บล็อกไม่ได้

### agent 1.2: เฝ้าไฟล์บนเว็บ + Windows Event Log + เชื่อมเหตุการณ์

นอกจาก log ของ IIS แล้ว agent รุ่น 1.2 ทำอีก 2 อย่าง (เปิดเองเมื่อ `-Install` · ปิดได้ด้วย `-NoFim` / `-NoEventLog`)

**เฝ้าไฟล์ในโฟลเดอร์เว็บ (FIM)** — ตรวจทุก 60 วินาที หาโฟลเดอร์จาก IIS ให้เอง (รวม application ย่อย) หรือระบุ `-WebRoot "D:\sites\myweb"`
- ดูเฉพาะไฟล์ที่รันโค้ดได้/ตั้งค่าเว็บได้: `.aspx .ashx .asmx .asax .ascx .asp .cshtml .svc .php .jsp …`, `web.config`, DLL ใน `bin`, `.exe .ps1 .bat …` (ไม่ดู `.js/.css/รูป` และข้าม `node_modules`, `.next`, `.git`)
- ไฟล์สคริปต์ใหม่ → **สูง** · ถ้าเนื้อไฟล์มีรูปแบบ web shell (เช่น `eval(Request…)`, `Assembly.Load(…)`, `Process.Start` + `Request`) หรืออยู่ในโฟลเดอร์อัปโหลด (`uploads`, `images`, `temp`, `aspnet_client` …) → **วิกฤต**
- `web.config` / DLL ถูกสร้างหรือแก้ → **สูง**
- **deploy** (ไฟล์เปลี่ยนพร้อมกันเกิน 20 ไฟล์ในรอบเดียว) → รวมเป็นรายการเดียวระดับต่ำ แต่ยังแจ้งรายไฟล์ที่น่าสงสัยจริง
- เก็บ baseline ไว้ที่ `C:\ProgramData\SentinelAgent\sentinel-agent.fim.json` — ครั้งแรกสร้าง baseline เฉย ๆ ไม่แจ้งเตือน

**Windows Event Log** — ส่งเฉพาะ event สำคัญ เริ่มจากตอนติดตั้ง (ไม่ส่งย้อนหลังทั้ง log)

| Event | ความหมาย | ระดับ |
|---|---|---|
| Security 4625 | ล็อกอินผิด (รวมเป็นรายการเดียวต่อ IP ต่อ 30 วินาที) | ต่ำ–สูง ตามจำนวนครั้ง |
| Security 4720 | สร้าง user ใหม่ | สูง |
| Security 4728 / 4732 / 4756 | เพิ่มเข้ากลุ่ม Administrators / Admins | วิกฤต |
| Security 4698 | สร้าง scheduled task | กลาง (สูงถ้าคำสั่งน่าสงสัย) |
| Security 1102 | ล้าง Security log | วิกฤต |
| System 7045 | ติดตั้ง service ใหม่ | สูง (วิกฤตถ้ารัน PowerShell/cmd/ไฟล์ใน temp) |
| PowerShell 4104 (Warning) | สคริปต์ที่ Windows ระบุว่าน่าสงสัย | สูง |
| Defender 1116 / 5001 / 5010 / 5012 | พบมัลแวร์ / ปิดการป้องกัน | วิกฤต |

**เชื่อมเหตุการณ์ (correlation)** — ที่ Sentinel ฝั่งเครื่องคุณ จะยกเป็น **"น่าจะถูกเจาะสำเร็จ"** (วิกฤต) เมื่อ:
1. มีการโจมตีเว็บระดับสูงที่ server **ตอบรับ** (ไม่ใช่ 4xx) แล้วภายใน 30 นาทีมีไฟล์ที่น่าสงสัยเกิดขึ้นบนเครื่องเดียวกัน — ถ้าเป็นไฟล์ใหม่ธรรมดา (ไม่มีรูปแบบ web shell) จะเชื่อมเฉพาะกับการโจมตีที่รันโค้ดได้ (command injection, RCE, deserialization …) เพื่อไม่ให้ไฟล์ที่ทีม deploy เองถูกแจ้งผิดทุกครั้งที่มีบอทสแกน
2. มีคนเรียกไฟล์ที่สงสัยว่าเป็น web shell ผ่านเว็บ (จาก log ของ IIS) — ได้ **IP ของผู้ที่กำลังใช้ web shell** (เฝ้า 7 วันหลังพบไฟล์)

> agent ต้องรันเป็น SYSTEM (ค่าเริ่มต้นของ `-Install`) ถึงจะอ่าน Security log ได้ · ข้อจำกัด: ไม่จับ web shell ที่เป็นไฟล์ `.js` ของ Next.js เพราะแยกจากการ deploy ปกติไม่ได้

### agent 1.7: สัญญาณเรียกค่าไถ่ (ransomware)

| จับอะไร | ระดับ |
|---|---|
| สำเนาสำรองของ Windows (shadow copy) ที่เก็บไว้ถูกลบหมด — ตรวจทุก 2 นาที ไม่ว่าจะลบด้วยเครื่องมือไหน | วิกฤต |
| รายการสำรองของ Windows Server Backup ถูกลบ (event 524) | วิกฤต |
| ไฟล์ในโฟลเดอร์เว็บ 20 ไฟล์ขึ้นไปกลายเป็นนามสกุลแปลก เนื้อหาอ่านไม่ออก และไฟล์เดิมหายไป หรือไฟล์โค้ดถูกเขียนทับด้วยข้อมูลที่อ่านไม่ออก — ตรวจทุก 1 นาที | วิกฤต |
| ไฟล์ชื่อแบบข้อความเรียกค่าไถ่ (เช่น `HOW_TO_DECRYPT.txt`) ในโฟลเดอร์เว็บหรือที่รากของไดรฟ์ | สูง / วิกฤต |

- ดูอย่างเดียว: ไม่วางไฟล์ล่อ ไม่หยุดโปรแกรม และไม่ส่งเนื้อหาไฟล์ออกไป (ส่งแค่ชื่อไฟล์ที่น่าสงสัย)
- **ไม่เห็น** การเข้ารหัสที่อยู่นอกโฟลเดอร์เว็บโดยตรง (เช่น ไฟล์ฐานข้อมูลใน `D:\SQL`) จะรู้จากสำเนาสำรองที่หายไปหรือไฟล์เรียกค่าไถ่ที่รากของไดรฟ์แทน · ใช้แทนโปรแกรมป้องกันไวรัส/EDR และการสำรองข้อมูลนอกเครื่องไม่ได้
- ไม่ต้องการ: ติดตั้งด้วย `-NoRansom` (จำค่าไว้แม้ติดตั้งทับ · เปิดกลับ: `-Uninstall` แล้วติดตั้งใหม่ ใช้กับ `-NoFim`, `-NoEventLog`, `-NoInventory` ด้วย)

### agent 1.6: รุ่นซอฟต์แวร์บน server

ชั่วโมงละครั้ง agent อ่านเลขรุ่นของ **Windows, .NET Framework, .NET / ASP.NET Core และ Node.js** (รวมที่ติดตั้งผ่าน nvm และตัวที่กำลังทำงาน) แล้ว Sentinel เทียบกับรายการช่องโหว่จาก Node.js, NVD และ Microsoft
- ดูได้ที่การ์ด "เชื่อมต่อ Server (Agent)" → คลิกป้ายรุ่นซอฟต์แวร์ของเครื่องนั้น
- แจ้งเตือนเฉพาะ Node.js / .NET ระดับ**วิกฤต** หรือช่องโหว่ที่**ถูกโจมตีจริงแล้ว** · Windows มีช่องโหว่ระดับวิกฤตทุกเดือน จึงแจ้งเฉพาะตัวที่ถูกโจมตีจริง
- ไม่ตรวจไลบรารีของเว็บ (Next.js, NuGet) และโปรแกรม .NET แบบ self-contained · ไม่อัปเดตเครื่องให้
- ไม่ต้องการให้เก็บ: ติดตั้งด้วย `-NoInventory` · ปิดทั้งระบบ: `inventory.enabled: false` ใน config.json

## ติดตั้ง Sentinel บน Windows Server โดยตรง (ทางเลือก)

### ขั้นที่ 1 — โหมดอ่าน log (แนะนำให้เริ่มจากตรงนี้)
ไม่แก้ IIS, ไม่แก้ web.config, ไม่กระทบ pipeline ของ GitLab — Sentinel แค่อ่าน log ที่ IIS เขียนอยู่แล้ว

1. ต้องมี **Node.js 22.13 ขึ้นไป** บน server (`node -v`) — ถ้าเว็บ Next.js ใช้ Node เวอร์ชันเก่ากว่านี้อยู่ ติดตั้งแยกไว้อีกโฟลเดอร์ได้ ไม่ต้องอัปเกรดตัวที่เว็บใช้
2. คัดลอกโฟลเดอร์ `sentinel` ไปไว้บน server เช่น `C:\sentinel` (ไม่ต้อง `npm install` — ฝั่ง server ไม่มี dependency)
3. หาโฟลเดอร์ log ของเว็บ: IIS Manager → เลือกเว็บ → **Logging** → ดู *Directory* แล้วต่อท้ายด้วย `W3SVC<Site ID>` (Site ID ดูได้จากหน้า Sites) ปกติคือ `C:\inetpub\logs\LogFiles\W3SVC1`
4. แก้ `C:\sentinel\config.json`:
   ```jsonc
   "sensor":     { "mode": "monitor", "upstream": "" },
   "demoTarget": { "enabled": false },
   "simulation": { "allowSpoofedIpFromLoopback": false },
   "logWatch":   { "files": [ { "path": "C:/inetpub/logs/LogFiles/W3SVC1", "name": "datadict" } ] },
   "dashboard":  { "host": "0.0.0.0", "port": 9000, "token": "ตั้งรหัสยาวๆ" },
   "alerts":     { "discord": { "webhookUrl": "..." } }
   ```
   ชี้ไปที่ **โฟลเดอร์** ได้เลย ระบบจะตามไฟล์ใหม่รายวัน (`u_exYYMMDD.log`) ให้เอง
5. ลองรันด้วยมือก่อน: ดับเบิลคลิก `C:\sentinel\scripts\run-sentinel.cmd` แล้วดูผลใน `C:\sentinel\data\sentinel.log`
   (ถ้าติดตั้ง Node 22.13+ แยกไว้ ให้ตั้ง environment variable `SENTINEL_NODE` = path ของ `node.exe` ตัวนั้น)
6. ให้รันเองทุกครั้งที่เปิดเครื่อง (Command Prompt แบบ Administrator):
   ```bat
   schtasks /create /tn Sentinel /sc onstart /ru SYSTEM /tr C:\sentinel\scripts\run-sentinel.cmd
   schtasks /run /tn Sentinel
   ```
7. เปิดพอร์ตแดชบอร์ด **เฉพาะเครื่องของคุณ** ใน Windows Firewall:
   ```powershell
   New-NetFirewallRule -DisplayName "Sentinel dashboard" -Direction Inbound -Protocol TCP -LocalPort 9000 -RemoteAddress <IP เครื่องคุณ> -Action Allow
   ```
   แล้วเปิด `http://<IP server>:9000/?token=...` จากเครื่องคุณ

**ข้อจำกัดของโหมด log**
- IIS ไม่บันทึก body ของ POST — ถ้าหน้าเว็บส่ง SQL/ชื่อตารางผ่าน POST (JSON) จะมองไม่เห็นส่วนนั้น (เห็นเฉพาะ URL และ query string)
- IIS เขียน log เป็นช่วงๆ (ประมาณทุก 1 นาที) แจ้งเตือนจึงช้ากว่าเหตุการณ์จริงได้ราว 1 นาที
- บล็อกไม่ได้ ทำได้แค่ตรวจจับ + แจ้งเตือน

### ขั้นที่ 2 — วางคั่นหน้า Next.js (ถ้าต้องการเห็น POST body และบล็อกได้)
ใช้ได้เมื่อ IIS ทำหน้าที่ reverse proxy (URL Rewrite + ARR) ไปหา `next start` เช่นที่พอร์ต 3000:
- ตั้ง `sensor.upstream` = `http://127.0.0.1:3000`, `sensor.host` = `127.0.0.1`, `sensor.trustProxy` = `true`
- เปลี่ยนปลายทางของ rewrite rule ใน IIS จาก `localhost:3000` เป็น `localhost:8080`
- ⚠️ ถ้า `web.config` อยู่ใน repo และ GitLab deploy ทับทุกครั้ง ต้องแก้ใน repo ไม่ใช่แก้บน server ตรงๆ
- ⚠️ ถ้าแอปใช้ WebSocket (เช่น Next.js dev/HMR หรือ realtime) ส่วนนั้นยังผ่าน Sentinel ไม่ได้
- ทดสอบบน server QA ก่อนเสมอ

## แหล่งข้อมูลอื่น

### อ่าน access log ที่มีอยู่แล้ว (Nginx / Apache)

```json
"logWatch": {
  "files": [
    "C:/nginx/logs/access.log",
    { "path": "/var/log/apache2/access.log", "name": "apache", "fromStart": true }
  ]
}
```

รองรับ IIS (W3C — ตรวจรูปแบบให้อัตโนมัติ, ชี้เป็นโฟลเดอร์ได้) และ combined log format (ค่าเริ่มต้นของ Nginx/Apache)

### ให้แอปส่งเหตุการณ์มาเอง (`/api/ingest`)

เหมาะกับกรณีที่วาง proxy ไม่ได้ หรืออยากรายงานเหตุการณ์ฝั่งแอป เช่น ล็อกอินผิด หรือเข้าหน้าที่ไม่มีสิทธิ์

```js
// ตัวอย่าง middleware ของ Express
app.use((req, res, next) => {
  res.on('finish', () => {
    fetch('http://127.0.0.1:9000/api/ingest', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': process.env.SENTINEL_KEY, 'x-app-name': 'pos-system' },
      body: JSON.stringify({
        ip: req.ip, method: req.method, path: req.path,
        query: new URLSearchParams(req.query).toString(),
        headers: req.headers, status: res.statusCode,
        body: typeof req.body === 'string' ? req.body : JSON.stringify(req.body ?? ''),
      }),
    }).catch(() => {});
  });
  next();
});

// รายงานเหตุการณ์ที่แอปรู้เอง
fetch('http://127.0.0.1:9000/api/ingest', {
  method: 'POST',
  headers: { 'content-type': 'application/json', 'x-api-key': process.env.SENTINEL_KEY },
  body: JSON.stringify({ ip, type: 'permission_denied', severity: 'high', message: 'พนักงานพยายามเปิดหน้ารายงานเงินเดือน' }),
});

// ตรวจว่า IP ถูกบล็อกไหม
// GET /api/check-ip?ip=1.2.3.4   (header x-api-key)  →  { blocked: true, score: 140 }
```

ส่งเป็น array ได้สูงสุด 500 รายการต่อครั้ง

## ความปลอดภัยของตัวระบบเอง

- แดชบอร์ดผูกกับ `127.0.0.1` เป็นค่าเริ่มต้น · ถ้าจะให้หลายคนเข้า ให้ใช้ [เวอร์ชัน Web (โหมด server)](#เวอร์ชัน-web-โหมด-server--ให้ทีมหลายคนเข้าดูผ่านเบราว์เซอร์) ที่มี HTTPS + login + บทบาท (แบบเดิม `dashboard.token` ยังใช้ได้กับแอปคนเดียว)
- API ที่แก้ไขข้อมูลต้องมี header `x-sentinel-csrf: 1` (หน้าแดชบอร์ดใส่ให้เอง) — เว็บอื่นแอบสั่งแดชบอร์ดข้ามโดเมนไม่ได้ · แดชบอร์ดบน 127.0.0.1 รับเฉพาะ Host ของเครื่องนี้ (กัน DNS rebinding) · หน้าเว็บมี Content-Security-Policy
- **เปลี่ยน `ingest.apiKey`** เป็นสตริงสุ่มยาวๆ ก่อนใช้งานจริง
- ปิด `simulation.allowSpoofedIpFromLoopback` บน production
- payload ของผู้โจมตีถูก escape ทุกจุดในแดชบอร์ด ส่วนรหัสผ่าน/โทเคนใน body ถูกปิดบังก่อนบันทึก
- ไฟล์ CSV ที่ส่งออกป้องกัน formula injection ตอนเปิดใน Excel

## โครงสร้างโค้ด

| ไฟล์ | หน้าที่ |
|---|---|
| `src/sensor.js` | reverse proxy ที่ตรวจทุกคำขอ |
| `src/detector.js` | กฎตรวจจับ (เพิ่มกฎใหม่ได้ที่อาร์เรย์ `RULES`) |
| `src/behavior.js` | ตรวจพฤติกรรมตามเวลา: flood, brute force, 404 |
| `src/honeypot.js` | กับดักและคีย์ล่อ |
| `src/pipeline.js` | บันทึก → แจ้งเตือน → คะแนนความเสี่ยง → บล็อกอัตโนมัติ |
| `src/defense.js` | คลังความรู้วิธีป้องกัน (ภาษาไทย) |
| `src/alerts.js` | ส่งแจ้งเตือน Office 365 (Graph)/Discord/Telegram/LINE/webhook + ตั้งค่าจากแดชบอร์ด |
| `src/mitre.js` | จับคู่เหตุการณ์กับ MITRE ATT&CK (และ ATLAS สำหรับ prompt injection) |
| `src/hostwatch.js` | เหตุการณ์ไฟล์/Event Log จาก agent + เชื่อมกับการโจมตีเว็บ (correlation) |
| `src/kev.js` | รายการ CISA KEV (CVE ที่ถูกโจมตีจริง) |
| `src/vulnfeed.js` | ข่าวช่องโหว่ใหม่: NVD + CISA KEV + GitHub Advisories + RSS |
| `src/sigfeed.js` | ดึงลายเซ็นตรวจจับของ CVE ใหม่จาก nuclei-templates มาอัปเดต `detector.js` |
| `src/exploit.js` | ⚡ ยิงทดสอบช่องโหว่ active (nuclei) บน staging/UAT — allowlist + ยืนยันสิทธิ์ + log |
| `src/logwatch.js` | อ่าน access log แบบเรียลไทม์ |
| `src/dashboard.js` | API + สตรีมสด (SSE) + ingest + ตรวจสิทธิ์ตามบทบาท |
| `src/auth.js` | โหมด server: ผู้ใช้, บทบาท (RBAC), session, 2FA, จำกัดการเดารหัส, audit log |
| `src/totp.js`, `src/qr.js` | รหัส 2FA (RFC 6238) และ QR code — ทำในเครื่อง ไม่ใช้บริการภายนอก |
| `src/agents.js` | ทะเบียน agent + แจ้งเตือนเมื่อเงียบ / ถูกถอน / กลับมา |
| `src/backup.js`, `scripts/restore.mjs` | สำรองและกู้คืนข้อมูล |
| `src/runtime-check.js` | ไม่ให้เปิดบน Node.js ที่มีช่องโหว่ CVE-2026-143945 |
| `src/inventory.js` | เทียบรุ่นซอฟต์แวร์บน server ลูกค้ากับช่องโหว่ที่แก้แล้ว + แจ้งเตือน |
| `src/patchinfo.js` | ดาวน์โหลดรายการช่องโหว่/แพตช์ของ Node.js, .NET และ Windows |
| `src/whatsnew.js` | หน้าต่าง "มีอะไรใหม่" หลังอัปเดต (แก้ `NOTES` ทุกครั้งที่ออกรุ่น) |
| `src/apikeys.js` | API key แยกต่อลูกค้า (เก็บแค่ hash) + key กลาง |
| `src/tls.js` | HTTPS (PEM / PFX, TLS 1.2 ขึ้นไป) ของแดชบอร์ดและ collector |
| `src/server.js` | เริ่มทุกส่วน (ใช้ร่วมกันระหว่าง `npm start` และแอป desktop) |
| `public/` | หน้าแดชบอร์ด |
| `desktop/main.js` | แอป desktop: หน้าต่าง, system tray, แจ้งเตือน Windows, ทางลัด |
| `scripts/make-icon.mjs` | สร้างไอคอนแอป (ไม่ใช้ library ภายนอก) |
| `scripts/simulate.js` | ตัวจำลองการโจมตีสำหรับทดสอบบนเครื่องตัวเอง |
| `scripts/user.js` | จัดการผู้ใช้ของโหมด server จาก command line (`npm run user`) |
| `scripts/setup-server.mjs` | ตั้งค่าโหมด server ใน config.json + ตรวจใบรับรอง (`npm run setup:server`) |
| `scripts/pack-web.mjs` | สร้าง `dist/Sentinel-Web-<เวอร์ชัน>.zip` (`npm run pack:web`) — ใส่เฉพาะไฟล์ใน git |
| `agent/launcher/SentinelAgent.cs` | ตัว `.exe` ของ agent: ฝังสคริปต์ไว้ข้างใน, อ่านค่าตั้งที่แดชบอร์ดต่อท้ายไฟล์, ดับเบิลคลิก = ทดสอบแล้วติดตั้ง (`npm run build:agent` ใช้ csc.exe ที่มีในตัว Windows) |
| `server/install-server.ps1` | ตัวติดตั้งเวอร์ชัน Web บน Windows Server (firewall, Task Scheduler, จำกัดสิทธิ์ไฟล์) |
| `test/` | ชุดทดสอบอัตโนมัติ (`npm test`) — ดู [test/README.md](test/README.md) |

## สิ่งที่ยังไม่รองรับ / ไอเดียต่อยอด

- WebSocket upgrade ผ่าน proxy
- ให้ AI สรุปเหตุการณ์ประจำวันเป็นภาษาไทย
- GeoIP (แสดงประเทศต้นทาง) และแผนที่
- กฎแบบ anomaly ที่เรียนรู้จากทราฟฟิกปกติ
