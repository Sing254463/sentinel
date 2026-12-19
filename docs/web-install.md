# คู่มือ Sentinel เวอร์ชัน Web — ติดตั้งและใช้งาน

เวอร์ชัน Web ติดตั้งบน **server กลาง 1 เครื่อง** ของบริษัท แล้วทุกคนในทีมเปิดดูผ่านเบราว์เซอร์ ส่วน server ของลูกค้าติดตั้งแค่ **agent** ตัวเล็ก ๆ ที่ส่งข้อมูลกลับมา

```
 server ลูกค้า A  ─ agent ─┐
 server ลูกค้า B  ─ agent ─┼─► HTTPS :9100 ─► [ server กลาง: Sentinel Web ] ─► HTTPS :9000 ◄─ ทีม IT / Dev
 server ลูกค้า C  ─ agent ─┘                                                              (เบราว์เซอร์ + login)
```

ในคู่มือนี้ใช้ชื่อตัวอย่าง `sentinel.example.com` และรุ่น `0.5.2` ให้เปลี่ยนเป็นของคุณ

- [1. เตรียมก่อนติดตั้ง](#1-เตรียมก่อนติดตั้ง)
- [2. ติดตั้งบน server กลาง](#2-ติดตั้งบน-server-กลาง)
- [3. เข้าใช้งานครั้งแรก](#3-เข้าใช้งานครั้งแรก)
- [4. เพิ่ม server ลูกค้า](#4-เพิ่ม-server-ลูกค้า)
- [5. ใช้งานประจำวัน](#5-ใช้งานประจำวัน)
- [6. อัปเดตเป็นรุ่นใหม่](#6-อัปเดตเป็นรุ่นใหม่)
- [7. สำรองข้อมูล / ถอนการติดตั้ง](#7-สำรองข้อมูล--ถอนการติดตั้ง)
- [8. แก้ปัญหา](#8-แก้ปัญหา)

---

## 1. เตรียมก่อนติดตั้ง

| ต้องมี | รายละเอียด |
|---|---|
| server กลาง | Windows Server หรือ Windows 10 ขึ้นไป เปิดตลอดเวลา |
| Node.js 22.13 ขึ้นไป | ดาวน์โหลดรุ่น LTS จาก [nodejs.org](https://nodejs.org) ติดตั้งแบบกด Next ไปเรื่อย ๆ · เช็กด้วย `node -v` |
| ชื่อโดเมน | ชี้มาที่ IP ของ server กลาง เช่น `sentinel.example.com` |
| ใบรับรอง HTTPS | ของโดเมนนั้น ออกโดย CA ที่เครื่องลูกค้าเชื่อถือ (เช่น Let's Encrypt) เป็นไฟล์ `.pfx` หรือ `.pem` |
| เปิดพอร์ตที่ firewall ของเครือข่าย / cloud | **9000** = แดชบอร์ด (ควรเปิดเฉพาะ IP ของบริษัท) · **9100** = รับข้อมูลจาก agent (เปิดให้ IP ของ server ลูกค้า) |

Windows Firewall บน server กลาง ตัวติดตั้งเปิดให้เอง

## 2. ติดตั้งบน server กลาง

**2.1** ดาวน์โหลด `Sentinel-Web-0.5.2.zip` จากหน้า [Releases](https://github.com/Sing254463/sentinel/releases)

**2.2** เปิด **PowerShell แบบ Run as administrator** แล้วแตก zip ไปไว้ที่ `C:\Sentinel` (ใช้ชื่อโฟลเดอร์ที่ไม่มีเลขรุ่น จะอัปเดตง่าย):

```powershell
Expand-Archive "$env:USERPROFILE\Downloads\Sentinel-Web-0.5.2.zip" C:\
Rename-Item C:\Sentinel-Web-0.5.2 Sentinel
cd C:\Sentinel
```

**2.3** รันตัวติดตั้ง เลือก **แบบเดียว** ตามใบรับรองที่มี:

```powershell
# แบบ ก: ไฟล์ .pfx (จะถามรหัสผ่านของไฟล์ ถ้าไม่มีรหัสกด Enter)
powershell -ExecutionPolicy Bypass -File .\server\install-server.ps1 -PfxFile C:\certs\sentinel.pfx -PublicUrl https://sentinel.example.com:9100

# แบบ ข: ไฟล์ .pem (เช่น Let's Encrypt)
powershell -ExecutionPolicy Bypass -File .\server\install-server.ps1 -CertFile C:\certs\fullchain.pem -KeyFile C:\certs\privkey.pem -PublicUrl https://sentinel.example.com:9100

# แบบ ค: มี IIS / Nginx ทำ HTTPS อยู่ข้างหน้าแล้ว (ต้องให้ proxy ทำ HTTPS ให้ทั้งพอร์ตแดชบอร์ดและพอร์ตรับข้อมูล agent)
powershell -ExecutionPolicy Bypass -File .\server\install-server.ps1 -BehindProxy -PublicUrl https://sentinel.example.com:9100
```

| ตัวเลือก | ความหมาย |
|---|---|
| `-PublicUrl` | ที่อยู่ที่ agent บน server ลูกค้าใช้ส่งข้อมูลกลับมา ถูกฝังในไฟล์ agent ที่ดาวน์โหลดจากแดชบอร์ด **ต้องเป็นชื่อที่ server ลูกค้าเข้าถึงได้จริง** |
| `-Port` / `-CollectorPort` | เปลี่ยนพอร์ตแดชบอร์ด (9000) / พอร์ตรับข้อมูล (9100) |
| `-NoFirewall` | ไม่ต้องแก้ Windows Firewall |

**2.4** เมื่อเสร็จ หน้าจอจะแสดงรหัส admin ครั้งแรก ให้จดไว้:

```
Open the dashboard: https://SERVER01:9000
First login (you must change this password right away):
  username: admin
  password: ................
```

ตั้งแต่นี้ไป Sentinel ทำงานเบื้องหลัง และ**เริ่มเองทุกครั้งที่ server เปิดเครื่อง** (Task Scheduler ชื่อ `Sentinel Server`)

## 3. เข้าใช้งานครั้งแรก

1. เปิดเบราว์เซอร์ไปที่ `https://sentinel.example.com:9000` (ใช้ชื่อที่ตรงกับใบรับรอง)
2. login ด้วย `admin` และรหัสที่จดไว้ → ระบบบังคับตั้งรหัสใหม่ (อย่างน้อย 10 ตัว ห้ามมีชื่อผู้ใช้อยู่ในรหัส)
3. **เพิ่มคนในทีม:** การ์ด **"ผู้ใช้และสิทธิ์"** → ใส่ชื่อผู้ใช้ → เลือกบทบาท → **เพิ่มผู้ใช้** → ส่งรหัสชั่วคราวให้เจ้าของบัญชี (แสดงครั้งเดียว)

   | บทบาท | เหมาะกับ | ทำอะไรได้ |
   |---|---|---|
   | Admin | หัวหน้าทีม / ผู้ดูแลระบบ | ทุกอย่าง |
   | IT | ทีม IT | ดูทุกอย่าง, บล็อก/ปลดบล็อก IP, จัดการ agent และ key ลูกค้า, ตรวจความปลอดภัยเว็บ |
   | Dev | ทีมพัฒนา | ดูเหตุการณ์, ตรวจความปลอดภัยเว็บ, ยิงทดสอบช่องโหว่ในเป้าที่อนุญาต |
   | Viewer | คนที่ดูอย่างเดียว | ดูอย่างเดียว |

4. **ตั้งการแจ้งเตือน:** การ์ด **"ตั้งค่าการแจ้งเตือน"** → เลือก Office 365 / Discord / Telegram / LINE / Webhook → กด **บันทึกและทดสอบ** ([ค่าที่ต้องใส่ของแต่ละช่องทาง](../README.md#ตั้งค่าการแจ้งเตือน))

## 4. เพิ่ม server ลูกค้า

> แจ้งลูกค้าและขออนุญาตก่อนติดตั้ง agent ทุกครั้ง log ของเว็บมี IP และข้อมูลของผู้ใช้งาน ซึ่งเป็นข้อมูลส่วนบุคคลตาม PDPA

**บนแดชบอร์ด** (Admin หรือ IT)
1. การ์ด **"เชื่อมต่อ Server (Agent)"** → หัวข้อ **API key ของลูกค้า** → ใส่ชื่อลูกค้า → **สร้าง key**
2. กด **⬇ ดาวน์โหลด agent ที่ตั้งค่าแล้ว** ทันที (key แสดงครั้งเดียว) → ได้ไฟล์ เช่น `sentinel-agent-acme.exe`

**บน server ลูกค้า** (ต้องมี IIS)

3. คัดลอกไฟล์ไปวาง แล้ว**ดับเบิลคลิก** → กด **Yes** เมื่อ Windows ถามสิทธิ์
   - ขึ้น "Windows protected your PC" → กด **Run anyway** (ถ้าไม่เห็นปุ่ม กด **More info** ก่อน)
   - มีหลายเว็บใน IIS → พิมพ์ชื่อเว็บที่จะเฝ้าตามรายชื่อที่แสดง · agent 1 เครื่องเฝ้าได้ 1 เว็บ
4. ขึ้นกล่อง **"ติดตั้ง Sentinel Agent เรียบร้อยแล้ว"** → กด OK → **ลบไฟล์ .exe ทิ้ง** (มี API key อยู่ข้างใน)

**กลับมาที่แดชบอร์ด**

5. ตาราง **"Server ที่เชื่อมต่อแล้ว"** ต้องขึ้นชื่อลูกค้าและ **● ออนไลน์**

ลูกค้ารายใหม่ให้สร้าง key ใหม่ทุกครั้ง ถ้า key หลุดจะได้ปิดเฉพาะรายนั้น ลูกค้ารายอื่นไม่กระทบ

## 5. ใช้งานประจำวัน

| อยากทำ | ไปที่ |
|---|---|
| ดูว่าใครโจมตีอะไร | **ประวัติการโจมตี** → คลิกแถวเพื่อดูรายละเอียดและวิธีป้องกัน · ค้นหา/กรองได้ · **ส่งออก CSV** ได้ |
| ดูภาพรวม | **ไทม์ไลน์การโจมตี**, **ประเภทการโจมตี**, **IP ที่อันตรายที่สุด** |
| รู้ว่าควรแก้อะไรก่อน | **ควรป้องกันอะไรก่อน** |
| ตรวจเว็บของเราเอง | **ตรวจความปลอดภัยเว็บ** → ใส่ URL → **ตรวจ** |
| ดูข่าวช่องโหว่ | **ข่าวช่องโหว่ใหม่** |
| ดูว่าใครในทีมทำอะไร | **บันทึกการใช้งาน (audit log)** (เฉพาะ Admin) |
| เช็กว่า agent ยังทำงาน | **เชื่อมต่อ Server (Agent)** → สถานะ ออนไลน์ / ขาดการติดต่อ |

**ควรรู้:** agent **อ่าน log แล้วแจ้งเตือนเท่านั้น ไม่ได้บล็อกการโจมตีบน server ลูกค้า** การบล็อก IP ในแดชบอร์ดมีผลเฉพาะเว็บที่วางไว้หลังตัวดักจับของ Sentinel ([ดูวิธีวางคั่นหน้าเว็บ](../README.md#ใช้กับแอปจริง)) ถ้าเจอ IP ที่โจมตี server ลูกค้า ให้บล็อกที่ firewall ของ server นั้น

เหตุการณ์ที่ควรดูทันที: ระดับ **วิกฤต**, ไฟล์ web shell ถูกสร้างในโฟลเดอร์เว็บ, `web.config` ถูกแก้ และเหตุการณ์ที่เชื่อมการโจมตีกับไฟล์ใหม่

## 6. อัปเดตเป็นรุ่นใหม่

ผู้ใช้, key ลูกค้า, ประวัติ และการตั้งค่า **ไม่หาย** (`config.json` และ `data\` ไม่อยู่ใน zip)

ใน PowerShell แบบ Administrator — แก้ `$app` ให้ตรงกับโฟลเดอร์ที่ติดตั้งอยู่ (เช่น รุ่นก่อนอาจอยู่ที่ `C:\Sentinel\Sentinel-Web-0.5.1`):

```powershell
$app = 'C:\Sentinel'
Stop-ScheduledTask 'Sentinel Server'
Expand-Archive "$env:USERPROFILE\Downloads\Sentinel-Web-0.5.2.zip" C:\sentinel-new
robocopy C:\sentinel-new\Sentinel-Web-0.5.2 $app /E
cd $app
```

แล้ว**รันคำสั่งติดตั้งเดิมในข้อ 2.3 ซ้ำอีกครั้ง** (ตัวเลือกเดิมทุกตัว) Sentinel จะเปิดขึ้นมาเป็นรุ่นใหม่ · เสร็จแล้วลบ `C:\sentinel-new` ได้

**agent บน server ลูกค้าไม่อัปเดตเอง** ดูเลขรุ่นได้ในตาราง "Server ที่เชื่อมต่อแล้ว"
- agent รุ่น **1.0–1.4 ต้องเปลี่ยนเป็น 1.5.0** เพราะรุ่นเก่ามีบั๊กที่ทำให้ไม่ทำงานหลังติดตั้ง
- วิธี: สร้าง key ใหม่ให้ลูกค้ารายนั้น → ดาวน์โหลด agent → ดับเบิลคลิกติดตั้งทับ (ไม่ต้องถอนของเก่า) → ลบ key เก่า

## 7. สำรองข้อมูล / ถอนการติดตั้ง

**สำรองข้อมูล** — หยุดก่อนแล้วคัดลอก (ในไฟล์มีข้อมูลลับ เก็บในที่ปลอดภัย):

```powershell
Stop-ScheduledTask 'Sentinel Server'
robocopy C:\Sentinel\data D:\backup\sentinel\data /E
Copy-Item C:\Sentinel\config.json D:\backup\sentinel\
Start-ScheduledTask 'Sentinel Server'
```

**ถอนการติดตั้ง** — หยุดและเอาออกจากการเริ่มอัตโนมัติ แต่เก็บข้อมูลไว้ ถ้าไม่ใช้แล้วค่อยลบโฟลเดอร์ `C:\Sentinel`:

```powershell
cd C:\Sentinel
powershell -ExecutionPolicy Bypass -File .\server\install-server.ps1 -Uninstall
```

**ถอน agent** บน server ลูกค้า — รันไฟล์ agent ใน PowerShell แบบ Administrator: `.\sentinel-agent-acme.exe -Uninstall`

## 8. แก้ปัญหา

| อาการ | วิธีแก้ |
|---|---|
| เปิดแดชบอร์ดไม่ได้ | ดู log ที่ `C:\Sentinel\data\sentinel.log` · เช็กว่าเปิดพอร์ต 9000 ที่ firewall ของเครือข่าย/cloud แล้ว |
| เบราว์เซอร์เตือนใบรับรอง | เปิดด้วยชื่อโดเมนที่ตรงกับใบรับรอง ไม่ใช่ IP หรือชื่อเครื่อง |
| ติดตั้งแล้วขึ้น `Node.js not found` | ติดตั้ง Node.js แล้ว**เปิดหน้าต่าง PowerShell ใหม่** |
| ลืมรหัส admin | ใน PowerShell แบบ Administrator: `cd C:\Sentinel` แล้ว `npm run user -- reset admin` |
| ใบรับรองหมดอายุ / เปลี่ยนใหม่ | รันคำสั่งติดตั้งในข้อ 2.3 ซ้ำด้วยไฟล์ใหม่ |
| agent ขึ้น "เชื่อมต่อ Sentinel ไม่ได้" | บน server ลูกค้าลอง `Test-NetConnection sentinel.example.com -Port 9100` ถ้า `TcpTestSucceeded` เป็น False แปลว่า firewall ยังไม่เปิด |
| agent ขึ้น "ขาดการติดต่อ" | ดู log ที่ `C:\ProgramData\SentinelAgent\sentinel-agent.log` บน server ลูกค้า · ถ้าเป็นรุ่น 1.0–1.4 ให้ติดตั้งทับด้วย 1.5.0 |
| Windows บล็อก agent (Smart App Control / App Control) | exe ยังไม่ได้เซ็นใบรับรอง ใช้สคริปต์แทน: `https://sentinel.example.com:9000/agent/sentinel-agent.ps1` ([วิธีรัน](../README.md#เฝ้า-server-โดยไม่ต้องติดตั้ง-sentinel-บน-server-agent--แนะนำ)) |
| ย้ายโดเมน / ใส่ `-PublicUrl` ผิด | รันคำสั่งติดตั้งซ้ำด้วยค่าใหม่ แล้วดาวน์โหลด agent ใหม่ไปติดตั้งทับที่ server ลูกค้า |
