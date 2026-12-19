<#
  ติดตั้ง Sentinel เวอร์ชัน Web บน server กลางของบริษัท (Windows Server / Windows 10+)
  ให้ทีม IT/Dev หลายคนเข้าดูผ่านเบราว์เซอร์ และให้ agent บน server ลูกค้าส่งข้อมูลมาที่นี่

  ต้องมี: Node.js 22.13 ขึ้นไป ยกเว้น 26.0.0-26.15.0 (https://nodejs.org — เลือกรุ่น LTS ล่าสุด) และใบรับรอง HTTPS ของชื่อโดเมน server นี้

  รันใน PowerShell แบบ Administrator จากโฟลเดอร์ที่แตก zip ไว้ (แนะนำ C:\Sentinel):
    # ใบรับรอง .pfx (export จาก IIS / Windows ได้)
    powershell -ExecutionPolicy Bypass -File .\server\install-server.ps1 -PfxFile C:\certs\sentinel.pfx -PublicUrl https://sentinel.example.com:9100
    # ใบรับรอง PEM (เช่น Let's Encrypt)
    powershell -ExecutionPolicy Bypass -File .\server\install-server.ps1 -CertFile C:\certs\fullchain.pem -KeyFile C:\certs\privkey.pem
    # มี IIS/Nginx ทำ HTTPS อยู่ข้างหน้าแล้ว
    powershell -ExecutionPolicy Bypass -File .\server\install-server.ps1 -BehindProxy

  ถอนการติดตั้ง (ไม่ลบข้อมูลและ config):  .\server\install-server.ps1 -Uninstall
#>
[CmdletBinding()]
param(
  [string]$PfxFile,
  [string]$CertFile,
  [string]$KeyFile,
  [switch]$BehindProxy,
  # URL ที่ agent บน server ลูกค้าใช้ส่งข้อมูลมา เช่น https://sentinel.example.com:9100 (ใช้ฝังในไฟล์ agent ที่ดาวน์โหลดจากแดชบอร์ด)
  [string]$PublicUrl,
  [int]$Port = 9000,
  [int]$CollectorPort = 9100,
  [switch]$NoFirewall,
  [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
$TaskName = 'Sentinel Server'
$Root = Split-Path -Parent $PSScriptRoot

function Fail($msg) { Write-Host $msg -ForegroundColor Red; exit 1 }

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Fail 'Please run PowerShell as Administrator.' }
if (-not (Test-Path (Join-Path $Root 'src\index.js'))) { Fail "Sentinel files not found in $Root - run this script from the extracted Sentinel-Web folder." }

if ($Uninstall) {
  if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Host "Removed scheduled task '$TaskName'." -ForegroundColor Green
  } else { Write-Host "Scheduled task '$TaskName' is not installed." }
  Get-NetFirewallRule -DisplayName 'Sentinel *' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  Write-Host "Config and data were kept in $Root (config.json, data\). Delete the folder to remove everything."
  exit 0
}

# ---- Node.js ----
$nodeCmd = Get-Command node -ErrorAction SilentlyContinue
if (-not $nodeCmd) { Fail 'Node.js not found. Install Node.js 22.13+ (LTS) from https://nodejs.org then open a NEW PowerShell window and run this again.' }
$Node = $nodeCmd.Source
$nodeRaw = (& $Node -v).TrimStart('v')
if ($nodeRaw -like '*-*') { Fail "Node.js $nodeRaw is a preview build. Install the LTS version from https://nodejs.org and run this again." }
$nodeVer = [version]$nodeRaw
if ($nodeVer -lt [version]'22.13.0') { Fail "Node.js $nodeVer is too old - Sentinel needs 22.13 or newer (LTS from https://nodejs.org)." }
# CVE-2026-143945: JSON.parse ของ Node.js 26.0.0-26.15.0 ถูกเจาะได้โดยไม่ต้อง login
if ($nodeVer -ge [version]'26.0.0' -and $nodeVer -lt [version]'26.15.1') { Fail "Node.js $nodeVer has a critical security hole (CVE-2026-143945). Install Node.js 26.15.1 or newer (LTS) from https://nodejs.org then run this again. Your data is not affected." }
Write-Host "Node.js $nodeVer : $Node"

# ---- config (ตรวจใบรับรองให้ด้วย) ----
$setupArgs = @('--disable-warning=ExperimentalWarning', (Join-Path $Root 'scripts\setup-server.mjs'), '--port', "$Port", '--collector-port', "$CollectorPort")
if ($BehindProxy) { $setupArgs += '--behind-proxy' }
elseif ($PfxFile) {
  $setupArgs += @('--pfx', $PfxFile)
  $sec = Read-Host 'Password of the .pfx file (leave empty if none)' -AsSecureString
  $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
  if ($plain) { $setupArgs += @('--pfx-pass', $plain) }
}
elseif ($CertFile -and $KeyFile) { $setupArgs += @('--cert', $CertFile, '--key', $KeyFile) }
else { Fail 'HTTPS is required for the Web version: give -PfxFile, or -CertFile and -KeyFile, or -BehindProxy if IIS/Nginx already provides HTTPS.' }
if ($PublicUrl) { $setupArgs += @('--public-url', $PublicUrl) }

Push-Location $Root
try {
  & $Node @setupArgs
  if ($LASTEXITCODE -ne 0) { Fail 'Setup failed - see the message above.' }
} finally { Pop-Location; $plain = $null }

# ---- จำกัดสิทธิ์ไฟล์ลับ: config.json (รหัสใบรับรอง, token แจ้งเตือน) และ data\ (ฐานข้อมูล) ----
$dataDir = Join-Path $Root 'data'
New-Item -ItemType Directory -Force -Path $dataDir | Out-Null
# ตั้งที่โฟลเดอร์อย่างเดียวแล้วให้ไฟล์ข้างในรับสิทธิ์ต่อ — ห้ามใช้ /T กับ (OI)(CI) (ไฟล์จะเหลือ ACL ว่าง เปิดฐานข้อมูลไม่ได้)
& icacls $dataDir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' /Q | Out-Null
if (Get-ChildItem $dataDir -Force -ErrorAction SilentlyContinue) { & icacls (Join-Path $dataDir '*') /reset /T /C /Q | Out-Null }
# โค้ดรันเป็น SYSTEM แต่โฟลเดอร์ใต้ C:\ ให้ผู้ใช้ทุกคนบนเครื่องแก้ไฟล์ได้ -> เหลือเฉพาะ Administrators + SYSTEM
if (Test-Path (Join-Path $Root '.git')) { Write-Host "Note: $Root is a git checkout - folder permissions were left unchanged. Any user who can edit it can run code as SYSTEM." -ForegroundColor Yellow }
elseif ($Root -ne [IO.Path]::GetPathRoot($Root)) { & icacls $Root /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' /Q | Out-Null }
& icacls (Join-Path $Root 'config.json') /inheritance:r /grant:r '*S-1-5-32-544:F' '*S-1-5-18:F' /Q | Out-Null

# ---- Firewall ----
if (-not $NoFirewall) {
  Get-NetFirewallRule -DisplayName 'Sentinel *' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  if (-not $BehindProxy) {
    New-NetFirewallRule -DisplayName 'Sentinel dashboard' -Direction Inbound -Protocol TCP -LocalPort $Port -Action Allow | Out-Null
  }
  New-NetFirewallRule -DisplayName 'Sentinel collector (agents)' -Direction Inbound -Protocol TCP -LocalPort $CollectorPort -Action Allow | Out-Null
  Write-Host "Firewall: opened TCP $(if (-not $BehindProxy) { "$Port, " })$CollectorPort"
}

# ---- รันเป็นงานเบื้องหลังตอนเปิดเครื่อง (SYSTEM) — รีสตาร์ตเองถ้าหลุด ----
if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
  Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
}
$log = Join-Path $dataDir 'sentinel.log'
# RestartCount ของ Task Scheduler ช่วยแค่ตอนเริ่มไม่ขึ้น ไม่ช่วยตอนโปรแกรมตายระหว่างทำงาน -> run-server.cmd เปิดให้ใหม่เอง
$cmdLine = "/c `"`"$(Join-Path $PSScriptRoot 'run-server.cmd')`" `"$Node`"`""
$action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument $cmdLine -WorkingDirectory $Root
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'Sentinel web attack monitoring - Web version (server mode)' | Out-Null
Start-ScheduledTask -TaskName $TaskName
Write-Host "Started scheduled task '$TaskName' (runs at startup as SYSTEM). Log: $log" -ForegroundColor Green

# ---- รหัส admin ครั้งแรก ----
$pwFile = Join-Path $Root 'initial-admin-password.txt'
for ($i = 0; $i -lt 30 -and -not (Test-Path $pwFile); $i++) { Start-Sleep -Seconds 1 }
$scheme = if ($BehindProxy) { 'https://<your proxy domain>' } else { "https://$([Net.Dns]::GetHostName()):$Port" }
Write-Host ''
Write-Host "Open the dashboard: $scheme" -ForegroundColor Cyan
if (Test-Path $pwFile) {
  & icacls $pwFile /inheritance:r /grant:r '*S-1-5-32-544:F' '*S-1-5-18:F' /Q | Out-Null
  Write-Host 'First login (you must change this password right away):' -ForegroundColor Yellow
  Get-Content $pwFile -Encoding UTF8 | Where-Object { $_ -match '^(username|password):' } | ForEach-Object { Write-Host "  $_" }
  Write-Host "  (also saved in $pwFile - deleted automatically after the password is changed)"
} elseif (Select-String -Path $log -Pattern 'EADDRINUSE|Error' -Quiet -ErrorAction SilentlyContinue) {
  Write-Host "Sentinel did not start correctly - see $log" -ForegroundColor Red
} else {
  Write-Host 'Users already exist - log in with your existing account. Forgot the admin password?  npm run user -- reset admin'
}
