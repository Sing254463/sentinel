<#
.SYNOPSIS
  Sentinel Agent - อ่าน log ของ IIS บน server แล้วส่งกลับไปให้ Sentinel บนเครื่องผู้ดูแล
  (agent ไม่ตรวจจับเอง ไม่แก้ไขอะไรบน server - อ่าน log อย่างเดียว แล้วส่งบรรทัดใหม่ออกไป)

.DESCRIPTION
  เชื่อมต่อผ่านอินเทอร์เน็ต: ใช้ -Collector https://... เสมอ (agent เปิด TLS 1.2 ให้เอง)
  ใบรับรองของ Sentinel ต้องเป็นที่เชื่อถือของ server นี้ (CA สาธารณะ / CA ของบริษัท / import เข้า Trusted Root)

  ง่ายที่สุด: ดาวน์โหลด "agent ที่ตั้งค่าแล้ว" จากแดชบอร์ด (ฝังที่อยู่ Sentinel + API key ของลูกค้าไว้ในไฟล์) แล้วรันแค่
    powershell -ExecutionPolicy Bypass -File .\sentinel-agent-<ลูกค้า>.ps1 -Install

  ใช้ไฟล์เปล่า (เช่น เก็บไว้ใน repo) — ทดสอบการเชื่อมต่อ:
    powershell -ExecutionPolicy Bypass -File .\sentinel-agent.ps1 -Collector http://<IP เครื่องคุณ>:9100 -ApiKey <KEY> -Test

  รันดูหน้าจอ (กด Ctrl+C เพื่อหยุด):
    powershell -ExecutionPolicy Bypass -File .\sentinel-agent.ps1 -Collector http://<IP>:9100 -ApiKey <KEY>

  ติดตั้งให้รันเองตอนเปิดเครื่อง (ต้องเปิด PowerShell แบบ Administrator):
    powershell -ExecutionPolicy Bypass -File .\sentinel-agent.ps1 -Collector http://<IP>:9100 -ApiKey <KEY> -Install

  ถอนการติดตั้ง:
    powershell -ExecutionPolicy Bypass -File .\sentinel-agent.ps1 -Uninstall

  ถ้า server มีหลายเว็บใน IIS ให้ระบุ -Site "<ชื่อเว็บใน IIS>" หรือ -LogDir "C:\inetpub\logs\LogFiles\W3SVC2"

  เฝ้าไฟล์บนเว็บ (FIM): หาโฟลเดอร์เว็บจาก IIS ให้เอง หรือระบุ -WebRoot "D:\sites\myweb" (หลายโฟลเดอร์คั่นด้วย ,)
    แจ้งเมื่อมีไฟล์สคริปต์ใหม่/ถูกแก้ (.aspx .ashx .asmx .php ...) หรือ web.config / DLL ใน bin ถูกแก้ — จับ web shell
    deploy ที่เปลี่ยนไฟล์พร้อมกันจำนวนมากจะรวมเป็นรายการเดียว · ปิดได้ด้วย -NoFim
  Windows Event Log: ล็อกอินผิด, สร้าง user, เพิ่ม admin, service/task ใหม่, ล้าง log, PowerShell น่าสงสัย, Defender
    ส่งเฉพาะ event สำคัญ ไม่ส่งทั้ง log · ปิดได้ด้วย -NoEventLog
  รุ่นซอฟต์แวร์: Windows, .NET, Node.js ที่อยู่บนเครื่อง (อ่านเลขรุ่นอย่างเดียว ชั่วโมงละครั้ง) เพื่อเตือนเมื่อมีช่องโหว่ร้ายแรง
    ส่งเลขรุ่น, ตำแหน่งไฟล์ node.exe และเลข KB ที่ติดตั้ง · ปิดได้ด้วย -NoInventory
  สัญญาณเรียกค่าไถ่ (ransomware): สำเนาสำรองของ Windows (shadow copy) หายไป, ไฟล์ในโฟลเดอร์เว็บถูกเข้ารหัสจำนวนมาก,
    มีไฟล์เรียกค่าไถ่ในโฟลเดอร์เว็บหรือที่รากของไดรฟ์ · ดูอย่างเดียว ไม่วางไฟล์ล่อและไม่หยุดโปรแกรมใด
    ส่งเฉพาะชื่อไฟล์ที่น่าสงสัย ไม่ส่งเนื้อหา · ปิดได้ด้วย -NoRansom
  ตอน -Uninstall agent จะบอก Sentinel ว่าถูกถอน พร้อมชื่อบัญชี Windows ที่สั่ง

  วางไฟล์นี้ไว้ใน repo ของเว็บได้ (เช่น tools\sentinel-agent\) แต่ห้ามวางใน public\
  -Install จะคัดลอกตัวเองไปไว้ที่ C:\ProgramData\SentinelAgent\ แล้วเก็บ config/API key ไว้ที่นั่น
  (นอกโฟลเดอร์เว็บ, ไม่เข้า Git, การ deploy ทับโฟลเดอร์เว็บไม่กระทบ agent)
  อัปเดต agent: รัน -Install ซ้ำจากไฟล์เวอร์ชันใหม่ (ไม่ต้องใส่ -Collector/-ApiKey ซ้ำ ใช้ค่าเดิม)
#>
[CmdletBinding()]
param(
  [string]$Collector,
  [string]$ApiKey,
  [string]$LogDir,
  [string]$Site,
  [string]$Name,
  [string[]]$WebRoot,
  [switch]$NoFim,
  [switch]$NoEventLog,
  [switch]$NoInventory,
  [switch]$NoRansom,
  [int]$IntervalSec = 5,
  [switch]$FromStart,
  [switch]$Install,
  [switch]$Uninstall,
  [switch]$Test
)

$ErrorActionPreference = 'Stop'
$AgentVersion = '1.7.0'

# ---- ค่าที่ฝังมาจากแดชบอร์ด (ปุ่ม "ดาวน์โหลด agent ที่ตั้งค่าแล้ว") ----
# ไฟล์ที่มีค่าตรงนี้ = มี API key อยู่ข้างใน: ถือเป็นความลับ ห้ามใส่ใน Git / ห้ามส่งต่อ · ลบทิ้งได้หลัง -Install
# ไฟล์เปล่า (ค่าว่าง) ใส่ใน repo ได้ แล้วระบุ -Collector / -ApiKey ตอนติดตั้ง
$EmbeddedCollector = ''
$EmbeddedApiKey = ''
$EmbeddedFor = ''
# ---- จบส่วนที่ฝัง ----
# บังคับเปิด TLS 1.2 — PowerShell 5.1 บน Windows Server 2012/2016 ใช้ TLS 1.0 เป็นค่าเริ่มต้น จึงต่อ HTTPS ของ Sentinel (TLS 1.2+) ไม่ได้
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
$TaskName = 'SentinelAgent'
$ScriptPath = $MyInvocation.MyCommand.Path
# ที่เก็บ config / state / log ของ agent — อยู่นอกโฟลเดอร์เว็บเสมอ
$DataDir = if ($env:SENTINEL_AGENT_HOME) { $env:SENTINEL_AGENT_HOME } else { Join-Path $env:ProgramData 'SentinelAgent' }
$InstalledScript = Join-Path $DataDir 'sentinel-agent.ps1'
$ConfigFile = Join-Path $DataDir 'sentinel-agent.config.json'
$StateFile = Join-Path $DataDir 'sentinel-agent.state.json'
$FimFile = Join-Path $DataDir 'sentinel-agent.fim.json'
$RansomFile = Join-Path $DataDir 'sentinel-agent.ransom.json'
$AgentLog = Join-Path $DataDir 'sentinel-agent.log'
if (-not (Test-Path $DataDir)) { New-Item -ItemType Directory -Path $DataDir -Force | Out-Null }
$MaxBatchLines = 500
$MaxReadBytes = 2MB

# จำกัดสิทธิ์โฟลเดอร์ (มี API key) ให้เฉพาะ Administrators และ SYSTEM
# ตั้งที่โฟลเดอร์อย่างเดียว แล้วให้ไฟล์ข้างในรับสิทธิ์จากโฟลเดอร์ — ห้ามใช้ icacls /T กับ (OI)(CI):
# ไฟล์จะเหลือ ACL ว่าง ไม่มีใครอ่านได้ (บั๊กของ agent รุ่นก่อน 1.5.0 — เรียกตัวนี้ซ้ำเพื่อซ่อม)
function Set-DataDirAcl {
  & icacls $DataDir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' /Q 2>&1 | Out-Null
  if (Get-ChildItem $DataDir -Force -ErrorAction SilentlyContinue) { & icacls (Join-Path $DataDir '*') /reset /T /C /Q 2>&1 | Out-Null }
}

function Write-AgentLog([string]$Message, [string]$Level = 'INFO') {
  $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
  Write-Host $line
  try {
    if ((Test-Path $AgentLog) -and ((Get-Item $AgentLog).Length -gt 5MB)) { Remove-Item $AgentLog -Force }
    Add-Content -Path $AgentLog -Value $line -Encoding UTF8
  } catch { }
}

# ---------- uninstall ----------
# บอก Sentinel ว่าเครื่องนี้ถูกถอนแล้ว — ไม่งั้นคนที่ยึดเครื่องได้ถอน agent เงียบ ๆ กว่าจะรู้ก็ตอนขาดการติดต่อ
# ส่งไม่ได้ก็ถอนต่อ (Sentinel จะแจ้งว่า "เงียบ" แทน)
function Send-Goodbye($cfg) {
  if (-not $cfg -or -not $cfg.Collector -or -not $cfg.ApiKey) { return }
  try {
    $n = if ($cfg.Name) { [string]$cfg.Name } else { $env:COMPUTERNAME }
    $body = @{ agent = @{ name = $n; host = $env:COMPUTERNAME; version = $AgentVersion }; by = "$env:USERDOMAIN\$env:USERNAME" } | ConvertTo-Json -Compress
    $null = Invoke-RestMethod -Method Post -Uri (([string]$cfg.Collector).TrimEnd('/') + '/api/agent/bye') -Body ([Text.Encoding]::UTF8.GetBytes($body)) `
      -ContentType 'application/json; charset=utf-8' -Headers @{ 'x-api-key' = [string]$cfg.ApiKey } -TimeoutSec 10
    Write-Host 'Sentinel has been told that this agent was removed.'
  } catch { Write-Host "Could not tell Sentinel about the removal ($($_.Exception.Message)) - remove this server from the dashboard yourself." -ForegroundColor Yellow }
}

if ($Uninstall) {
  $oldCfg = $null
  try { $oldCfg = Get-Content $ConfigFile -Raw -ErrorAction Stop | ConvertFrom-Json } catch { }
  $t = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
  if ($t) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Host "Removed scheduled task '$TaskName'."
  } else {
    Write-Host "Scheduled task '$TaskName' not found."
  }
  Send-Goodbye $oldCfg
  if (Test-Path $DataDir) {
    try { Set-DataDirAcl } catch { }  # ไฟล์จากรุ่นเก่าอาจถูกล็อกจนลบไม่ได้
    Remove-Item -Path $DataDir -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path $DataDir) { Write-Host "Could not remove $DataDir completely - delete it manually." -ForegroundColor Yellow }
    else { Write-Host "Removed $DataDir (config, API key, state, log)." }
  }
  return
}

# ---------- settings (parameters override the saved config file) ----------
$saved = @{}
if (Test-Path $ConfigFile) {
  try { $null = [IO.File]::ReadAllBytes($ConfigFile) }
  catch [UnauthorizedAccessException] { try { Set-DataDirAcl } catch { } }  # ติดตั้งจากรุ่นเก่าที่ล็อกไฟล์จนอ่านไม่ได้ -> ซ่อม (ต้องเป็น Administrator)
  $obj = Get-Content $ConfigFile -Raw | ConvertFrom-Json
  foreach ($p in $obj.PSObject.Properties) { $saved[$p.Name] = $p.Value }
}
# ลำดับ: พารามิเตอร์ > ค่าที่ฝังในไฟล์ (ดาวน์โหลดใหม่ = เปลี่ยน key/ที่อยู่ได้) > config ที่ติดตั้งไว้
$FromEmbedded = $false
if (-not $Collector -and $EmbeddedCollector) { $Collector = $EmbeddedCollector; $FromEmbedded = $true }
if (-not $ApiKey -and $EmbeddedApiKey) { $ApiKey = $EmbeddedApiKey; $FromEmbedded = $true }
if (-not $Collector) { $Collector = $saved['Collector'] }
if (-not $ApiKey) { $ApiKey = $saved['ApiKey'] }
# ระบุ -Site มาเอง = เปลี่ยนเว็บ: ไม่ใช้โฟลเดอร์ log / โฟลเดอร์เว็บของเว็บเดิมที่จำไว้
$siteChanged = $PSBoundParameters.ContainsKey('Site')
if (-not $LogDir -and -not $siteChanged) { $LogDir = $saved['LogDir'] }
if (-not $Site) { $Site = $saved['Site'] }
if (-not $Name) { $Name = $saved['Name'] }
if (-not $Name) { $Name = $env:COMPUTERNAME }
if (-not $WebRoot -and $saved['WebRoot'] -and -not $siteChanged) { $WebRoot = @($saved['WebRoot']) }
if (-not $PSBoundParameters.ContainsKey('NoFim')) { $NoFim = [bool]$saved['NoFim'] }
if (-not $PSBoundParameters.ContainsKey('NoEventLog')) { $NoEventLog = [bool]$saved['NoEventLog'] }
if (-not $PSBoundParameters.ContainsKey('NoInventory')) { $NoInventory = [bool]$saved['NoInventory'] }
if (-not $PSBoundParameters.ContainsKey('NoRansom')) { $NoRansom = [bool]$saved['NoRansom'] }
# รับ -WebRoot "a,b" จาก command line ของ scheduled task ได้ด้วย
if ($WebRoot) { $WebRoot = @($WebRoot | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }

if (-not $Collector -or -not $ApiKey) {
  Write-Host 'Missing -Collector and/or -ApiKey. Download the pre-configured agent from the Sentinel dashboard ("Connect a server"), or copy the full command from there.' -ForegroundColor Yellow
  exit 1
}
$Collector = $Collector.TrimEnd('/')

# ส่งแบบ HTTP ไปนอกวง LAN = log และ API key ถูกดักอ่านระหว่างทางได้
function Test-InsecureCollector {
  if ($Collector -notmatch '^http://([^/:]+)') { return $false }
  $h = $Matches[1]
  return -not ($h -match '^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|localhost$)')
}
function Write-TransportWarning {
  if (Test-InsecureCollector) {
    Write-Host "WARNING: $Collector is plain HTTP over a public network - logs and the API key can be read in transit. Ask for the https:// address of Sentinel." -ForegroundColor Yellow
  }
}

# ---------- find the IIS log folder ----------
function Expand-LogPath([string]$p) { return [Environment]::ExpandEnvironmentVariables($p) }

function Resolve-IisLogDir {
  if ($LogDir) {
    if (-not (Test-Path $LogDir)) { throw "LogDir not found: $LogDir" }
    return (Resolve-Path $LogDir).Path
  }
  $sites = $null
  try {
    Import-Module WebAdministration -ErrorAction Stop
    $sites = @(Get-Website)
  } catch { }
  if ($sites -and $sites.Count -gt 0) {
    if ($Site) { $sites = @($sites | Where-Object { $_.Name -eq $Site }) }
    if ($sites.Count -eq 1) {
      $s = $sites[0]
      $dir = Join-Path (Expand-LogPath $s.logFile.directory) ("W3SVC{0}" -f $s.id)
      Write-AgentLog ("IIS site '{0}' (id {1}) -> {2}" -f $s.Name, $s.id, $dir)
      return $dir
    }
    if ($sites.Count -gt 1) {
      Write-Host 'This server has several IIS sites. Run again with -Site "<name>":' -ForegroundColor Yellow
      $sites | ForEach-Object { Write-Host ("  -Site ""{0}""   (id {1}, {2})" -f $_.Name, $_.id, ($_.bindings.Collection | ForEach-Object { $_.bindingInformation }) -join ' ') }
      exit 3  # sentinel-agent.exe ถามชื่อเว็บแล้วลองใหม่
    }
    Write-Host "IIS site '$Site' not found. Sites on this server:" -ForegroundColor Yellow
    @(Get-Website) | ForEach-Object { Write-Host ('  -Site "{0}"' -f $_.Name) }
    exit 3  # sentinel-agent.exe ถามชื่อใหม่
  }
  $root = Join-Path $env:SystemDrive 'inetpub\logs\LogFiles'
  $dirs = @(Get-ChildItem $root -Directory -Filter 'W3SVC*' -ErrorAction SilentlyContinue)
  if ($dirs.Count -eq 1) { return $dirs[0].FullName }
  if ($dirs.Count -gt 1) {
    Write-Host "Several log folders found. Run again with -LogDir:" -ForegroundColor Yellow
    $dirs | ForEach-Object { Write-Host ("  -LogDir ""{0}""" -f $_.FullName) }
    exit 4  # sentinel-agent.exe ถามโฟลเดอร์แล้วลองใหม่
  }
  throw "No IIS log folder found under $root. Use -LogDir."
}

# ---------- find the web folders (for FIM) ----------
# คืนค่า @(@{ Path = 'C:\inetpub\wwwroot'; Url = '/' }, ...) — รวม application ย่อยใน IIS ด้วย
function Resolve-WebRoots {
  if ($NoFim) { return @() }
  if ($WebRoot) {
    return @($WebRoot | Where-Object { Test-Path $_ } | ForEach-Object { @{ Path = (Resolve-Path $_).Path; Url = '/' } })
  }
  $roots = @()
  try {
    Import-Module WebAdministration -ErrorAction Stop
    $sites = @(Get-Website)
    if ($Site) { $sites = @($sites | Where-Object { $_.Name -eq $Site }) }
    if ($sites.Count -eq 1) {
      $s = $sites[0]
      $roots += @{ Path = (Expand-LogPath $s.physicalPath); Url = '/' }
      foreach ($app in @(Get-WebApplication -Site $s.Name -ErrorAction SilentlyContinue)) {
        $roots += @{ Path = (Expand-LogPath $app.PhysicalPath); Url = $app.path }
      }
    }
  } catch { }
  return @($roots | Where-Object { $_.Path -and (Test-Path $_.Path) })
}

# ---------- HTTP ----------
function Send-Json([string]$Path, $Body) {
  $json = $Body | ConvertTo-Json -Depth 5 -Compress
  $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
  return Invoke-RestMethod -Method Post -Uri ($Collector + $Path) -Body $bytes `
    -ContentType 'application/json; charset=utf-8' -Headers @{ 'x-api-key' = $ApiKey } -TimeoutSec 20
}

$AgentInfo = @{ name = $Name; host = $env:COMPUTERNAME; version = $AgentVersion }

# ---------- software versions (read-only) ----------
# อ่านเลขรุ่นจากข้อมูลในไฟล์ ไม่รันโปรแกรมที่เจอ — agent ทำงานเป็น SYSTEM ถ้ารัน node.exe ที่ใครวางไว้ก็ได้ = ยกสิทธิ์ให้เขา
function Get-ExeVersion([string]$path) {
  $i = [Diagnostics.FileVersionInfo]::GetVersionInfo($path)
  return '{0}.{1}.{2}' -f $i.FileMajorPart, $i.FileMinorPart, $i.FileBuildPart
}

function Get-NodeInstalls($roots) {
  $running = @{}
  foreach ($p in @(Get-Process -Name node -ErrorAction SilentlyContinue)) { try { if ($p.Path) { $running[$p.Path.ToLowerInvariant()] = $p.Path } } catch { } }
  $globs = @("$env:ProgramFiles\nodejs\node.exe", "${env:ProgramFiles(x86)}\nodejs\node.exe", "$env:ProgramData\nvm\v*\node.exe", "$env:SystemDrive\nvm*\v*\node.exe", "$env:SystemDrive\Users\*\AppData\*\nvm\v*\node.exe")
  $nvm = [Environment]::GetEnvironmentVariable('NVM_HOME', 'Machine')
  if ($nvm) { $globs += (Join-Path $nvm 'v*\node.exe') }
  foreach ($d in ([Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';')) { if ($d -match '^[A-Za-z]:\\') { $globs += ($d.TrimEnd('\') + '\node.exe') } }
  foreach ($r in @($roots)) { if ($r.Path) { $globs += (Join-Path $r.Path 'node.exe'); $globs += (Join-Path $r.Path 'bin\node.exe') } }
  $found = @{}
  foreach ($x in $running.Values) { $found[$x.ToLowerInvariant()] = $x }
  foreach ($g in $globs) { foreach ($f in @(Get-Item -Path $g -ErrorAction SilentlyContinue)) { $found[$f.FullName.ToLowerInvariant()] = $f.FullName } }
  $out = @()
  foreach ($k in ($found.Keys | Sort-Object { -not $running.ContainsKey($_) }, { $_ } | Select-Object -First 30)) {
    try { $out += @{ version = (Get-ExeVersion $found[$k]); path = $found[$k]; running = $running.ContainsKey($k) } } catch { }
  }
  return , $out
}

function Get-Software($roots) {
  if ($NoInventory) { return @{ off = $true } }
  $sw = @{}
  try {
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $sw.os = @{ name = [string]$cv.ProductName; display = [string]$cv.DisplayVersion; build = [int]$cv.CurrentBuildNumber; ubr = [int]$cv.UBR; server = ([string]$cv.InstallationType -like 'Server*') }
  } catch { }
  try {
    $fx = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction Stop
    # เลขไฟล์ใหม่สุดในโฟลเดอร์ = อัปเดตสะสมล่าสุดของ .NET Framework ที่ติดตั้งแล้ว
    $max = [version]'0.0'
    foreach ($dir in @("$env:windir\Microsoft.NET\Framework64\v4.0.30319", "$env:windir\Microsoft.NET\Framework\v4.0.30319")) {
      if (-not (Test-Path $dir)) { continue }
      foreach ($f in @(Get-ChildItem $dir -Filter *.dll -ErrorAction SilentlyContinue)) {
        $i = [Diagnostics.FileVersionInfo]::GetVersionInfo($f.FullName)
        if ($i.FileMajorPart -eq 4 -and $i.FileMinorPart -gt 0) { $v = New-Object Version $i.FileMajorPart, $i.FileMinorPart, $i.FileBuildPart, $i.FilePrivatePart; if ($v -gt $max) { $max = $v } }
      }
      break
    }
    $sw.netfx = @{ release = [int]$fx.Release; file = $max.ToString() }
  } catch { }
  try { $sw.kbs = @(Get-HotFix -ErrorAction Stop | ForEach-Object { [string]$_.HotFixID } | Where-Object { $_ -match '^KB\d+$' }) } catch { }
  $dn = @()
  foreach ($base in (@("$env:ProgramFiles\dotnet", "${env:ProgramFiles(x86)}\dotnet") | Select-Object -Unique)) {
    foreach ($fw in @(@('core', 'Microsoft.NETCore.App'), @('aspnet', 'Microsoft.AspNetCore.App'))) {
      foreach ($d in @(Get-ChildItem (Join-Path $base "shared\$($fw[1])") -Directory -ErrorAction SilentlyContinue)) { if ($d.Name -match '^\d+\.\d+\.\d+') { $dn += @{ fw = $fw[0]; version = $d.Name } } }
    }
  }
  $sw.dotnet = $dn
  $sw.node = Get-NodeInstalls $roots
  return $sw
}

function Write-SoftwareSummary($sw) {
  if ($sw.off) { Write-Host 'Software versions: off (-NoInventory)'; return }
  $t = @()
  if ($sw.os) { $t += ('Windows build {0}.{1}' -f $sw.os.build, $sw.os.ubr) }
  if ($sw.netfx) { $t += ('.NET Framework {0}' -f $sw.netfx.file) }
  foreach ($d in @($sw.dotnet | Where-Object { $_.fw -eq 'core' })) { $t += ".NET $($d.version)" }
  foreach ($n in @($sw.node)) { $t += "Node.js $($n.version)" + $(if ($n.running) { ' (running)' } else { '' }) }
  Write-Host ('Software versions: ' + ($t -join ', '))
}

# ---------- install ----------
if ($Install) {
  $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  if (-not $isAdmin) { Write-Host 'Please run PowerShell as Administrator for -Install.' -ForegroundColor Yellow; exit 1 }
  $dir = Resolve-IisLogDir
  try {
    $null = Send-Json '/api/agent/heartbeat' @{ agent = $AgentInfo; status = @{ logDir = $dir; file = ''; backlogBytes = 0 } }
    Write-Host "Connected to Sentinel at $Collector" -ForegroundColor Green
    Write-TransportWarning
  } catch {
    Write-Host "WARNING: cannot reach $Collector right now ($($_.Exception.Message)). Installing anyway; the agent will keep retrying." -ForegroundColor Yellow
  }
  # หยุดตัวเก่า (ถ้ามี) ก่อนอัปเดตไฟล์
  if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) { Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue; Start-Sleep -Seconds 2 }

  # คัดลอกตัวเองไปไว้ที่ ProgramData — task จะรันจากตรงนั้น ไม่ผูกกับโฟลเดอร์เว็บที่ถูก deploy ทับ
  if ([IO.Path]::GetFullPath($ScriptPath) -ne [IO.Path]::GetFullPath($InstalledScript)) {
    Copy-Item -Path $ScriptPath -Destination $InstalledScript -Force
  }
  @{ Collector = $Collector; ApiKey = $ApiKey; LogDir = $dir; Site = $Site; Name = $Name; WebRoot = @($WebRoot); NoFim = [bool]$NoFim; NoEventLog = [bool]$NoEventLog; NoInventory = [bool]$NoInventory; NoRansom = [bool]$NoRansom } | ConvertTo-Json | Set-Content -Path $ConfigFile -Encoding UTF8
  $roots = @(Resolve-WebRoots)
  if ($NoFim) { Write-Host 'File monitoring (FIM): off (-NoFim)' }
  elseif ($roots.Count) { Write-Host ("File monitoring (FIM): " + (($roots | ForEach-Object { $_.Path }) -join ', ')) }
  else { Write-Host 'File monitoring (FIM): web folder not found - add -WebRoot "<folder>" to enable it' -ForegroundColor Yellow }
  Write-Host ("Windows Event Log: " + $(if ($NoEventLog) { 'off (-NoEventLog)' } else { 'on' }))
  Write-Host ("Ransomware signals: " + $(if ($NoRansom) { 'off (-NoRansom)' } else { 'on' }))
  if ($NoFim -or $NoEventLog -or $NoRansom -or $NoInventory) { Write-Host 'To turn an "off" item back on: run -Uninstall, then install again without that option.' }
  Write-SoftwareSummary (Get-Software $roots)
  # จำกัดสิทธิ์ทั้งโฟลเดอร์ (มี API key) ให้เฉพาะ Administrators และ SYSTEM
  try { Set-DataDirAcl } catch { }

  $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}"' -f $InstalledScript)
  # เริ่มตอนเปิดเครื่อง + ตัวเฝ้า: ทุก 1 นาทีลองเริ่มใหม่ ถ้า agent ตาย/ถูกปิด (ถ้ายังทำงานอยู่ Task Scheduler ข้ามให้ — IgnoreNew)
  # (RestartCount ของ Task Scheduler ช่วยแค่ตอนเริ่มไม่ขึ้น ไม่ช่วยตอน process ตายระหว่างทำงาน)
  # (ระบุ Duration เอง: Server 2012 R2 ไม่รับแบบไม่ระบุ และ [TimeSpan]::MaxValue ใช้ไม่ได้ในรุ่นใหม่)
  $watchdog = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1) -RepetitionDuration (New-TimeSpan -Days 3650)
  $trigger = @((New-ScheduledTaskTrigger -AtStartup), $watchdog)
  $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
  $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
  Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'Sentinel Agent: ships IIS logs to Sentinel' -Force | Out-Null
  Start-ScheduledTask -TaskName $TaskName
  Write-Host "Installed and started scheduled task '$TaskName' (runs at startup as SYSTEM)." -ForegroundColor Green
  Write-Host "Agent files: $DataDir  (outside the web folder - safe from deploys)"
  Write-Host "Agent log:   $AgentLog"
  # ไฟล์ที่ดาวน์โหลดมามี API key ฝังอยู่ — ติดตั้งแล้วไม่ต้องเก็บไว้ (สำเนาที่ ProgramData จำกัดสิทธิ์ไว้แล้ว)
  # (sentinel-agent.exe แสดงข้อความนี้เองโดยชี้ที่ไฟล์ .exe)
  if ($EmbeddedApiKey -and -not $env:SENTINEL_AGENT_LAUNCHER -and [IO.Path]::GetFullPath($ScriptPath) -ne [IO.Path]::GetFullPath($InstalledScript)) {
    Write-Host ''
    Write-Host "You can now delete $ScriptPath - it contains the API key." -ForegroundColor Yellow
    Write-Host '(The installed copy in ProgramData is readable only by Administrators and SYSTEM.)'
  }
  return
}

# ---------- test ----------
if ($Test) {
  $dir = Resolve-IisLogDir
  try {
    $r = Send-Json '/api/agent/heartbeat' @{ agent = $AgentInfo; status = @{ logDir = $dir; file = ''; backlogBytes = 0 } }
    Write-Host "OK - Sentinel answered (agent name: $($r.name)). Log folder: $dir" -ForegroundColor Green
    if ($FromEmbedded) { Write-Host ("Settings: embedded in this file" + $(if ($EmbeddedFor) { " (for $EmbeddedFor)" } else { '' })) }
    if ($Collector -like 'https://*') { Write-Host 'Connection: HTTPS (encrypted)' } else { Write-TransportWarning }
    $roots = @(Resolve-WebRoots)
    if ($NoFim) { Write-Host 'File monitoring (FIM): off (-NoFim)' }
    elseif ($roots.Count) { Write-Host ("File monitoring (FIM): " + (($roots | ForEach-Object { '{0} -> {1}' -f $_.Path, $_.Url }) -join ', ')) }
    else { Write-Host 'File monitoring (FIM): web folder not found - add -WebRoot "<folder>" to enable it' -ForegroundColor Yellow }
    Write-Host ("Ransomware signals: " + $(if ($NoRansom) { 'off (-NoRansom)' } else { 'on' }))
    Write-SoftwareSummary (Get-Software $roots)
  } catch {
    if ($_.Exception.Message -match '\(401\)') {
      Write-Host "FAILED - Sentinel at $Collector answered, but the API key was rejected." -ForegroundColor Red
      Write-Host 'Download the agent again from the Sentinel dashboard ("Connect a server") - the key may have been changed or disabled.'
    } elseif ($_.Exception.Message -match 'trust relationship|SSL/TLS|certificate|could not establish secure') {
      Write-Host "FAILED - HTTPS connection to $Collector failed: $($_.Exception.Message)" -ForegroundColor Red
      Write-Host 'The Sentinel certificate is not trusted by this server. Use a certificate from a public CA (e.g. Let''s Encrypt) or your company CA,'
      Write-Host 'or import the Sentinel certificate into "Trusted Root Certification Authorities" of the Local Computer on this server. Check the server clock too.'
    } else {
      Write-Host "FAILED - cannot reach $Collector : $($_.Exception.Message)" -ForegroundColor Red
      Write-Host 'Check: is the Sentinel app open, is "Receive data from servers" on, and does Windows Firewall on that PC allow the port?'
    }
    exit 1
  }
  return
}

# ---------- run ----------
$mutex = New-Object System.Threading.Mutex($false, 'Global\SentinelAgent')
if (-not $mutex.WaitOne(0)) { Write-Host 'Another Sentinel Agent is already running on this server.'; exit 0 }

$dir = Resolve-IisLogDir
Write-AgentLog "Sentinel Agent $AgentVersion started. name=$Name collector=$Collector logDir=$dir"

$state = @{ file = $null; offset = [int64]0; fields = $null; evt = $null }
if (Test-Path $StateFile) {
  try {
    $s = Get-Content $StateFile -Raw | ConvertFrom-Json
    $state.file = $s.file; $state.offset = [int64]$s.offset; $state.fields = $s.fields
    if ($s.evt) { $state.evt = @{}; foreach ($p in $s.evt.PSObject.Properties) { $state.evt[$p.Name] = [int64]$p.Value } }
  } catch { }
}
function Save-State { $state | ConvertTo-Json | Set-Content -Path $StateFile -Encoding UTF8 }

function Get-NewestLog {
  return Get-ChildItem $dir -Filter '*.log' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
}

# ไฟล์ถัดไปตามลำดับวันที่ (IIS ตั้งชื่อ u_exYYMMDD.log จึงเรียงตามชื่อได้)
# ใช้ตอนขึ้นวันใหม่ -> ถ้าเครื่องปลายทางปิดไปหลายวัน จะส่งย้อนหลังครบทุกวัน ไม่ข้ามไปวันล่าสุด
function Get-NextLog([string]$current) {
  $name = [IO.Path]::GetFileName($current)
  return Get-ChildItem $dir -Filter '*.log' -File -ErrorAction SilentlyContinue |
    Where-Object { [string]::Compare($_.Name, $name, $true) -gt 0 } | Sort-Object Name | Select-Object -First 1
}

function Open-Shared([string]$path) {
  # IIS เปิดไฟล์ค้างไว้ ต้องเปิดแบบแชร์
  return New-Object System.IO.FileStream($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]'ReadWrite, Delete')
}

function Find-FieldsHeader([string]$path) {
  $fs = Open-Shared $path
  try {
    $len = [Math]::Min($fs.Length, 65536)
    $buf = New-Object byte[] $len
    $null = $fs.Read($buf, 0, $len)
  } finally { $fs.Dispose() }
  $fields = $null
  foreach ($l in ([System.Text.Encoding]::UTF8.GetString($buf) -split "`r?`n")) { if ($l.StartsWith('#Fields:')) { $fields = $l } }
  return $fields
}

# อ่านข้อมูลใหม่ตั้งแต่ offset ถึงขึ้นบรรทัดใหม่ตัวสุดท้าย (ไม่ตัดกลางบรรทัด)
function Read-NewLines([string]$path, [int64]$offset) {
  $fs = Open-Shared $path
  try {
    $length = $fs.Length
    if ($length -lt $offset) { $offset = 0 }   # ไฟล์ถูกตัด/สร้างใหม่
    $toRead = [int][Math]::Min($length - $offset, $MaxReadBytes)
    if ($toRead -le 0) { return @{ lines = @(); offset = $offset; backlog = 0 } }
    $buf = New-Object byte[] $toRead
    $null = $fs.Seek($offset, [System.IO.SeekOrigin]::Begin)
    $read = $fs.Read($buf, 0, $toRead)
    $lastNl = [Array]::LastIndexOf($buf, [byte]10, $read - 1)
    if ($lastNl -lt 0) { return @{ lines = @(); offset = $offset; backlog = $length - $offset } }
    $text = [System.Text.Encoding]::UTF8.GetString($buf, 0, $lastNl + 1)
    $newOffset = $offset + $lastNl + 1
    return @{ lines = @($text -split "`r?`n" | Where-Object { $_ -ne '' }); offset = $newOffset; backlog = $length - $newOffset }
  } finally { $fs.Dispose() }
}

# ======================================================================
#  FIM: เฝ้าไฟล์ในโฟลเดอร์เว็บ
# ======================================================================
$WebScriptExt = @('.aspx', '.ashx', '.asmx', '.asax', '.ascx', '.asp', '.asa', '.cer', '.cshtml', '.vbhtml', '.svc', '.soap', '.rem', '.php', '.phtml', '.jsp', '.jspx')
$OsScriptExt = @('.exe', '.ps1', '.bat', '.cmd', '.vbs', '.hta', '.scr')
$ConfigExt = @('.config', '.dll')
$FimExt = $WebScriptExt + $OsScriptExt + $ConfigExt
$FimSkipDirs = @('node_modules', '.git', '.svn', '.next', '.vs')
$UploadDirRe = '(?i)[\\/](uploads?|upload_?files|userfiles|files|images?|img|media|temp|tmp|attachments?|documents|aspnet_client)[\\/]'
$BulkThreshold = 20        # เปลี่ยนพร้อมกันเกินนี้ในรอบเดียว = deploy
$FimMaxFiles = 50000
$FimEverySec = 60
# รูปแบบที่พบบ่อยใน web shell (ASP.NET / ASP / PHP / JSP)
$ShellPatterns = @(
  @{ n = 'eval(Request ...)'; re = '(?i)eval\s*\(\s*Request' },
  @{ n = 'JScript eval "unsafe"'; re = '(?i)eval\s*\([^)]{0,200}["'']unsafe["'']' },
  @{ n = 'Assembly.Load(...)'; re = '(?i)Assembly\s*\.\s*Load\s*\(\s*(Convert\s*\.\s*FromBase64String|Request|[a-z_]\w*\s*\.\s*TransformFinalBlock)' },
  @{ n = 'Request.BinaryRead + Assembly'; re = '(?is)Request\s*\.\s*BinaryRead.{0,2000}Assembly' },
  @{ n = 'Process.Start + Request'; re = '(?is)(ProcessStartInfo|Process\s*\.\s*Start).{0,3000}Request\s*[\.\[]|Request\s*[\.\[].{0,3000}(ProcessStartInfo|Process\s*\.\s*Start)' },
  @{ n = 'cmd.exe /c'; re = '(?i)cmd(\.exe)?["'']?\s*,?\s*["'']?\s*/c\b' },
  @{ n = 'WScript.Shell'; re = '(?i)WScript\.Shell' },
  @{ n = 'PHP eval/system($_POST...)'; re = '(?i)\b(eval|assert|system|passthru|shell_exec|exec|popen)\s*\(\s*(base64_decode\s*\(\s*)?\$_(POST|GET|REQUEST|COOKIE|SERVER)' },
  @{ n = 'JSP Runtime.exec'; re = '(?i)Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec' }
)

# ======================================================================
#  สัญญาณเรียกค่าไถ่ (ransomware)
# ======================================================================
# นับไฟล์ระหว่างที่ FIM เดินดูโฟลเดอร์เว็บอยู่แล้ว (ไม่เดินซ้ำ): ransomware เปลี่ยนนามสกุลไฟล์เดิม -> ไฟล์นามสกุลที่รู้จักหายไป
# พร้อมกับมีไฟล์นามสกุลแปลกที่เนื้อหาอ่านไม่ออกโผล่ขึ้นมาจำนวนมาก · deploy หรืออัปโหลดปกติไม่เกิดสามอย่างนี้พร้อมกัน
$KnownExt = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
('aspx ashx asmx asax ascx asp asa cer cshtml vbhtml svc soap rem php phtml jsp jspx exe ps1 bat cmd vbs hta scr config dll pdb xml json js mjs cjs css map html htm txt md csv tsv log ini cfg conf yml yaml toml env lock ' +
 'scss sass less ts tsx jsx vue svelte cs vb cpp c h py rb java go sql resx edmx tt sln csproj vbproj user master sitemap skin browser rdlc rpt resources ' +
 'png jpg jpeg gif bmp ico svg webp avif tif tiff psd ai eps heic woff woff2 ttf otf eot mp3 mp4 m4a m4v mov avi wmv webm wav ogg flac ' +
 'pdf doc docx docm dot dotx xls xlsx xlsm xlsb ppt pptx pptm rtf odt ods odp vsd vsdx msg eml pst one zip rar 7z gz br tgz tar bz2 xz zst cab iso msi nupkg jar war apk ipa ' +
 'bak old orig tmp temp swp part crdownload download mdf ldf ndf mdb accdb db sqlite sqlite3 dbf dat bin data pack idx wasm node p7b p12 pfx crt pem key pgp gpg asc sig twig hbs ejs liquid snap flow example sample dist template manifest webmanifest appcache rss atom xsl xslt xsd wsdl disco glb gltf obj stl lnk url').Split(' ') | ForEach-Object { if ($_) { $null = $KnownExt.Add('.' + $_) } }
$NoteRe = New-Object regex ('^(?:.{0,40}?(?:how[ _.\-]*to[ _.\-]*(?:back|decrypt|recover|restore|unlock)|(?:decrypt|recover|restore|unlock)[ _.\-]*(?:your|my|all|the|ur)?[ _.\-]*(?:files?|data)|files?[ _.\-]*(?:encrypted|decrypt)|' +
  '(?:decrypt|decryption|ransom)[ _.\-]*(?:instructions?|info|note|manual|readme|help|guide)|(?:read[ _.\-]*me|help)[ _.\-]*(?:to[ _.\-]*)?(?:decrypt|recover|restore|unlock)|your[ _.\-]*files).{0,40}|(?=[a-z]*\d)[a-z0-9]{9}\.readme)\.(?:txt|html?|hta|rtf|url|bmp|png|jpe?g)$'), 'IgnoreCase, Compiled, CultureInvariant'
$RansomMinFiles = 20
$RansomAnchorMin = 60      # เทียบกับจำนวนไฟล์เมื่อไม่เกิน 1 ชั่วโมงก่อน (จับตัวที่เข้ารหัสช้า ๆ ได้ด้วย)
$ShadowEverySec = 120
$walk = @{ known = 0; unknown = @{}; samples = @{}; notes = @() }

# เนื้อไฟล์กระจายเท่ากันทุกค่า (เข้ารหัส/บีบอัด) หรือไม่ — อ่านแค่ 4 KB แรก
function Test-Scrambled([string]$path) {
  try {
    $fs = Open-Shared $path
    try { $buf = New-Object byte[] 4096; $n = $fs.Read($buf, 0, 4096) } finally { $fs.Dispose() }
  } catch { return $false }
  if ($n -lt 256) { return $false }
  $cnt = New-Object int[] 256
  for ($i = 0; $i -lt $n; $i++) { $cnt[$buf[$i]]++ }
  $e = 0.0
  foreach ($c in $cnt) { if ($c) { $q = $c / $n; $e -= $q * [Math]::Log($q, 2) } }
  return $e -gt 7.0
}

function Get-FimSnapshot($roots) {
  $snap = @{}
  $walk.known = 0; $walk.unknown = @{}; $walk.samples = @{}; $walk.notes = @()
  $count = 0
  foreach ($root in $roots) {
    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push($root.Path)
    while ($stack.Count -gt 0) {
      $d = $stack.Pop()
      try {
        foreach ($f in [IO.Directory]::EnumerateFiles($d)) {
          $ext = [IO.Path]::GetExtension($f).ToLowerInvariant()
          if (-not $NoRansom) {
            if ($KnownExt.Contains($ext)) { $walk.known++ }
            elseif ($ext) {
              $walk.unknown[$ext] = 1 + [int]$walk.unknown[$ext]
              if ($walk.unknown[$ext] -le 3 -and $walk.unknown.Count -le 500) { $walk.samples[$ext] = @($walk.samples[$ext] | Where-Object { $_ }) + $f }
            }
            if ($NoteRe.IsMatch([IO.Path]::GetFileName($f)) -and $walk.notes.Count -lt 500) { $walk.notes += $f }
          }
          if ($FimExt -notcontains $ext) { continue }
          $fi = New-Object IO.FileInfo($f)
          $snap[$f] = @{ s = $fi.Length; t = $fi.LastWriteTimeUtc.Ticks; root = $root.Path; url = $root.Url }
          $count++
          if ($count -ge $FimMaxFiles) { Write-AgentLog "FIM: more than $FimMaxFiles files - watching the first $FimMaxFiles only" 'WARN'; return $snap }
        }
        foreach ($sub in [IO.Directory]::EnumerateDirectories($d)) {
          $di = New-Object IO.DirectoryInfo($sub)
          if ($di.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }   # ไม่ตาม junction/symlink (กันวนซ้ำ)
          if ($FimSkipDirs -contains $di.Name.ToLowerInvariant()) { continue }
          $stack.Push($sub)
        }
      } catch { }   # โฟลเดอร์ที่ไม่มีสิทธิ์อ่าน
    }
  }
  return $snap
}

function Read-FimBaseline {
  if (-not (Test-Path $FimFile)) { return $null }
  try {
    $obj = Get-Content $FimFile -Raw | ConvertFrom-Json
    $h = @{}
    foreach ($p in $obj.PSObject.Properties) { $h[$p.Name] = @{ s = [int64]$p.Value.s; t = [int64]$p.Value.t; h = [string]$p.Value.h } }
    return $h
  } catch { return $null }
}

function Save-FimBaseline($snap) {
  $out = @{}
  foreach ($k in $snap.Keys) { $out[$k] = @{ s = $snap[$k].s; t = $snap[$k].t; h = $snap[$k].h } }
  $out | ConvertTo-Json -Compress | Set-Content -Path $FimFile -Encoding UTF8
}

function Get-FileSha256([string]$path) {
  try { return (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash } catch { return '' }
}

function Find-ShellPatterns([string]$path) {
  try {
    $fs = Open-Shared $path
    try {
      $len = [int][Math]::Min($fs.Length, 524288)
      $buf = New-Object byte[] $len
      $null = $fs.Read($buf, 0, $len)
    } finally { $fs.Dispose() }
    $text = [Text.Encoding]::UTF8.GetString($buf)
    $hits = @()
    foreach ($p in $ShellPatterns) {
      $m = [regex]::Match($text, $p.re)
      if ($m.Success) {
        $snip = $m.Value -replace '\s+', ' '
        if ($snip.Length -gt 160) { $snip = $snip.Substring(0, 160) + '...' }
        $hits += ('{0}: {1}' -f $p.n, $snip)
      }
    }
    return ,$hits
  } catch { return ,@() }
}

function Get-RelPath($file, $root) {
  $rel = $file.Substring($root.Length).TrimStart('\', '/')
  return $rel
}

function Get-FileUrl($file, $info) {
  $rel = (Get-RelPath $file $info.root) -replace '\\', '/'
  $base = ([string]$info.url).TrimEnd('/')
  return "$base/$rel"
}

function Get-MsTime([datetime]$d) { return [DateTimeOffset]::new($d.ToUniversalTime()).ToUnixTimeMilliseconds() }

# ตรวจไฟล์หนึ่งไฟล์ที่เพิ่ม/ถูกแก้ -> เหตุการณ์ (หรือ $null ถ้าไม่ต้องแจ้งรายไฟล์)
function New-FimEvent([string]$file, $info, [string]$change, [bool]$bulk) {
  $ext = [IO.Path]::GetExtension($file).ToLowerInvariant()
  $rel = Get-RelPath $file $info.root
  $isWebScript = $WebScriptExt -contains $ext
  $isOsScript = $OsScriptExt -contains $ext
  $inUpload = ('\' + $rel) -match $UploadDirRe   # ตรวจเฉพาะส่วนในโฟลเดอร์เว็บ (ไม่ใช่ path เต็ม เช่น C:\Temp\...)
  $hits = @()
  if ($isWebScript -or $isOsScript) { $hits = Find-ShellPatterns $file }
  if ($bulk -and -not $hits.Count -and -not ($inUpload -and ($isWebScript -or $isOsScript))) { return $null }  # ระหว่าง deploy แจ้งเฉพาะที่น่าสงสัย

  $sizeText = if ($info.s -lt 1KB) { "$($info.s) bytes" } elseif ($info.s -lt 1MB) { '{0:N1} KB' -f ($info.s / 1KB) } else { '{0:N1} MB' -f ($info.s / 1MB) }
  $verb = if ($change -eq 'added') { 'ไฟล์ใหม่' } else { 'ไฟล์ถูกแก้' }
  if ($isWebScript -or $isOsScript) {
    $type = 'webshell_file'
    if ($hits.Count -or ($inUpload -and $change -eq 'added')) { $sev = 'critical' }
    elseif ($inUpload -or $change -eq 'added') { $sev = 'high' }
    else { $sev = 'medium' }
  } else {
    $type = 'web_config_change'
    $sev = 'high'
  }
  $lines = @("${verb}: $rel ($sizeText)", "โฟลเดอร์เว็บ: $($info.root)")
  if ($inUpload) { $lines += 'อยู่ในโฟลเดอร์อัปโหลด/ไฟล์ทั่วไป ซึ่งไม่ควรมีไฟล์ที่รันโค้ดได้' }
  if ($hits.Count) { $lines += 'พบรูปแบบของ web shell:'; $lines += ($hits | ForEach-Object { "  - $_" }) }
  $hash = Get-FileSha256 $file
  return @{
    type = $type; severity = $sev; ts = (Get-MsTime ([datetime]::new($info.t, [DateTimeKind]::Utc)))
    rule = "fim-$change"; file = $rel; url = (Get-FileUrl $file $info)
    message = ($lines -join "`n")
    details = @{ path = $file; change = $change; size = $info.s; sha256 = $hash; patterns = @($hits) }
  }
}

# คืนค่า @{ events = @(...); snap = <ใหม่> } — ยังไม่บันทึก baseline จนกว่าจะส่งสำเร็จ
function Invoke-FimScan($roots) {
  $snap = Get-FimSnapshot $roots
  $base = Read-FimBaseline
  if ($null -eq $base) {
    # เก็บ hash ไว้ตั้งแต่แรก -> ไฟล์ที่เวลาเปลี่ยนแต่เนื้อเหมือนเดิม (copy ทับ/touch) จะไม่ถูกแจ้ง
    foreach ($k in @($snap.Keys)) { if ($snap[$k].s -le 20MB) { $snap[$k].h = Get-FileSha256 $k } }
    Write-AgentLog ("FIM: baseline created - {0} file(s) in {1}" -f $snap.Count, (($roots | ForEach-Object { $_.Path }) -join ', '))
    return @{ events = @(); snap = $snap; dirty = $true; modified = @() }
  }
  $added = @(); $modified = @(); $deleted = @(); $touched = $false
  foreach ($k in $snap.Keys) {
    $b = $base[$k]
    if ($null -eq $b) { $added += $k; continue }
    $snap[$k].h = $b.h
    if ($b.s -ne $snap[$k].s -or $b.t -ne $snap[$k].t) {
      # เวลาเปลี่ยนแต่เนื้อไฟล์เหมือนเดิม (มี hash เดิมเก็บไว้) -> ไม่นับ
      if ($b.h) { $h = Get-FileSha256 $k; $snap[$k].h = $h; if ($h -and $h -eq $b.h) { $touched = $true; continue } }
      $modified += $k
    }
  }
  foreach ($k in $base.Keys) { if (-not $snap.ContainsKey($k)) { $deleted += $k } }
  $total = $added.Count + $modified.Count + $deleted.Count
  $events = @()
  if ($total -eq 0) { return @{ events = $events; snap = $snap; dirty = $touched; modified = @() } }

  $bulk = $total -gt $BulkThreshold
  $checked = 0
  foreach ($k in ($added + $modified)) {
    if ($checked -ge 300) { break }
    $checked++
    $change = if ($added -contains $k) { 'added' } else { 'modified' }
    $ev = New-FimEvent $k $snap[$k] $change $bulk
    if ($ev) { $events += $ev; $snap[$k].h = $ev.details.sha256 }
  }
  foreach ($k in ($added + $modified)) { if (-not $snap[$k].h -and $snap[$k].s -le 20MB) { $snap[$k].h = Get-FileSha256 $k } }
  $webConfigGone = @($deleted | Where-Object { [IO.Path]::GetFileName($_) -ieq 'web.config' })
  if ($bulk -or $deleted.Count) {
    $list = if ($bulk) { $added + $modified + $deleted } else { $deleted }
    $sample = @($list | Select-Object -First 15 | ForEach-Object {
      $f = $_; foreach ($r in $roots) { if ($f.StartsWith($r.Path, [StringComparison]::OrdinalIgnoreCase)) { $f = Get-RelPath $f $r.Path; break } }
      '  ' + $f })
    $title = if ($bulk) { "deploy/เปลี่ยนไฟล์พร้อมกัน $total ไฟล์" } else { "ลบไฟล์ $($deleted.Count) ไฟล์" }
    $events += @{
      type = 'web_file_change'; severity = $(if ($webConfigGone.Count) { 'medium' } else { 'low' }); ts = (Get-MsTime (Get-Date)); rule = $(if ($bulk) { 'fim-deploy' } else { 'fim-deleted' })
      message = ($(if ($bulk) { "$title (ใหม่ $($added.Count) · แก้ $($modified.Count) · ลบ $($deleted.Count))" } else { $title }) + "`n" + ($sample -join "`n"))
      details = @{ added = $added.Count; modified = $modified.Count; deleted = $deleted.Count; webConfigDeleted = @($webConfigGone) }
    }
  }
  if ($bulk) { Write-AgentLog "FIM: $total file change(s) - treated as a deploy" }
  return @{ events = $events; snap = $snap; dirty = $true; modified = $modified }
}

# ---- ransomware: ตรวจจากสิ่งที่ FIM เพิ่งเดินดู ----
function Read-RansomState {
  $st = @{ anchor = $null; notes = $null; shadows = $null }
  if (Test-Path $RansomFile) {
    try {
      $o = Get-Content $RansomFile -Raw | ConvertFrom-Json
      if ($o.anchor) { $st.anchor = @{ at = [int64]$o.anchor.at; known = [int]$o.anchor.known; unknown = @{} }; if ($o.anchor.unknown) { foreach ($q in $o.anchor.unknown.PSObject.Properties) { $st.anchor.unknown[$q.Name] = [int]$q.Value } } }
      if ($null -ne $o.notes) { $st.notes = @($o.notes) }
      if ($o.shadows) { $st.shadows = @{}; foreach ($q in $o.shadows.PSObject.Properties) { $st.shadows[$q.Name] = @{ vol = [string]$q.Value.vol; t = [int64]$q.Value.t; ca = [bool]$q.Value.ca } } }
    } catch { }
  }
  return $st
}
function Save-RansomState { @{ anchor = $ransom.anchor; notes = $ransom.notes; shadows = $ransom.shadows } | ConvertTo-Json -Depth 5 -Compress | Set-Content -Path $RansomFile -Encoding UTF8 }

function Get-DriveNotes {
  $dirs = @([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady } | ForEach-Object { $_.RootDirectory.FullName })
  if ($env:PUBLIC) { $dirs += (Join-Path $env:PUBLIC 'Desktop') }
  foreach ($d in $dirs) { try { foreach ($f in [IO.Directory]::EnumerateFiles($d)) { if ($NoteRe.IsMatch([IO.Path]::GetFileName($f))) { $f } } } catch { } }
}

function New-RansomEvent([string]$type, [string]$sev, [string]$rule, $lines, $details) {
  return @{ type = $type; severity = $sev; ts = (Get-MsTime (Get-Date)); rule = $rule; message = (@($lines | Where-Object { $_ }) -join "`n"); details = $details }
}

# แก้ $ransom ในหน่วยความจำ — ผู้เรียกบันทึกลงไฟล์หลังส่งสำเร็จเท่านั้น
function Invoke-RansomFileCheck($modified, [bool]$walked) {
  $events = @()
  $now = Get-MsTime (Get-Date)
  if ($walked) {
    # 1) ไฟล์เดิมเปลี่ยนนามสกุลจำนวนมาก
    $a = $ransom.anchor
    if ($a) {
      # เทียบกับจำนวนสูงสุดตั้งแต่จุดเริ่มนับ — ไฟล์ที่เพิ่มหลังจุดเริ่มนับแล้วถูกเข้ารหัส ต้องนับว่าหายไปด้วย
      if ($walk.known -gt $a.known) { $ransom.anchor = $a = @{ at = $a.at; known = $walk.known; unknown = $a.unknown } }
      $grown = @()
      foreach ($k in $walk.unknown.Keys) { $d = $walk.unknown[$k] - [int]$a.unknown[$k]; if ($d -gt 0) { $grown += @{ ext = $k; n = $d } } }
      $lost = $a.known - $walk.known
      if ($lost -ge $RansomMinFiles * 0.5 -and $grown.Count) {
        # นามสกุลแปลกที่เนื้อหายังอ่านได้ไม่ใช่ไฟล์ที่ถูกเข้ารหัส -> ไม่นับ
        $grown = @($grown | Sort-Object { -$_.n })
        $bad = @(); $plain = @()
        foreach ($g in @($grown | Select-Object -First 12)) {
          $smp = @($walk.samples[$g.ext] | Where-Object { $_ })
          $b = @($smp | Where-Object { Test-Scrambled $_ })
          if ($smp.Count -and $b.Count * 2 -ge $smp.Count) { $bad += $b } else { $plain += $g.ext }
        }
        $grown = @($grown | Where-Object { $plain -notcontains $_.ext })
        $new = 0; foreach ($g in $grown) { $new += $g.n }
        if ($bad.Count -and $new -ge $RansomMinFiles -and $lost -ge $new * 0.5) {
          $events += New-RansomEvent 'ransom_files' 'critical' 'ransom-rename' (@("ไฟล์ในโฟลเดอร์เว็บ $new ไฟล์กลายเป็นนามสกุล $(($grown | Select-Object -First 5 | ForEach-Object { $_.ext }) -join ', ') และเนื้อหาอ่านไม่ออก", "ไฟล์นามสกุลปกติหายไป $lost ไฟล์ — ลักษณะของ ransomware ที่กำลังเข้ารหัส", 'ตัวอย่าง:') + @($bad | Select-Object -First 5 | ForEach-Object { "  $_" })) @{ files = $new; lost = $lost; extensions = @($grown | Select-Object -First 5 | ForEach-Object { $_.ext }) }
          $ransom.anchor = $null   # เริ่มนับใหม่: แจ้งอีกเมื่อเพิ่มขึ้นอีกเท่านั้น
        }
      }
    }
    if (-not $ransom.anchor -or $now - $ransom.anchor.at -gt $RansomAnchorMin * 60000) { $ransom.anchor = @{ at = $now; known = $walk.known; unknown = $walk.unknown.Clone() } }
    # 2) เข้ารหัสทับไฟล์เดิมโดยไม่เปลี่ยนชื่อ: ไฟล์โค้ด/ตั้งค่าที่เป็นข้อความ กลายเป็นข้อมูลที่อ่านไม่ออก
    $text = @($modified | Where-Object { @('.dll', '.exe', '.scr') -notcontains [IO.Path]::GetExtension($_).ToLowerInvariant() } | Select-Object -First 100)
    if ($text.Count -ge 3) {
      $bad = @($text | Where-Object { Test-Scrambled $_ })
      if ($bad.Count -ge 3) {
        $events += New-RansomEvent 'ransom_files' 'critical' 'ransom-inplace' (@("ไฟล์โค้ด/ตั้งค่าของเว็บ $($bad.Count) ไฟล์ถูกเขียนทับด้วยข้อมูลที่อ่านไม่ออก — ลักษณะของ ransomware ที่เข้ารหัสโดยไม่เปลี่ยนชื่อไฟล์", 'ตัวอย่าง:') + @($bad | Select-Object -First 5 | ForEach-Object { "  $_" })) @{ files = $bad.Count }
      }
    }
  }
  # 3) ไฟล์เรียกค่าไถ่ (ครั้งแรก = จดไฟล์ที่มีอยู่แล้ว ไม่แจ้ง)
  $drive = @(Get-DriveNotes)
  $all = @(@($drive) + @($(if ($walked) { $walk.notes })) | Where-Object { $_ } | Select-Object -Unique)
  if ($null -ne $ransom.notes) {
    $fresh = @($all | Where-Object { $ransom.notes -notcontains $_ })
    if ($fresh.Count) {
      $folders = @($fresh | ForEach-Object { [IO.Path]::GetDirectoryName($_) } | Select-Object -Unique).Count
      $sev = if ($folders -ge 3 -or @($fresh | Where-Object { $drive -contains $_ }).Count) { 'critical' } elseif (@($fresh | Where-Object { $_ -match '(?i)\.(txt|hta|rtf|url)$' }).Count) { 'high' } else { 'medium' }
      $events += New-RansomEvent 'ransom_note' $sev 'ransom-note' (@("พบไฟล์ชื่อแบบข้อความเรียกค่าไถ่: $([IO.Path]::GetFileName($fresh[0]))$(if ($fresh.Count -gt 1) { " และอีก $($fresh.Count - 1) ไฟล์ ใน $folders โฟลเดอร์" })") + @($fresh | Select-Object -First 8 | ForEach-Object { "  $_" })) @{ files = $fresh.Count; folders = $folders }
    }
  }
  # จำไฟล์เดิมไว้ด้วยเมื่อรอบนี้ไม่ได้เดินดูโฟลเดอร์เว็บ · ไฟล์ที่ถูกลบไปแล้วเลิกจำ
  $ransom.notes = @($(if ($walked) { $all } else { @($all) + @($ransom.notes | Where-Object { $_ }) | Select-Object -Unique }) | Select-Object -First 2000)
  return $events
}

# ---- ransomware: สำเนาสำรองของ Windows (shadow copy) ----
function Get-Shadows {
  $h = @{}
  # เฉพาะสำเนาที่ตั้งใจเก็บไว้ (Persistent) — โปรแกรมสำรองข้อมูลสร้างสำเนาชั่วคราวแล้วลบเองทุกคืน ไม่นับ
  foreach ($s in @(Get-CimInstance Win32_ShadowCopy -ErrorAction Stop)) { if ($s.Persistent) { $h[[string]$s.ID] = @{ vol = [string]$s.VolumeName; t = (Get-MsTime $s.InstallDate); ca = [bool]$s.ClientAccessible } } }
  return $h
}

function Invoke-ShadowCheck {
  $events = @()
  $cur = Get-Shadows
  $prev = $ransom.shadows
  $ransom.shadows = $cur
  if ($null -eq $prev) { return $events }
  $hour = (Get-MsTime (Get-Date)) - 3600000
  $gone = @{}
  # สำเนาอายุไม่ถึง 1 ชั่วโมงที่หายไป = งานสำรองที่เพิ่งทำเสร็จ
  foreach ($id in $prev.Keys) { if (-not $cur.ContainsKey($id) -and $prev[$id].t -lt $hour) { $v = $prev[$id].vol; $gone[$v] = @($gone[$v] | Where-Object { $_ }) + $prev[$id] } }
  foreach ($v in $gone.Keys) {
    $n = $gone[$v].Count
    $left = @($cur.Values | Where-Object { $_.vol -eq $v }).Count
    if ($left -eq 0) { $sev = if ($n -ge 2 -or $gone[$v][0].ca) { 'critical' } else { 'medium' } }
    elseif ($n -ge 3) { $sev = 'high' }
    else { continue }   # Windows ลบชุดเก่าสุดเองเมื่อครบจำนวนหรือพื้นที่เต็ม
    $drive = $v
    try { $vol = Get-CimInstance Win32_Volume -ErrorAction Stop | Where-Object { $_.DeviceID -eq $v } | Select-Object -First 1; if ($vol.Name) { $drive = $vol.Name } } catch { }
    # พื้นที่เก็บสำเนาขยายไม่ทัน -> Windows ลบเองทั้งหมด (volsnap 25) ซึ่งเกิดได้ทั้งจากงานหนักและจากการเข้ารหัสทั้งดิสก์
    $full = $null
    try { $full = Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'volsnap'; Id = 25; StartTime = (Get-Date).AddMinutes(-10) } -MaxEvents 1 -ErrorAction Stop } catch { }
    if ($full) { $sev = 'high' }
    $events += New-RansomEvent 'ransom_shadow' $sev 'shadow-deleted' @("สำเนาสำรองของ Windows (shadow copy) ของ $drive ถูกลบ $n ชุด$(if ($left) { " เหลือ $left ชุด" } else { ' ไม่เหลือเลย' })",
      $(if ($full) { 'Windows บันทึกว่าลบเองเพราะพื้นที่เก็บสำเนาขยายไม่ทัน — เกิดได้เมื่อมีการเขียนดิสก์หนักผิดปกติ ตรวจว่ามีอะไรเขียนไฟล์จำนวนมากอยู่' } else { 'ransomware มักลบส่วนนี้ก่อนเริ่มเข้ารหัสไฟล์ ถ้าไม่มีใครในทีมลบ ให้ตัดเครื่องออกจากเครือข่ายทันที' })) @{ volume = $v; deleted = $n; left = $left; autoDeleted = [bool]$full }
  }
  return $events
}

# ======================================================================
#  Windows Event Log: เฉพาะ event สำคัญด้านความปลอดภัย
# ======================================================================
$EvtSources = @(
  @{ log = 'Security'; ids = @(4625, 4720, 4728, 4732, 4756, 4698, 1102) },
  @{ log = 'System'; ids = @(7045) },
  @{ log = 'Microsoft-Windows-PowerShell/Operational'; ids = @(4104); level = 3 },
  @{ log = 'Microsoft-Windows-Windows Defender/Operational'; ids = @(1116, 5001, 5010, 5012) },
  @{ log = 'Application'; ids = @(524); provider = 'Microsoft-Windows-Backup'; ransom = $true }
)
$EvtEverySec = 30
$SuspiciousCmdRe = '(?i)powershell|pwsh|cmd(\.exe)?\s+/c|%comspec%|mshta|rundll32|regsvr32|certutil|bitsadmin|https?://|\\temp\\|\\appdata\\|\\users\\public\\|\\programdata\\[^\\]+\.(exe|ps1|bat|vbs)'

function Get-EvtData($e) {
  $d = @{}
  try {
    $x = [xml]$e.ToXml()
    foreach ($n in @($x.Event.EventData.Data)) { if ($n -and $n.Name) { $d[$n.Name] = [string]$n.'#text' } }
  } catch { }
  return $d
}

function Limit-Text([string]$t, [int]$n) { if (-not $t) { return '' }; if ($t.Length -gt $n) { return $t.Substring(0, $n) + '...' }; return $t }

function Convert-WinEvent($e, $logonFails) {
  $d = Get-EvtData $e
  $ts = Get-MsTime $e.TimeCreated
  $by = if ($d['SubjectUserName']) { "$($d['SubjectDomainName'])\$($d['SubjectUserName'])" } else { '' }
  switch ($e.Id) {
    4625 {
      $ip = $d['IpAddress']; if (-not $ip -or $ip -eq '-') { $ip = '-' }
      if (-not $logonFails.ContainsKey($ip)) { $logonFails[$ip] = @{ n = 0; users = @{}; types = @{}; ts = $ts } }
      $logonFails[$ip].n++
      $logonFails[$ip].users[[string]$d['TargetUserName']] = 1
      $logonFails[$ip].types[[string]$d['LogonType']] = 1
      return $null
    }
    4720 { return @{ type = 'win_user_created'; severity = 'high'; ts = $ts; rule = 'evt-4720'; message = "สร้างบัญชีใหม่: $($d['TargetDomainName'])\$($d['TargetUserName']) โดย $by"; details = @{ eventId = 4720 } } }
    { $_ -in 4728, 4732, 4756 } {
      $isAdmin = $d['TargetSid'] -eq 'S-1-5-32-544' -or $d['TargetUserName'] -match '(?i)admin'
      if (-not $isAdmin) { return $null }
      $member = if ($d['MemberName'] -and $d['MemberName'] -ne '-') { $d['MemberName'] } else { $d['MemberSid'] }
      return @{ type = 'win_admin_added'; severity = 'critical'; ts = $ts; rule = "evt-$($e.Id)"; message = "เพิ่ม $member เข้ากลุ่ม $($d['TargetUserName']) โดย $by"; details = @{ eventId = $e.Id } }
    }
    4698 {
      $cmd = ''
      try { $tx = [xml]$d['TaskContent']; $cmd = (@($tx.Task.Actions.Exec) | ForEach-Object { "$($_.Command) $($_.Arguments)" }) -join ' ; ' } catch { }
      $sev = if ($cmd -match $SuspiciousCmdRe) { 'high' } else { 'medium' }
      return @{ type = 'win_task_created'; severity = $sev; ts = $ts; rule = 'evt-4698'; message = "Scheduled task ใหม่: $($d['TaskName']) โดย $by`nคำสั่ง: $(Limit-Text $cmd 500)"; details = @{ eventId = 4698 } }
    }
    1102 { return @{ type = 'win_log_cleared'; severity = 'critical'; ts = $ts; rule = 'evt-1102'; message = "Security log ถูกล้าง โดย $($e.Properties[2].Value)\$($e.Properties[1].Value)"; details = @{ eventId = 1102 } } }
    7045 {
      $img = [string]$d['ImagePath']
      $sev = if ($img -match $SuspiciousCmdRe) { 'critical' } else { 'high' }
      return @{ type = 'win_service_installed'; severity = $sev; ts = $ts; rule = 'evt-7045'; message = "Service ใหม่: $($d['ServiceName']) (รันด้วย $($d['AccountName']))`nคำสั่ง: $(Limit-Text $img 500)"; details = @{ eventId = 7045; startType = $d['StartType'] } }
    }
    4104 {
      if ($d['MessageNumber'] -and [int]$d['MessageNumber'] -gt 1) { return $null }   # สคริปต์ยาวถูกแบ่งหลาย event — เอาเฉพาะส่วนแรก
      return @{ type = 'win_ps_suspicious'; severity = 'high'; ts = $ts; rule = 'evt-4104'; message = "PowerShell ที่ Windows ระบุว่าน่าสงสัย$(if ($d['Path']) { " ($($d['Path']))" })`n$(Limit-Text $d['ScriptBlockText'] 1500)"; details = @{ eventId = 4104; user = [string]$e.UserId } }
    }
    524 { return @{ type = 'ransom_shadow'; severity = 'critical'; ts = $ts; rule = 'evt-524'; message = "รายการสำรองข้อมูลของ Windows Server Backup ถูกลบ (wbadmin delete catalog)`nransomware มักทำขั้นนี้เพื่อไม่ให้กู้คืนได้ ถ้าไม่มีใครในทีมลบ ให้ตัดเครื่องออกจากเครือข่ายทันที"; details = @{ eventId = 524; user = [string]$e.UserId } } }
    1116 { return @{ type = 'win_malware'; severity = 'critical'; ts = $ts; rule = 'evt-1116'; message = "Defender พบ: $($d['Threat Name'])`nไฟล์: $(Limit-Text $d['Path'] 500)"; details = @{ eventId = 1116; severity = $d['Severity Name']; user = $d['Detection User'] } } }
    { $_ -in 5001, 5010, 5012 } { return @{ type = 'win_defender_off'; severity = 'critical'; ts = $ts; rule = "evt-$($e.Id)"; message = "Microsoft Defender: $(Limit-Text ($e.Message -split "`n")[0] 300)"; details = @{ eventId = $e.Id } } }
  }
  return $null
}

$evtWarned = @{}
# คืนค่า @{ events; last } — last = RecordId ล่าสุดของแต่ละ log (บันทึกหลังส่งสำเร็จ)
function Invoke-EventScan($last) {
  $events = @(); $newLast = @{}; $logonFails = @{}
  foreach ($src in $EvtSources) {
    if ($src.ransom -and $NoRansom) { continue }
    $log = $src.log
    $prev = if ($last -and $last.ContainsKey($log)) { [int64]$last[$log] } else { -1 }
    try {
      if ($prev -lt 0) {
        # ครั้งแรก: เริ่มจากตอนนี้ ไม่ส่งย้อนหลังทั้ง log
        $top = Get-WinEvent -LogName $log -MaxEvents 1 -ErrorAction Stop
        $newLast[$log] = if ($top) { [int64]$top.RecordId } else { [int64]0 }
        continue
      }
      $filter = @{ LogName = $log; Id = $src.ids; StartTime = (Get-Date).AddHours(-24) }
      if ($src.level) { $filter.Level = $src.level }
      if ($src.provider) { $filter.ProviderName = $src.provider }
      $found = @(Get-WinEvent -FilterHashtable $filter -ErrorAction SilentlyContinue | Where-Object { $_.RecordId -gt $prev } | Sort-Object RecordId | Select-Object -First 1000)
      $newLast[$log] = $prev
      foreach ($e in $found) {
        $ev = Convert-WinEvent $e $logonFails
        if ($ev) { $events += $ev }
        $newLast[$log] = [int64]$e.RecordId
      }
    } catch {
      $newLast[$log] = $prev
      if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { if ($prev -lt 0) { $newLast[$log] = [int64]0 }; continue }   # log ว่าง
      if (-not $evtWarned[$log]) { Write-AgentLog "Event log '$log' not readable: $($_.Exception.Message)" 'WARN'; $evtWarned[$log] = $true }
    }
  }
  foreach ($ip in $logonFails.Keys) {
    $f = $logonFails[$ip]
    $sev = if ($f.n -ge 20) { 'high' } elseif ($f.n -ge 5) { 'medium' } else { 'low' }
    $users = @($f.users.Keys | Select-Object -First 10) -join ', '
    $events += @{ type = 'win_logon_fail'; severity = $sev; ts = $f.ts; ip = $ip; rule = 'evt-4625'
      message = "ล็อกอิน Windows ผิด $($f.n) ครั้ง จาก $ip`nบัญชี: $users`nLogon type: $(@($f.types.Keys) -join ', ') (3 = เครือข่าย/SMB, 10 = RDP)"; details = @{ eventId = 4625; count = $f.n } }
  }
  return @{ events = $events; last = $newLast }
}

function Send-AgentEvents($events, $roots) {
  for ($i = 0; $i -lt $events.Count; $i += 200) {
    $batch = $events[$i..([Math]::Min($i + 199, $events.Count - 1))]
    $null = Send-Json '/api/agent/events' @{ agent = $AgentInfo; events = @($batch); status = @{ logDir = $dir; file = $state.file; backlogBytes = 0 } }
  }
}

$webRoots = @(Resolve-WebRoots)
if ($NoFim) { Write-AgentLog 'FIM: off' }
elseif ($webRoots.Count) { Write-AgentLog ("FIM: watching " + (($webRoots | ForEach-Object { '{0} ({1})' -f $_.Path, $_.Url }) -join ', ')) }
else { Write-AgentLog 'FIM: web folder not found - use -WebRoot to enable file monitoring' 'WARN' }
Write-AgentLog ("Windows Event Log: " + $(if ($NoEventLog) { 'off' } else { 'on' }))
Write-AgentLog ("Ransomware signals: " + $(if ($NoRansom) { 'off' } else { 'on' }))
$ransom = Read-RansomState
$shadowFails = 0
$lastShadow = [DateTime]::MinValue
$lastFim = [DateTime]::MinValue
$lastEvt = [DateTime]::MinValue
# แจ้งสถานะให้แดชบอร์ดแสดง
$AgentInfo.fim = if ($NoFim) { 'off' } elseif ($webRoots.Count) { ($webRoots | ForEach-Object { $_.Path }) -join ', ' } else { 'not-found' }
$AgentInfo.eventLog = -not $NoEventLog
$AgentInfo.ransom = -not $NoRansom

$lastBeat = [DateTime]::MinValue
$lastSoft = [DateTime]::MinValue
$SoftEverySec = 3600
$backoff = 0

while ($true) {
  try {
    $newest = Get-NewestLog
    if ($newest) {
      if (-not $state.file -or -not (Test-Path $state.file)) {
        # เริ่มครั้งแรก: อ่านเฉพาะบรรทัดใหม่ (เว้นแต่สั่ง -FromStart)
        $state.file = $newest.FullName
        $state.offset = if ($FromStart) { [int64]0 } else { [int64]$newest.Length }
        $state.fields = Find-FieldsHeader $state.file
        Save-State
        Write-AgentLog "Watching $($state.file)"
      }

      $chunk = Read-NewLines $state.file $state.offset
      $data = New-Object System.Collections.Generic.List[string]
      foreach ($l in $chunk.lines) {
        if ($l.StartsWith('#Fields:')) { $state.fields = $l }
        elseif (-not $l.StartsWith('#')) { $data.Add($l) }
      }

      $sent = 0
      for ($i = 0; $i -lt $data.Count; $i += $MaxBatchLines) {
        $n = [Math]::Min($MaxBatchLines, $data.Count - $i)
        $batch = $data.GetRange($i, $n).ToArray()
        $null = Send-Json '/api/agent/logs' @{
          agent = $AgentInfo; format = 'w3c'; fields = $state.fields; lines = @($batch)
          status = @{ logDir = $dir; file = $state.file; backlogBytes = $chunk.backlog }
        }
        $sent += $n
      }
      # เลื่อน offset หลังส่งสำเร็จเท่านั้น -> ถ้าเครื่องปลายทางปิดอยู่ จะส่งย้อนหลังให้เมื่อกลับมาออนไลน์
      if ($chunk.offset -ne $state.offset) { $state.offset = $chunk.offset; Save-State }  # เขียนไฟล์เฉพาะตอนมีข้อมูลใหม่
      if ($sent -gt 0) { Write-AgentLog "Sent $sent line(s)" }

      # ไฟล์ปัจจุบันอ่านหมดแล้ว และมีไฟล์ของวันถัดไป -> ย้ายไปไฟล์นั้น (ทีละวัน)
      $next = if ($chunk.backlog -eq 0 -and $chunk.lines.Count -eq 0) { Get-NextLog $state.file } else { $null }
      if ($next) {
        $state.file = $next.FullName; $state.offset = [int64]0; $state.fields = $null
        Save-State
        Write-AgentLog "New log file: $($state.file)"
      }
    }

    # ---- Windows Event Log ----
    if (-not $NoEventLog -and ((Get-Date) - $lastEvt).TotalSeconds -ge $EvtEverySec) {
      $r = Invoke-EventScan $state.evt
      if ($r.events.Count) { Send-AgentEvents $r.events; Write-AgentLog "Sent $($r.events.Count) Windows event(s)" }
      $state.evt = $r.last; Save-State      # เลื่อนตำแหน่งหลังส่งสำเร็จเท่านั้น
      $lastEvt = Get-Date
    }

    # ---- shadow copy ----
    if (-not $NoRansom -and $shadowFails -lt 3 -and ((Get-Date) - $lastShadow).TotalSeconds -ge $ShadowEverySec) {
      $before = $ransom.shadows
      $ev = @()
      try { $ev = @(Invoke-ShadowCheck); $shadowFails = 0 }
      catch { $shadowFails++; if ($shadowFails -eq 3) { Write-AgentLog "Shadow copies not readable: $($_.Exception.Message)" 'WARN' } }
      try { if ($ev.Count) { Send-AgentEvents $ev; Write-AgentLog "Sent $($ev.Count) ransomware signal(s)" 'WARN' } } catch { $ransom.shadows = $before; throw }   # ส่งไม่สำเร็จ -> รอบหน้าเทียบกับของเดิมอีกครั้ง
      Save-RansomState
      $lastShadow = Get-Date
    }

    # ---- FIM + ไฟล์ที่ถูกเข้ารหัส ----
    if ((($webRoots.Count) -or -not $NoRansom) -and ((Get-Date) - $lastFim).TotalSeconds -ge $FimEverySec) {
      $r = if ($webRoots.Count) { Invoke-FimScan $webRoots } else { @{ events = @(); snap = @{}; dirty = $false; modified = @() } }
      if (-not $NoRansom) {
        $was = @{ anchor = $ransom.anchor; notes = $ransom.notes }
        $ev = @(Invoke-RansomFileCheck $r.modified ([bool]$webRoots.Count))
        try { if ($ev.Count) { Send-AgentEvents $ev; Write-AgentLog "Sent $($ev.Count) ransomware signal(s)" 'WARN' } } catch { $ransom.anchor = $was.anchor; $ransom.notes = $was.notes; throw }
        Save-RansomState
      }
      if ($r.events.Count) { Send-AgentEvents $r.events; Write-AgentLog "Sent $($r.events.Count) file event(s)" }
      if ($r.dirty) { Save-FimBaseline $r.snap }   # บันทึก baseline หลังส่งสำเร็จเท่านั้น
      $AgentInfo.fimFiles = $r.snap.Count
      $lastFim = Get-Date
    }

    if (((Get-Date) - $lastBeat).TotalSeconds -ge 60) {
      $beat = @{ agent = $AgentInfo; status = @{ logDir = $dir; file = $state.file; backlogBytes = 0 } }
      $softDue = ((Get-Date) - $lastSoft).TotalSeconds -ge $SoftEverySec
      if ($softDue) { try { $beat.software = Get-Software $webRoots } catch { Write-AgentLog "Software versions: $($_.Exception.Message)" 'WARN' } }
      $null = Send-Json '/api/agent/heartbeat' $beat
      $lastBeat = Get-Date
      if ($softDue) { $lastSoft = Get-Date }
    }
    $backoff = 0   # รีเซ็ตเมื่อทุกขั้นในรอบนี้สำเร็จ (ถ้าส่งไม่ได้ จะรอนานขึ้นเรื่อย ๆ 5 → 10 → … → 120 วินาที)
  } catch {
    $backoff = [Math]::Min([Math]::Max($backoff * 2, 5), 120)
    Write-AgentLog ("{0} - retry in {1}s" -f $_.Exception.Message, $backoff) 'WARN'
    Start-Sleep -Seconds $backoff
    continue
  }
  Start-Sleep -Seconds $IntervalSec
}
