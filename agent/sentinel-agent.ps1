<#
.SYNOPSIS
  Sentinel Agent - อ่าน log ของ IIS บน server แล้วส่งกลับไปให้ Sentinel บนเครื่องผู้ดูแล
  (agent ไม่ตรวจจับเอง ไม่แก้ไขอะไรบน server - อ่าน log อย่างเดียว แล้วส่งบรรทัดใหม่ออกไป)

.DESCRIPTION
  ทดสอบการเชื่อมต่อ:
    powershell -ExecutionPolicy Bypass -File .\sentinel-agent.ps1 -Collector http://<IP เครื่องคุณ>:9100 -ApiKey <KEY> -Test

  รันดูหน้าจอ (กด Ctrl+C เพื่อหยุด):
    powershell -ExecutionPolicy Bypass -File .\sentinel-agent.ps1 -Collector http://<IP>:9100 -ApiKey <KEY>

  ติดตั้งให้รันเองตอนเปิดเครื่อง (ต้องเปิด PowerShell แบบ Administrator):
    powershell -ExecutionPolicy Bypass -File .\sentinel-agent.ps1 -Collector http://<IP>:9100 -ApiKey <KEY> -Install

  ถอนการติดตั้ง:
    powershell -ExecutionPolicy Bypass -File .\sentinel-agent.ps1 -Uninstall

  ถ้า server มีหลายเว็บใน IIS ให้ระบุ -Site "<ชื่อเว็บใน IIS>" หรือ -LogDir "C:\inetpub\logs\LogFiles\W3SVC2"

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
  [int]$IntervalSec = 5,
  [switch]$FromStart,
  [switch]$Install,
  [switch]$Uninstall,
  [switch]$Test
)

$ErrorActionPreference = 'Stop'
$AgentVersion = '1.1.0'
$TaskName = 'SentinelAgent'
$ScriptPath = $MyInvocation.MyCommand.Path
# ที่เก็บ config / state / log ของ agent — อยู่นอกโฟลเดอร์เว็บเสมอ
$DataDir = if ($env:SENTINEL_AGENT_HOME) { $env:SENTINEL_AGENT_HOME } else { Join-Path $env:ProgramData 'SentinelAgent' }
$InstalledScript = Join-Path $DataDir 'sentinel-agent.ps1'
$ConfigFile = Join-Path $DataDir 'sentinel-agent.config.json'
$StateFile = Join-Path $DataDir 'sentinel-agent.state.json'
$AgentLog = Join-Path $DataDir 'sentinel-agent.log'
if (-not (Test-Path $DataDir)) { New-Item -ItemType Directory -Path $DataDir -Force | Out-Null }
$MaxBatchLines = 500
$MaxReadBytes = 2MB

function Write-AgentLog([string]$Message, [string]$Level = 'INFO') {
  $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
  Write-Host $line
  try {
    if ((Test-Path $AgentLog) -and ((Get-Item $AgentLog).Length -gt 5MB)) { Remove-Item $AgentLog -Force }
    Add-Content -Path $AgentLog -Value $line -Encoding UTF8
  } catch { }
}

# ---------- uninstall ----------
if ($Uninstall) {
  $t = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
  if ($t) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Host "Removed scheduled task '$TaskName'."
  } else {
    Write-Host "Scheduled task '$TaskName' not found."
  }
  if (Test-Path $DataDir) {
    Remove-Item -Path $DataDir -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "Removed $DataDir (config, API key, state, log)."
  }
  return
}

# ---------- settings (parameters override the saved config file) ----------
$saved = @{}
if (Test-Path $ConfigFile) {
  $obj = Get-Content $ConfigFile -Raw | ConvertFrom-Json
  foreach ($p in $obj.PSObject.Properties) { $saved[$p.Name] = $p.Value }
}
if (-not $Collector) { $Collector = $saved['Collector'] }
if (-not $ApiKey) { $ApiKey = $saved['ApiKey'] }
if (-not $LogDir) { $LogDir = $saved['LogDir'] }
if (-not $Site) { $Site = $saved['Site'] }
if (-not $Name) { $Name = $saved['Name'] }
if (-not $Name) { $Name = $env:COMPUTERNAME }

if (-not $Collector -or -not $ApiKey) {
  Write-Host 'Missing -Collector and/or -ApiKey. Copy the command from the Sentinel dashboard ("Connect a server").' -ForegroundColor Yellow
  exit 1
}
$Collector = $Collector.TrimEnd('/')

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
      exit 1
    }
    throw "IIS site '$Site' not found."
  }
  $root = Join-Path $env:SystemDrive 'inetpub\logs\LogFiles'
  $dirs = @(Get-ChildItem $root -Directory -Filter 'W3SVC*' -ErrorAction SilentlyContinue)
  if ($dirs.Count -eq 1) { return $dirs[0].FullName }
  if ($dirs.Count -gt 1) {
    Write-Host "Several log folders found. Run again with -LogDir:" -ForegroundColor Yellow
    $dirs | ForEach-Object { Write-Host ("  -LogDir ""{0}""" -f $_.FullName) }
    exit 1
  }
  throw "No IIS log folder found under $root. Use -LogDir."
}

# ---------- HTTP ----------
function Send-Json([string]$Path, $Body) {
  $json = $Body | ConvertTo-Json -Depth 5 -Compress
  $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
  return Invoke-RestMethod -Method Post -Uri ($Collector + $Path) -Body $bytes `
    -ContentType 'application/json; charset=utf-8' -Headers @{ 'x-api-key' = $ApiKey } -TimeoutSec 20
}

$AgentInfo = @{ name = $Name; host = $env:COMPUTERNAME; version = $AgentVersion }

# ---------- install ----------
if ($Install) {
  $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  if (-not $isAdmin) { Write-Host 'Please run PowerShell as Administrator for -Install.' -ForegroundColor Yellow; exit 1 }
  $dir = Resolve-IisLogDir
  try {
    $null = Send-Json '/api/agent/heartbeat' @{ agent = $AgentInfo; status = @{ logDir = $dir; file = ''; backlogBytes = 0 } }
    Write-Host "Connected to Sentinel at $Collector" -ForegroundColor Green
  } catch {
    Write-Host "WARNING: cannot reach $Collector right now ($($_.Exception.Message)). Installing anyway; the agent will keep retrying." -ForegroundColor Yellow
  }
  # หยุดตัวเก่า (ถ้ามี) ก่อนอัปเดตไฟล์
  if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) { Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue; Start-Sleep -Seconds 2 }

  # คัดลอกตัวเองไปไว้ที่ ProgramData — task จะรันจากตรงนั้น ไม่ผูกกับโฟลเดอร์เว็บที่ถูก deploy ทับ
  if ([IO.Path]::GetFullPath($ScriptPath) -ne [IO.Path]::GetFullPath($InstalledScript)) {
    Copy-Item -Path $ScriptPath -Destination $InstalledScript -Force
  }
  @{ Collector = $Collector; ApiKey = $ApiKey; LogDir = $dir; Site = $Site; Name = $Name } | ConvertTo-Json | Set-Content -Path $ConfigFile -Encoding UTF8
  # จำกัดสิทธิ์ทั้งโฟลเดอร์ (มี API key) ให้เฉพาะ Administrators และ SYSTEM
  try { & icacls $DataDir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' /T | Out-Null } catch { }

  $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}"' -f $InstalledScript)
  $trigger = New-ScheduledTaskTrigger -AtStartup
  $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
  $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
  Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'Sentinel Agent: ships IIS logs to Sentinel' -Force | Out-Null
  Start-ScheduledTask -TaskName $TaskName
  Write-Host "Installed and started scheduled task '$TaskName' (runs at startup as SYSTEM)." -ForegroundColor Green
  Write-Host "Agent files: $DataDir  (outside the web folder - safe from deploys)"
  Write-Host "Agent log:   $AgentLog"
  return
}

# ---------- test ----------
if ($Test) {
  $dir = Resolve-IisLogDir
  try {
    $r = Send-Json '/api/agent/heartbeat' @{ agent = $AgentInfo; status = @{ logDir = $dir; file = ''; backlogBytes = 0 } }
    Write-Host "OK - Sentinel answered (agent name: $($r.name)). Log folder: $dir" -ForegroundColor Green
  } catch {
    Write-Host "FAILED - cannot reach $Collector : $($_.Exception.Message)" -ForegroundColor Red
    Write-Host 'Check: is the Sentinel app open, is "Receive data from servers" on, and does Windows Firewall on that PC allow port 9100?'
    exit 1
  }
  return
}

# ---------- run ----------
$mutex = New-Object System.Threading.Mutex($false, 'Global\SentinelAgent')
if (-not $mutex.WaitOne(0)) { Write-Host 'Another Sentinel Agent is already running on this server.'; exit 0 }

$dir = Resolve-IisLogDir
Write-AgentLog "Sentinel Agent $AgentVersion started. name=$Name collector=$Collector logDir=$dir"

$state = @{ file = $null; offset = [int64]0; fields = $null }
if (Test-Path $StateFile) {
  try {
    $s = Get-Content $StateFile -Raw | ConvertFrom-Json
    $state.file = $s.file; $state.offset = [int64]$s.offset; $state.fields = $s.fields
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

$lastBeat = [DateTime]::MinValue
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
      $backoff = 0

      # ไฟล์ปัจจุบันอ่านหมดแล้ว และมีไฟล์ของวันถัดไป -> ย้ายไปไฟล์นั้น (ทีละวัน)
      $next = if ($chunk.backlog -eq 0 -and $chunk.lines.Count -eq 0) { Get-NextLog $state.file } else { $null }
      if ($next) {
        $state.file = $next.FullName; $state.offset = [int64]0; $state.fields = $null
        Save-State
        Write-AgentLog "New log file: $($state.file)"
      }
    }

    if (((Get-Date) - $lastBeat).TotalSeconds -ge 60) {
      $null = Send-Json '/api/agent/heartbeat' @{ agent = $AgentInfo; status = @{ logDir = $dir; file = $state.file; backlogBytes = 0 } }
      $lastBeat = Get-Date
    }
  } catch {
    $backoff = [Math]::Min([Math]::Max($backoff * 2, 5), 120)
    Write-AgentLog ("{0} - retry in {1}s" -f $_.Exception.Message, $backoff) 'WARN'
    Start-Sleep -Seconds $backoff
    continue
  }
  Start-Sleep -Seconds $IntervalSec
}
