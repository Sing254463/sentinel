# Update from the previous release following docs/web-install.md, silent agent, uninstall, restore, portable app
. C:\t\common.ps1
$Base = 'http://127.0.0.1:9000'; $agentExe = 'C:\Sentinel\agent\sentinel-agent.exe'
$proxy = @('-BehindProxy', '-PublicUrl', 'https://sentinel.example.com:9100')
try {
  New-Item -ItemType Directory C:\nodejs | Out-Null; Copy-Item C:\node\node.exe C:\nodejs\; $env:PATH="C:\nodejs;C:\node;$env:PATH"; L "node $(node -v)"
  Expand-Archive "$I\Sentinel-Web-$($V.oldApp).zip" C:\; Rename-Item "C:\Sentinel-Web-$($V.oldApp)" Sentinel
  $c = Inst $proxy; $a = Wait-Web; C "Web $($V.oldApp) installed" ($c -eq 0 -and $a.version -eq $V.oldApp) "exit $c v$($a.version)"
  $pw1=(((Get-Content C:\Sentinel\initial-admin-password.txt) -match 'password:')[0] -replace '.*password:\s*','').Trim()
  Set-FirstPassword $pw1
  $key=(Post-Api '/api/keys' @{customer='Acme';label=''}).key
  New-Item -ItemType Directory C:\iis,C:\sites\shop -Force | Out-Null
  Set-Content C:\iis\u_ex261219.log '#Fields: date time s-ip cs-method cs-uri-stem'
  Set-Content C:\sites\shop\web.config '<configuration></configuration>'
  $x=RunA $agentExe @('-Install','-Collector','http://127.0.0.1:9100','-ApiKey',$key,'-LogDir','C:\iis','-WebRoot','C:\sites\shop','-Name','SBX')
  for($k=0;$k -lt 20;$k++){ Start-Sleep 3; $g=Agent; if($g.online){break} }
  C "agent $($V.oldAgent) installed + online" ($x -eq 0 -and $g.online -and $g.version -eq $V.oldAgent) "exit $x v$($g.version)"

  # update following docs/web-install.md section 6
  Stop-ScheduledTask 'Sentinel Server'; Expand-Archive "$I\Sentinel-Web-$($V.app).zip" C:\sentinel-new; robocopy "C:\sentinel-new\Sentinel-Web-$($V.app)" C:\Sentinel /E | Out-Null
  $c = Inst $proxy; Start-Sleep 3; $a = Wait-Web; C "updated to $($V.app) following the manual" ($c -eq 0 -and $a.version -eq $V.app) "exit $c v$($a.version)"
  Login $PW; C 'customer key kept' (((Get-Api '/api/keys')|ConvertTo-Json -Depth 5) -match 'Acme')
  $x=RunA $agentExe @('-Install'); for($k=0;$k -lt 30;$k++){ Start-Sleep 3; $g=Agent; if($g.online -and $g.version -eq $V.agent -and $null -ne $g.ransom){break} }
  C "agent $($V.oldAgent) to $($V.agent) with -Install only" ($x -eq 0 -and $g.version -eq $V.agent -and $g.ransom -eq $true) "exit $x v$($g.version) ransom=$($g.ransom)"
  C 'upgrade raised no removed/silent alert' (@(Ev 'agent_removed').Count -eq 0 -and @(Ev 'agent_silent').Count -eq 0)

  # agent goes silent, then comes back
  $g=Get-Api '/api/alerts'; $null=Post-Api '/api/alerts' @{minSeverity=$g.minSeverity;cooldownSec=$g.cooldownSec;agentSilentMin=3}
  Disable-ScheduledTask SentinelAgent | Out-Null; Stop-ScheduledTask SentinelAgent; $t0=Get-Date; $e=@(Wait-Ev 'agent_silent' 330)
  C 'agent stopped: silent alert' ($e.Count -eq 1 -and $e[0].severity -eq 'high') "after $([int]((Get-Date)-$t0).TotalSeconds)s"
  Enable-ScheduledTask SentinelAgent | Out-Null; Start-ScheduledTask SentinelAgent; $e=@(Wait-Ev 'agent_back' 90); C 'agent started: back' ($e.Count -eq 1)
  Start-Sleep 130; C 'idle server: no false ransomware signal' (@(Ev 'ransom_shadow').Count + @(Ev 'ransom_files').Count + @(Ev 'ransom_note').Count -eq 0)
  L (Get-Content C:\ProgramData\SentinelAgent\sentinel-agent.log -Raw)

  # backup, uninstall, restore
  $b=Post-Api '/api/backup/run' @{}; C 'backup as SYSTEM' ($b.last.events -gt 0) "$($b.last.file) $($b.last.size) bytes"
  $x=RunA $agentExe @('-Uninstall'); $e=@(Wait-Ev 'agent_removed' 30)
  C 'uninstall reported with the account name' ($e.Count -eq 1 -and $e[0].evidence -match [regex]::Escape($env:USERNAME)) "exit $x"
  C 'uninstall left nothing' (-not (Test-Path C:\ProgramData\SentinelAgent) -and -not (Get-ScheduledTask SentinelAgent -ErrorAction SilentlyContinue))
  Set-Location C:\Sentinel; Stop-ScheduledTask 'Sentinel Server'; Start-Sleep 4
  $x=(npm.cmd run restore) -join "`n"; C 'npm run restore lists backups' ($x -match [regex]::Escape($b.last.file))
  $x=(npm.cmd run restore -- $b.last.file) -join "`n"; C 'npm run restore works' ($LASTEXITCODE -eq 0) $x
  $x=(npm.cmd run user -- 2fa-off admin) -join "`n"; L "2fa-off: $x"
  Start-ScheduledTask 'Sentinel Server'; $a=Wait-Web; Login $PW
  C 'server runs on the restored data' ($a.version -eq $V.app -and @(Ev 'agent_removed').Count -eq 0 -and @(Ev 'agent_silent').Count -eq 1)
  C 'program folder closed to normal users after the update' (-not ((icacls C:\Sentinel\src\index.js) -match 'Users')) ((icacls C:\Sentinel\src\index.js) -join ' | ')
  Stop-Process -Name node -Force; Start-Sleep 2; $a=Wait-Web; C 'restarts by itself after a crash' ($a.version -eq $V.app)
} catch { L "FAIL ERR $_ $($_.ScriptStackTrace)" }
Stop-ScheduledTask 'Sentinel Server' -ErrorAction SilentlyContinue; Start-Sleep 3; Get-Process node -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 2
Copy-Item "$I\Sentinel-$($V.app)-portable.exe" C:\Users\Public\; Start-Process "C:\Users\Public\Sentinel-$($V.app)-portable.exe"
$a=Wait-Web; C "portable $($V.app) opens" ($a.version -eq $V.app -and -not $a.serverMode) "v$($a.version)"
try { $b=Invoke-RestMethod http://127.0.0.1:9000/api/backup/run -Method Post -Headers $H -ContentType application/json -Body '{}'; C 'portable: backup works' ($b.last.file -and (Test-Path (Join-Path $b.dir $b.last.file))) "$($b.dir) $($b.last.file)" } catch { L "FAIL portable backup $_" }
Stop-Test
