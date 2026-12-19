# First install on a clean machine over HTTPS, the customer agent exe, crashes, uninstall, move to a new machine
. C:\t\common.ps1
$Base = 'https://localhost:9000'
try {
  Import-Certificate $I\cert.pem -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
  New-Item -ItemType Directory C:\nodejs,C:\certs | Out-Null; Copy-Item "$I\cert.pem","$I\key.pem" C:\certs\
  Expand-Archive "$I\Sentinel-Web-$($V.app).zip" C:\; Rename-Item "C:\Sentinel-Web-$($V.app)" Sentinel
  $tls=@('-CertFile','C:\certs\cert.pem','-KeyFile','C:\certs\key.pem','-PublicUrl','https://localhost:9100')

  $c=Inst $tls; C 'no Node.js: clear message, nothing installed' ($c -ne 0 -and $out -match 'Node.js not found') "exit $c"
  Copy-Item C:\node\node.exe C:\nodejs\; $env:PATH="C:\nodejs;C:\node;$env:PATH"
  $c=Inst @(); C 'no certificate: refused with a clear message' ($c -ne 0 -and $out -match 'HTTPS is required') "exit $c"
  $c=Inst @('-CertFile','C:\certs\nope.pem','-KeyFile','C:\certs\key.pem'); C 'wrong certificate path: refused' ($c -ne 0) "exit $c"
  C 'refused installs left no task' (-not (Get-ScheduledTask 'Sentinel Server' -ErrorAction SilentlyContinue))

  $c=Inst $tls; $a=Wait-Web; C 'fresh install over HTTPS' ($c -eq 0 -and $a.version -eq $V.app -and $a.serverMode) "exit $c v$($a.version)"
  $pw1=[regex]::Match($out,'password:\s+(\S+)').Groups[1].Value; C 'first admin password shown' ([bool]$pw1)
  $t=Get-ScheduledTask 'Sentinel Server'; C 'starts at boot as SYSTEM' ($t.Principal.UserId -match 'SYSTEM' -and @($t.Triggers | ForEach-Object { $_.CimClass.CimClassName }) -contains 'MSFT_TaskBootTrigger')
  C 'two firewall rules' (@(Get-NetFirewallRule -DisplayName 'Sentinel *').Count -eq 2)
  foreach($p in 'data','config.json'){ $w=(Get-Acl "C:\Sentinel\$p").Access | ForEach-Object { $_.IdentityReference.Value } | Where-Object { $_ -notmatch 'Administrators|SYSTEM' }; C "$p readable only by Administrators + SYSTEM" (-not $w) "$w" }
  $w=@(Get-ChildItem C:\Sentinel -Recurse -Force | Where-Object { (Get-Acl $_.FullName).Access | Where-Object { $_.IdentityReference.Value -notmatch 'Administrators|SYSTEM' } }); C 'no program file open to normal users' ($w.Count -eq 0) "$($w.Count) $($w[0].FullName)"
  Set-FirstPassword $pw1
  C 'login works, cookie Secure + HttpOnly' ($cookie -match 'Secure' -and $cookie -match 'HttpOnly')
  C 'first password file removed' (-not (Test-Path C:\Sentinel\initial-admin-password.txt))

  # the ready-made agent exe, started the way a double-click starts it
  $key=(Post-Api '/api/keys' @{customer='Acme';label=''}).key
  New-Item -ItemType Directory C:\inetpub\logs\LogFiles\W3SVC1,C:\sites\shop -Force | Out-Null; Set-Content C:\sites\shop\web.config '<configuration></configuration>'
  Set-Content C:\inetpub\logs\LogFiles\W3SVC1\u_ex261220.log '#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status'
  (New-Object Net.WebClient).DownloadFile("$Base/agent/sentinel-agent.exe",'C:\plain.exe') 2>$null
  if(-not (Test-Path C:\plain.exe) -or (Get-Item C:\plain.exe).Length -lt 10000){ Invoke-WebRequest "$Base/agent/sentinel-agent.exe" -WebSession $S -UseBasicParsing -OutFile C:\plain.exe }
  node C:\t\overlay.mjs C:\plain.exe C:\agent-acme.exe https://localhost:9100 $key Acme | Out-Null
  $x=RunA 'C:\agent-acme.exe' $null "$I\enter.txt"; $g=Wait-Agent { param($q) $q.online -and $null -ne $q.ransom }
  C 'double-click install: agent online over HTTPS' ($x -eq 0 -and $g.online -and $g.version -eq $V.agent) "exit $x $($g.name) v$($g.version)"
  $x=RunA 'C:\agent-acme.exe' @('-Install','-WebRoot','C:\sites\shop','-NoRansom'); $g=Wait-Agent { param($q) $q.ransom -eq $false }
  C 'reinstall over it with -NoRansom' ($x -eq 0 -and $g.ransom -eq $false -and $g.online) "exit $x ransom=$($g.ransom)"
  $x=RunA 'C:\agent-acme.exe' @('-Install','-WebRoot','C:\sites\shop'); Start-Sleep 20; $g=Agent
  C 'plain reinstall keeps the opt-out' ($x -eq 0 -and $g.online -and $g.ransom -eq $false) "exit $x ransom=$($g.ransom)"
  $x=RunA 'C:\agent-acme.exe' @('-Uninstall'); $x=RunA 'C:\agent-acme.exe' @('-Install','-WebRoot','C:\sites\shop'); $g=Wait-Agent { param($q) $q.ransom -eq $true }
  C 'uninstall + install turns the signals back on' ($x -eq 0 -and $g.ransom -eq $true -and $g.online) "exit $x ransom=$($g.ransom)"
  C 'one agent in the list, one agent task' (@((Get-Api '/api/collector').agents).Count -eq 1 -and @(Get-ScheduledTask SentinelAgent).Count -eq 1)
  $pid1=@(Get-CimInstance Win32_Process | Where-Object { $_.Name -eq 'powershell.exe' -and $_.CommandLine -match 'ProgramData\\SentinelAgent' }); C 'exactly one agent process' ($pid1.Count -eq 1) "$($pid1.Count)"
  if($pid1.Count){ Stop-Process -Id $pid1[0].ProcessId -Force; Start-Sleep 75; $p2=@(Get-CimInstance Win32_Process | Where-Object { $_.Name -eq 'powershell.exe' -and $_.CommandLine -match 'ProgramData\\SentinelAgent' }); C 'agent restarts by itself after a crash' ($p2.Count -eq 1 -and $p2[0].ProcessId -ne $pid1[0].ProcessId) }
  $n=@(Get-CimInstance Win32_Process -Filter "Name='node.exe'"); if($n.Count){ Stop-Process -Id $n[0].ProcessId -Force; $t0=Get-Date; Start-Sleep 2; $a=Wait-Web; L "   back after $([int]((Get-Date)-$t0).TotalSeconds)s"; C 'Sentinel server restarts by itself after a crash' ($a.version -eq $V.app) }

  # reinstall, then remove everything
  $c=Inst $tls; $a=Wait-Web; Login $PW; C 'installer can be run again, data kept' ($c -eq 0 -and (Agent).name -match 'Acme') "exit $c"
  C 'exactly one Sentinel running' (@(Get-Process node).Count -eq 1)
  Stop-ScheduledTask 'Sentinel Server'; Start-Sleep 45; C 'stopping the task really stops it (no revival during an update)' (@(Get-Process node -ErrorAction SilentlyContinue).Count -eq 0); Start-ScheduledTask 'Sentinel Server'; $a=Wait-Web
  C 'no false ransomware signal after all of this' ((Num 'ransom_shadow') -eq 0 -and (Num 'ransom_files') -eq 0 -and (Num 'ransom_note') -eq 0)
  $b=Post-Api '/api/backup/run' @{}; $before=(Get-Api '/api/events?range=24h').total
  $x=RunA 'C:\agent-acme.exe' @('-Uninstall'); Start-Sleep 3; C 'each uninstall raised one alert (2 in all)' ((Num 'agent_removed') -eq 2) "$(Num 'agent_removed')"
  C 'agent uninstalled cleanly' ($x -eq 0 -and -not (Test-Path C:\ProgramData\SentinelAgent) -and -not (Get-ScheduledTask SentinelAgent -ErrorAction SilentlyContinue))
  L ('log problems: ' + ((Get-Content C:\Sentinel\data\sentinel.log | Select-String 'Error|SQLITE|EPERM|EACCES|EADDRINUSE|Unhandled') -join ' | '))
  $c=Inst @('-Uninstall'); Start-Sleep 3; $a=$null; try { $a=Invoke-RestMethod "$Base/api/auth" -TimeoutSec 3 } catch {}
  C 'server uninstalled, data kept' ($c -eq 0 -and -not $a -and -not (Get-ScheduledTask 'Sentinel Server' -ErrorAction SilentlyContinue) -and -not (Get-NetFirewallRule -DisplayName 'Sentinel *' -ErrorAction SilentlyContinue) -and (Test-Path C:\Sentinel\data\sentinel.db))

  # move to a new machine: new folder + backup + --config
  Expand-Archive "$I\Sentinel-Web-$($V.app).zip" C:\new; Set-Location "C:\new\Sentinel-Web-$($V.app)"
  $x=(npm.cmd run restore -- (Join-Path $b.dir $b.last.file) --config) -join "`n"; C 'new machine: restore with --config' ($LASTEXITCODE -eq 0 -and (Test-Path .\config.json) -and (Test-Path .\data\sentinel.db)) $x
  $x=powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\server\install-server.ps1 @tls 2>&1 | Out-String; $x | Add-Content "$O\install.txt"; $c=$LASTEXITCODE
  $a=Wait-Web; Login $PW; $after=(Get-Api '/api/events?range=24h').total
  C 'new machine: runs on the restored data, same login' ($c -eq 0 -and $a.version -eq $V.app -and $before -gt 0 -and $after -ge $before -and (Num 'agent_removed') -eq 1) "events before=$before after=$after removed=$(Num 'agent_removed')"
  C 'new machine: customer key kept' (((Get-Api '/api/keys')|ConvertTo-Json -Depth 5) -match 'Acme')
} catch { L "FAIL ERR $_ $($_.ScriptStackTrace)" }
Copy-Item C:\Sentinel\data\sentinel.log "$O\" -ErrorAction SilentlyContinue
Stop-Test
