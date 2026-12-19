# Does the agent notice that real shadow copies of Windows were deleted?
. C:\t\common.ps1
$Base = 'http://127.0.0.1:9000'; $S = New-Object Microsoft.PowerShell.Commands.WebRequestSession
try {
  New-Item -ItemType Directory C:\sh,C:\iis,C:\sites\shop -Force | Out-Null
  '{"dashboard":{"host":"127.0.0.1","port":9000,"token":""},"ingest":{"apiKey":"sharedsharedsharedshared1234","sharedKey":true},"demoTarget":{"enabled":false},"collector":{"enabled":true,"host":"127.0.0.1","port":9100},"vulnFeed":{"enabled":false},"sigFeed":{"enabled":false},"kev":{"enabled":false}}' | Set-Content C:\sh\config.json -Encoding ascii
  $env:SENTINEL_HOME='C:\sh'; Start-Process C:\node\node.exe -ArgumentList '--disable-warning=ExperimentalWarning','C:\t\app\src\index.js' -RedirectStandardOutput "$O\srv.txt" -RedirectStandardError "$O\srverr.txt"
  for ($k=0;$k -lt 30;$k++){ Start-Sleep 1; try { $null=Get-Api '/api/auth'; break } catch {} }
  Set-Content C:\iis\u_ex261220.log '#Fields: date time s-ip cs-method cs-uri-stem'; Set-Content C:\sites\shop\web.config '<configuration></configuration>'

  $made=0; $drv='C:\'
  1..2 | ForEach-Object { $r=Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{Volume=$drv;Context='ClientAccessible'}; L "   create on $drv : $($r.ReturnValue)"; if($r.ReturnValue -eq 0){$made++}; Start-Sleep 3 }
  C 'two real shadow copies made' ($made -eq 2)
  if ($made) {
    # the agent ignores copies younger than one hour, so move the Sandbox clock
    Stop-Service vmictimesync,w32time -Force -ErrorAction SilentlyContinue
    Set-Date (Get-Date).AddHours(2) | Out-Null
    $p=Start-Process C:\t\app\agent\sentinel-agent.exe -ArgumentList '-Install','-Collector','http://127.0.0.1:9100','-ApiKey','sharedsharedsharedshared1234','-LogDir','C:\iis','-WebRoot','C:\sites\shop','-Name','SBX' -RedirectStandardOutput "$O\agent.txt" -PassThru -Wait
    C 'agent installed' ($p.ExitCode -eq 0)
    Start-Sleep 60; C 'no alert while the copies exist' ((Num 'ransom_shadow') -eq 0) "$(@(Get-CimInstance Win32_ShadowCopy).Count) copies, clock $(Get-Date)"
    $x=vssadmin.exe delete shadows /all /quiet; $t0=Get-Date; L "   vssadmin exit $LASTEXITCODE, left $(@(Get-CimInstance Win32_ShadowCopy).Count)"
    $e=@(); for($k=0;$k -lt 40 -and -not $e.Count;$k++){ Start-Sleep 5; $e=@(Ev 'ransom_shadow') }
    C 'deletion reported as critical' ($e.Count -eq 1 -and $e[0].severity -eq 'critical') "after $([int]((Get-Date)-$t0).TotalSeconds)s | $($e[0].evidence)"
    L (Get-Content C:\ProgramData\SentinelAgent\sentinel-agent.log -Raw)
  }
} catch { L "FAIL ERR $_ $($_.ScriptStackTrace)" }
Stop-Test
