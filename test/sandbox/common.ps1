# Shared by the Windows Sandbox tests. They install to C:\Sentinel, delete shadow copies and shut Windows down,
# so they refuse to run anywhere else. Start them with: npm run test:sandbox
if ($env:USERNAME -ne 'WDAGUtilityAccount') { Write-Host 'Windows Sandbox only - use: npm run test:sandbox'; exit 1 }
$I = 'C:\t\in'; $O = 'C:\t\out'
$V = Get-Content "$I\versions.json" -Raw | ConvertFrom-Json   # app, agent = this version; oldApp, oldAgent = the one to update from
$H = @{ 'x-sentinel-csrf' = '1' }; $PW = 'Correct-Horse-9'     # test account inside the Sandbox only
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function L($m) { "$m" | Add-Content "$O\result.txt" -Encoding utf8 }
function C($n, $ok, $x = '') { L ("{0}  {1}  {2}" -f $(if ($ok) { 'PASS' } else { 'FAIL' }), $n, $x) }
function Stop-Test { 'DONE' | Set-Content "$O\done.txt"; Start-Sleep 2; Stop-Computer -Force }

function Wait-Web { $a = $null; for ($k = 0; $k -lt 90 -and -not $a; $k++) { Start-Sleep 1; try { $a = Invoke-RestMethod "$Base/api/auth" -TimeoutSec 3 } catch {} }; $a }
function Login($p) {
  $r = Invoke-WebRequest "$Base/api/login" -UseBasicParsing -Method Post -Headers $H -ContentType application/json -Body (@{ username = 'admin'; password = $p } | ConvertTo-Json)
  $script:cookie = [string]$r.Headers['Set-Cookie']; $kv = $script:cookie.Split(';')[0].Split('=', 2)
  $script:S = New-Object Microsoft.PowerShell.Commands.WebRequestSession
  $script:S.Cookies.Add((New-Object Net.Cookie($kv[0], $kv[1], '/', ([Uri]$Base).Host)))
}
function Set-FirstPassword($old) { Login $old; $null = Post-Api '/api/me/password' @{ current = $old; next = $PW }; Login $PW }
function Get-Api($p) { Invoke-RestMethod "$Base$p" -Headers $H -WebSession $S }
function Post-Api($p, $b) { Invoke-RestMethod "$Base$p" -Method Post -Headers $H -WebSession $S -ContentType application/json -Body ($b | ConvertTo-Json) }
function Ev($t) { @((Get-Api "/api/events?range=24h&type=$t").rows | Where-Object { $_ }) }
function Num($t) { @(Ev $t).Count }
function Wait-Ev($t, $sec) { $e = @(); for ($k = 0; $k -lt $sec; $k += 5) { $e = @(Ev $t); if ($e.Count) { break }; Start-Sleep 5 }; $e }
function Agent { @((Get-Api '/api/collector').agents)[0] }
function Wait-Agent($cond) { for ($k = 0; $k -lt 40; $k++) { Start-Sleep 3; $g = Agent; if ($g -and (& $cond $g)) { break } }; $g }
function Inst($more) {
  $x = powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Sentinel\server\install-server.ps1 @more 2>&1 | Out-String
  $x | Add-Content "$O\install.txt"; $script:out = $x; $LASTEXITCODE
}
function RunA($exe, $a, $in) {
  $q = @{ FilePath = $exe; RedirectStandardOutput = "$O\x.txt"; RedirectStandardError = "$O\xe.txt"; PassThru = $true; Wait = $true }
  if ($a) { $q.ArgumentList = $a }; if ($in) { $q.RedirectStandardInput = $in }
  $p = Start-Process @q; "--- $a" | Add-Content "$O\agent.txt"; Get-Content "$O\x.txt", "$O\xe.txt" | Add-Content "$O\agent.txt"; $p.ExitCode
}
