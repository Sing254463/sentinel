@echo off
rem Started by the scheduled task "Sentinel Server" (see install-server.ps1). %1 = full path of node.exe
rem Keeps Sentinel running: if it ever exits, start it again after 30 seconds.
rem Stopping the task (Stop-ScheduledTask "Sentinel Server") ends this loop together with Sentinel.
cd /d "%~dp0.."
for /l %%i in (0,0,1) do (
  "%~1" --disable-warning=ExperimentalWarning src\index.js >> data\sentinel.log 2>&1
  echo [run-server] Sentinel stopped - starting again in 30 seconds >> data\sentinel.log
  ping -n 31 127.0.0.1 >nul
)
