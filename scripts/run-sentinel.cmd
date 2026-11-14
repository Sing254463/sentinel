@echo off
rem ใช้รัน Sentinel บน Windows Server (เช่น ผ่าน Task Scheduler ตอนเปิดเครื่อง)
rem ถ้าติดตั้ง Node 22.13+ ไว้คนละที่กับ Node ของเว็บ ให้ตั้ง SENTINEL_NODE ชี้ไปที่ node.exe ตัวนั้น
cd /d "%~dp0.."
if not exist data mkdir data
set "NODE=%SENTINEL_NODE%"
if "%NODE%"=="" set "NODE=node"
"%NODE%" --disable-warning=ExperimentalWarning src\index.js >> data\sentinel.log 2>&1
