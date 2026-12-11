@echo off
rem OpenViking watchdog -- windowless variant.
rem Launched by start-openviking-hidden.vbs (wscript //B) from the "OpenViking Autostart" task,
rem so no console window ever appears on the desktop. Logs are the only surface.
rem
rem Differences from the legacy start-openviking.cmd:
rem   1. Waits use ping instead of timeout. timeout /t fails (rc=125) in a windowless
rem      console, which would turn the crash-restart delay into a hot spin loop.
rem   2. ollama serve writes its Gin access log to logs/ollama.log instead of the
rem      (now invisible) console buffer.
setlocal EnableExtensions
chcp 65001 >nul
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
set "PYTHONUNBUFFERED=1"
set "OLLAMA_HOST=127.0.0.1:21434"
rem Keep the embedding model resident so recall never pays a 4s cold load.
rem 30m covers a working session and still frees ~1.2 GB VRAM after idle.
set "OLLAMA_KEEP_ALIVE=30m"
set "HOME_DIR=%USERPROFILE%\.openviking"
set "SERVER=%HOME_DIR%\venv\Scripts\openviking-server.exe"
set "OLLAMA=%LOCALAPPDATA%\Programs\Ollama\ollama.exe"
set "LOG_DIR=%HOME_DIR%\logs"
set "LOG=%LOG_DIR%\server.log"
set "OLLAMA_LOG=%LOG_DIR%\ollama.log"
set "LIFECYCLE_LOG=%LOG_DIR%\lifecycle.jsonl"
set "DATA_DIR=%HOME_DIR%\data-qwen06b"
set "HEALTH=http://127.0.0.1:19330/health"
if not exist "%LOG_DIR%" mkdir "%LOG_DIR%"

rem One task owns one watchdog; if a healthy server exists, do nothing.
curl.exe -fsS --max-time 3 "%HEALTH%" >nul 2>&1
if not errorlevel 1 exit /b 0

:watchdog
rem Rotate logs near 4MB so the tail stays readable.
if exist "%LOG%" for %%A in ("%LOG%") do if %%~zA GTR 4194304 move /y "%LOG%" "%LOG%.old" >nul 2>&1
if exist "%OLLAMA_LOG%" for %%A in ("%OLLAMA_LOG%") do if %%~zA GTR 4194304 move /y "%OLLAMA_LOG%" "%OLLAMA_LOG%.old" >nul 2>&1
rem Ensure the Ollama API exists; the tray app can run without ollama serve.
curl.exe -fsS --max-time 3 http://127.0.0.1:21434/api/version >nul 2>&1
if errorlevel 1 (
  call :wait_nvidia_ready
  echo [%date% %time%] Ollama API unavailable; starting ollama serve.>>"%LOG_DIR%\ollama-boot.log"
  rem Spawn ollama serve in an isolated console/group (CREATE_NO_WINDOW|CREATE_NEW_PROCESS_GROUP) so Ollama updater CTRL_C_EVENT cannot deadlock this watchdog; mute stdout and append stderr to ollama.log.
  "%HOME_DIR%\venv\Scripts\python.exe" -c "import subprocess,sys; f=open(sys.argv[2],'ab'); subprocess.Popen([sys.argv[1],'serve'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=f,creationflags=0x08000200,close_fds=True); f.close()" "%OLLAMA%" "%OLLAMA_LOG%"
  ping -n 16 127.0.0.1 >nul
  goto watchdog
)

rem Avoid a duplicate if another launcher brought the server up meanwhile.
curl.exe -fsS --max-time 3 "%HEALTH%" >nul 2>&1
if not errorlevel 1 exit /b 0

rem Clear a data-dir lock left by a recycled PID after reboot (crash-loop guard).
"%HOME_DIR%\venv\Scripts\python.exe" "%HOME_DIR%\ov_stale_lock_clean.py" >nul 2>&1
if not exist "%DATA_DIR%\.openviking.pid" if exist "%DATA_DIR%\.openviking.lock" del /f /q "%DATA_DIR%\.openviking.lock" >nul 2>&1

echo [%date% %time%] Starting OpenViking watchdog instance.>>"%LOG%"
rem One run through the lifecycle wrapper: real child PID, exact exit code and
rem monotonic uptime land in lifecycle.jsonl (metadata only, no server output).
rem --entry-point runs the installed console script with python -u -X faulthandler,
rem so the server process (not just this wrapper) gets those flags.
"%HOME_DIR%\venv\Scripts\python.exe" -u -X faulthandler "%HOME_DIR%\ov_lifecycle.py" --log "%LIFECYCLE_LOG%" --health-url "%HEALTH%" --health-grace-s 150 --health-max-failures 4 --data-lock "%DATA_DIR%\.openviking.lock" --entry-point openviking-server >>"%LOG%" 2>&1
set "RC=%ERRORLEVEL%"
echo [%date% %time%] OpenViking exited with code %RC%; restarting in 10 seconds.>>"%LOG%"
ping -n 11 127.0.0.1 >nul
goto watchdog

:wait_nvidia_ready
where nvidia-smi >nul 2>&1
if errorlevel 1 goto :eof
nvidia-smi -L >nul 2>&1
if not errorlevel 1 goto :eof
echo [%date% %time%] Waiting for NVIDIA GPU driver before starting ollama serve.>>"%LOG_DIR%\ollama-boot.log"
for /L %%I in (1,1,10) do (
  ping -n 4 127.0.0.1 >nul
  nvidia-smi -L >nul 2>&1
  if not errorlevel 1 (
    ping -n 4 127.0.0.1 >nul
    goto :eof
  )
)
echo [%date% %time%] NVIDIA driver not ready after 30s; starting ollama serve anyway.>>"%LOG_DIR%\ollama-boot.log"
goto :eof
