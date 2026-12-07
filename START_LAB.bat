@echo off
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (echo Python 3 is required. Install from python.org and retry. & pause & exit /b 1)
if not exist .venv (
 python -m venv .venv
)
call .venv\Scripts\activate.bat
python -m pip install -r app\requirements.txt
if errorlevel 1 (echo Dependency installation failed. & pause & exit /b 1)
start "SOC Lab Dashboard" cmd /k "cd /d %~dp0 && .venv\Scripts\python.exe app\server.py"
timeout /t 3 >nul
start http://127.0.0.1:8090
echo Dashboard started. Run GENERATE_EVENTS.bat to populate it.
pause
