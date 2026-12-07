@echo off
cd /d "%~dp0"
if exist .venv\Scripts\python.exe (
 .venv\Scripts\python.exe scripts\generate_events.py --scenario all
 .venv\Scripts\python.exe app\detector.py
) else (
 python scripts\generate_events.py --scenario all
 python app\detector.py
)
echo Refresh http://127.0.0.1:8090
pause
