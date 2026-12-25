@echo off
rem Opens the Blue Team dashboard in the browser, and starts it first if it is not running.
title Blue Team dashboard
cd /d "%~dp0"
curl -fs http://127.0.0.1:8501/_stcore/health >nul 2>&1
if not errorlevel 1 (
    start "" http://127.0.0.1:8501
    exit /b
)
echo The dashboard is starting. Keep this window open, closing it stops the dashboard.
start "" /b cmd /c "timeout /t 6 /nobreak >nul & start http://127.0.0.1:8501"
".venv\Scripts\python.exe" -m streamlit run dashboard.py --server.headless true --server.address 127.0.0.1 --server.port 8501
pause
