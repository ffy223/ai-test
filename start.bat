@echo off
cd /d %~dp0
set PYTHONIOENCODING=utf-8

REM Use full path to avoid PATH/WindowsApps stub issues
set PY=C:\Program Files\Python313\python.exe
if not exist "%PY%" set PY=python

echo ========================================
echo  AI Large Model Security Detection System
echo  Personal Edition
echo ========================================
echo.

"%PY%" --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python not found. Please install Python 3.8+.
    pause
    exit /b 1
)

"%PY%" -c "import flask, openpyxl, docx, requests" >nul 2>&1
if errorlevel 1 (
    echo [1/2] Installing dependencies...
    "%PY%" -m pip install flask openpyxl python-docx requests
    if errorlevel 1 (
        echo [ERROR] Dependency install failed. Please check network.
        pause
        exit /b 1
    )
) else (
    echo [1/2] Dependencies ready.
)

echo [2/2] Starting service...
echo.
echo Please open in browser: http://127.0.0.1:5000
echo Close this window to stop the service.
echo ========================================
echo.

"%PY%" server\app.py

echo.
echo [INFO] Service stopped.
pause