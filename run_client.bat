@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [1/2] Creating Python virtual environment ^(.venv^)...
    python -m venv .venv
    if errorlevel 1 (
        echo [ERROR] Python 3.11+ is required. Please install Python and add it to PATH.
        pause
        exit /b 1
    )
)

".venv\Scripts\python.exe" -c "import cryptography" >nul 2>&1
if errorlevel 1 (
    echo [2/2] Installing dependencies from requirements.txt...
    ".venv\Scripts\pip.exe" install -r requirements.txt
    if errorlevel 1 (
        echo [ERROR] Failed to install dependencies.
        pause
        exit /b 1
    )
)

REM Launch silently via pythonw.exe (no lingering black console window; runs in System Tray)
if exist ".venv\Scripts\pythonw.exe" (
    start "" ".venv\Scripts\pythonw.exe" client_windows\main_client.py %*
) else (
    start "" ".venv\Scripts\python.exe" client_windows\main_client.py %*
)
endlocal
