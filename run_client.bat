@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

echo ==================================================
echo   CrossFlow - Sub PC (Client) Launcher
echo ==================================================

if not exist ".venv\Scripts\python.exe" (
    echo [1/2] Creating Python virtual environment ^(.venv^)...
    python -m venv .venv
    if errorlevel 1 (
        echo [ERROR] Python 3.11+ is required. Please install Python and add it to PATH.
        pause
        exit /b 1
    )
)

".venv\Scripts\python.exe" -c "import PyQt6, cryptography" >nul 2>&1
if errorlevel 1 (
    echo [2/2] Installing dependencies from requirements.txt...
    ".venv\Scripts\pip.exe" install -r requirements.txt
    if errorlevel 1 (
        echo [ERROR] Failed to install dependencies.
        pause
        exit /b 1
    )
)

echo Starting CrossFlow Client...
".venv\Scripts\python.exe" client_windows\main_client.py %*
if errorlevel 1 pause
endlocal
