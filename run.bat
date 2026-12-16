@echo off
setlocal enabledelayedexpansion

cd /d "%~dp0backend"
if errorlevel 1 (
    echo [ERROR] Could not locate backend directory.
    pause
    exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
    echo [INFO] Creating Python virtual environment in backend\.venv...
    where py >nul 2>&1
    if %errorlevel%==0 (
        py -3 -m venv .venv
    ) else (
        python -m venv .venv
    )
    if errorlevel 1 (
        echo [ERROR] Failed to create Python virtual environment. Ensure Python 3.11+ is installed.
        pause
        exit /b 1
    )
    echo [INFO] Installing backend dependencies from requirements.txt...
    ".venv\Scripts\python.exe" -m pip install --upgrade pip
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt
    if errorlevel 1 (
        echo [ERROR] Failed to install backend dependencies.
        pause
        exit /b 1
    )
) else (
    ".venv\Scripts\python.exe" -c "import fastapi, uvicorn" >nul 2>&1
    if errorlevel 1 (
        echo [INFO] Installing missing backend dependencies...
        ".venv\Scripts\python.exe" -m pip install -r requirements.txt
        if errorlevel 1 (
            echo [ERROR] Failed to install backend dependencies.
            pause
            exit /b 1
        )
    )
)

echo.
echo [INFO] Starting SecureMailScope FastAPI backend on http://127.0.0.1:8000
echo [INFO] Swagger API Docs: http://127.0.0.1:8000/docs
echo [INFO] Chrome/Edge MV3 Extension folder: %~dp0extension
echo.

start "" http://127.0.0.1:8000
".venv\Scripts\python.exe" -m uvicorn app.main:app --host 127.0.0.1 --port 8000