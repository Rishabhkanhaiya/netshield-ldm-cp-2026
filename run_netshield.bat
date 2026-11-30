@echo off
setlocal enabledelayedexpansion
title NetShield - LDM Real-Time x86-64 Packet Inspection Engine

echo =====================================================================
echo  NETSHIELD: Real-Time Packet Sniffer ^& Anomaly Engine
echo  Logic Design ^& Microprocessor Engineering Project
echo  Core: Real x86-64 NASM Assembly (Win64 ABI) + C11
echo =====================================================================
echo.

cd /d "%~dp0"

:: 1. Detect Python
set PYTHON_EXE=
for %%P in (
    "C:\Users\%USERNAME%\AppData\Local\Programs\Python\Python311\python.exe"
    "C:\Program Files\Python311\python.exe"
    "python.exe"
    "py.exe"
) do (
    if exist %%P (
        set "PYTHON_EXE=%%~P"
        goto :python_found
    )
)

:python_found
if "%PYTHON_EXE%"=="" (
    set "PYTHON_EXE=python"
)
echo [*] Using Python: %PYTHON_EXE%

:: 2. Check and Compile Engine if needed
if not exist "netshield\engine\netshield_engine.exe" (
    echo [*] Compiling x86-64 NASM assembly and C11 engine...
    cd netshield\engine
    call make
    if not exist "netshield_engine.exe" (
        echo [!] Failed to compile engine. Please inspect GCC/NASM installation.
        pause
        exit /b 1
    )
    cd ..\..
    echo [*] NetShield engine compiled successfully.
) else (
    echo [*] NetShield x86-64 engine binary ready.
)

:: 3. Launch Backend in new window
echo [*] Starting FastAPI Telemetry Bridge on http://localhost:8000...
start "NetShield Backend" /min cmd /c "cd /d ""%~dp0netshield\backend"" && ""%PYTHON_EXE%"" main.py"

:: 4. Launch Frontend
echo [*] Starting Vite React Monochrome Dashboard on http://localhost:5173...
start "NetShield Frontend" cmd /c "cd /d ""%~dp0netshield\frontend"" && npm run dev"

:: 5. Open Browser
echo [*] Launching browser...
timeout /t 3 /nobreak >nul
start http://localhost:5173

echo.
echo =====================================================================
echo  NetShield is LIVE!
echo  - Dashboard: http://localhost:5173
echo  - Telemetry API: http://localhost:8000/docs
echo  - WebSocket Stream: ws://localhost:8000/ws/telemetry
echo =====================================================================
echo  Press any key in this window to exit launcher (services remain running).
pause >nul
