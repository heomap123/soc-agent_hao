@echo off
setlocal EnableExtensions EnableDelayedExpansion

cd /d "%~dp0"

set "PORT=8000"
set "EXTRA_ARGS="

for %%A in (%*) do (
    if /I "%%~A"=="--no-browser" (
        set "EXTRA_ARGS=!EXTRA_ARGS! --no-browser"
    ) else (
        echo %%~A| findstr /R "^[0-9][0-9]*$" >nul && set "PORT=%%~A"
    )
)

echo ============================================================================
echo   SOC-AGENT -- 1-CLICK OFFLINE DEMO (S2 / S7 / R8)
echo ============================================================================

if not exist ".venv\Scripts\soc-agent.exe" (
    echo [INFO] Environment not initialized yet. Running setup.bat automatically ...
    call "%~dp0setup.bat" --no-pause --skip-tests
    if errorlevel 1 (
        echo [ERROR] Automatic setup failed. Cannot start demo.
        pause
        exit /b 1
    )
)

echo [INFO] Starting Analyst Command Center Demo on http://127.0.0.1:%PORT% ...
echo [INFO] Zero API keys, zero Elasticsearch, and zero Ollama required.
echo [INFO] Press Ctrl+C in this window to stop the server.
echo.

"%CD%\.venv\Scripts\soc-agent.exe" demo --host 127.0.0.1 --port %PORT% %EXTRA_ARGS%
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
    echo.
    echo [ERROR] Demo server exited with code %RC%.
    pause
)
exit /b %RC%
