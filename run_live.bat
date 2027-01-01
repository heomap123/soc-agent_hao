@echo off
setlocal EnableExtensions EnableDelayedExpansion

cd /d "%~dp0"

set "ACTION=%~1"
set "PORT=8000"
set "BLIND_PORT=8001"

echo ============================================================================
echo   SOC-AGENT -- LIVE LAUNCHER [SIEM / LLM / SOAR + PRE-FLIGHT CHECK]
echo ============================================================================

if not exist ".venv\Scripts\soc-agent.exe" (
    echo [INFO] Environment not initialized yet. Running setup.bat automatically ...
    call "%~dp0setup.bat" --no-pause --skip-tests
    if errorlevel 1 (
        echo [ERROR] Automatic setup failed.
        if "%ACTION%"=="" pause
        exit /b 1
    )
)

set "VENV_PY=%CD%\.venv\Scripts\python.exe"
set "SOC_CLI=%CD%\.venv\Scripts\soc-agent.exe"

if not exist ".env" (
    if exist ".env.example" (
        copy /Y ".env.example" ".env" >nul
        echo [WARN] Created new .env from .env.example in safe MOCK mode.
        echo        Edit .env, config\assets.yaml, and config\soar_policy.yaml with your
        echo        environment IPs/keys before enabling live mode.
    )
)

echo.
echo [PRE-FLIGHT] Active configuration ^& local LLM port probe:
"%VENV_PY%" -c "import os, socket; from config.loader import load_dotenv; load_dotenv(override=False); keys=['ES_URL','ES_MOCK_MODE','LLM_MOCK_MODE','LLM_PROFILE','OLLAMA_BASE_URL','API_AGENT_BASE_URL','API_VERIFIER_BASE_URL','SOAR_MOCK_MODE','SOAR_NET01_SSH_HOST','DC01_WINRM_URL']; [print('  {:22s} = {}'.format(k, os.getenv(k, '(default)'))) for k in keys]; print(); print('  Local LLM Ports [127.0.0.1]:'); [(s := socket.socket(), s.settimeout(0.4), rc := s.connect_ex(('127.0.0.1', p)), s.close(), print('    :{} {:20s} -> {}'.format(p, lbl, 'OPEN' if rc == 0 else 'CLOSED'))) for p, lbl in [(11434,'[Ollama Fallback]'),(11435,'[llama-server Qwen]'),(11436,'[llama-server Gemma]')]]"
if errorlevel 1 (
    echo [ERROR] Pre-flight inspection failed.
    if "%ACTION%"=="" pause
    exit /b 1
)

if /I "%ACTION%"=="check" exit /b 0
if /I "%ACTION%"=="ui" goto :run_ui
if /I "%ACTION%"=="eval" goto :run_eval
if /I "%ACTION%"=="blind" goto :run_blind
if /I "%ACTION%"=="doctor" goto :run_doctor
if /I "%ACTION%"=="investigate" goto :run_investigate

:menu
echo.
echo Select launch mode:
echo   [1] Analyst Command Center UI - Live mode on http://127.0.0.1:%PORT%
echo   [2] Run Evaluation Harness CF1-CF4 [--n-runs 1 --stage-wise]
echo   [3] Blind Labeling Tool UI - http://127.0.0.1:%BLIND_PORT%
echo   [4] Run Doctor Live Probes [--check-es --check-soar]
echo   [5] Show SSH Tunnel Reminder ^& Exit
echo   [6] Investigate new SIEM alerts [last 60 minutes, sends tickets to ORCH_API_URL if set]
echo   [0] Exit
echo.
set "CHOICE="
set /p "CHOICE=Enter choice [1-6, 0 to exit]: "

if "%CHOICE%"=="1" goto :run_ui
if "%CHOICE%"=="2" goto :run_eval
if "%CHOICE%"=="3" goto :run_blind
if "%CHOICE%"=="4" goto :run_doctor
if "%CHOICE%"=="5" goto :show_tunnel
if "%CHOICE%"=="6" goto :run_investigate
if "%CHOICE%"=="0" exit /b 0
echo [WARN] Invalid choice "%CHOICE%".
goto :menu

:run_ui
echo.
echo [INFO] Launching Analyst Command Center UI on http://127.0.0.1:%PORT% ...
echo [INFO] Respects SOAR_MOCK_MODE from .env. Press Ctrl+C to stop.
"%SOC_CLI%" ui --host 127.0.0.1 --port %PORT% --mode live --live-soar
goto :done

:run_investigate
echo.
echo [INFO] Investigating alerts from the last 60 minutes ...
"%SOC_CLI%" investigate --since 60m
goto :done

:run_eval
echo.
echo [INFO] Running Evaluation Harness [CF1-CF4, --n-runs 1 --stage-wise] ...
"%SOC_CLI%" eval --n-runs 1 --stage-wise
goto :done

:run_blind
echo.
echo [INFO] Launching Blind Labeling Tool UI on http://127.0.0.1:%BLIND_PORT% ...
"%SOC_CLI%" blind-ui --host 127.0.0.1 --port %BLIND_PORT%
goto :done

:run_doctor
echo.
echo [INFO] Running live connectivity ^& safety checks [ES + SOAR] ...
"%SOC_CLI%" doctor --check-es --check-soar
goto :done

:show_tunnel
echo.
echo To forward remote Dual llama-server / Ollama ports to this machine, open a
echo separate terminal and run:
echo   ssh -N -L 11434:127.0.0.1:11434 -L 11435:127.0.0.1:11435 -L 11436:127.0.0.1:11436 ^<SSH_USER^>@^<LLM_HOST_IP^>
echo.
goto :done

:done
set "RC=%ERRORLEVEL%"
if "%ACTION%"=="" pause
exit /b %RC%
