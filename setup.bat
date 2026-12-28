@echo off
setlocal EnableExtensions EnableDelayedExpansion

cd /d "%~dp0"

set "NO_PAUSE=0"
set "FORCE_INSTALL=0"
set "WITH_LIVE_AD=0"
set "SKIP_TESTS=0"

for %%A in (%*) do (
    if /I "%%~A"=="--no-pause" set "NO_PAUSE=1"
    if /I "%%~A"=="--force" set "FORCE_INSTALL=1"
    if /I "%%~A"=="--live-ad" set "WITH_LIVE_AD=1"
    if /I "%%~A"=="--skip-tests" set "SKIP_TESTS=1"
)

echo ============================================================================
echo   SOC-AGENT -- WINDOWS ALL-IN-ONE SETUP ^& ENVIRONMENT VERIFIER
echo ============================================================================
echo [INFO] Workspace: %CD%
echo.

REM --- STEP 1: Locate Python >= 3.11 ---
echo [1/5] Checking Python 3.11+ ...
set "SYS_PY="
where py >nul 2>&1
if not errorlevel 1 (
    py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>&1
    if not errorlevel 1 set "SYS_PY=py -3"
)
if not defined SYS_PY (
    where python >nul 2>&1
    if not errorlevel 1 (
        python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>&1
        if not errorlevel 1 set "SYS_PY=python"
    )
)
if not defined SYS_PY (
    if exist ".venv\Scripts\python.exe" (
        ".venv\Scripts\python.exe" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>&1
        if not errorlevel 1 set "SYS_PY=.venv\Scripts\python.exe"
    )
)
if not defined SYS_PY (
    echo [ERROR] Python 3.11 or newer was NOT found in PATH.
    echo         Install Python 3.11+ from https://www.python.org/downloads/
    echo         and check "Add python.exe to PATH", then run setup.bat again.
    goto :fail
)
for /f "delims=" %%V in ('%SYS_PY% -c "import sys; print(sys.version.split()[0])"') do set "PY_VER=%%V"
echo [OK] Found Python %PY_VER% [%SYS_PY%]

REM --- STEP 2: Create .venv if missing ---
echo.
echo [2/5] Checking virtual environment [.venv] ...
if not exist ".venv\Scripts\python.exe" (
    echo [INFO] .venv not found. Creating virtual environment ...
    %SYS_PY% -m venv .venv
    if errorlevel 1 (
        echo [ERROR] Failed to create .venv virtual environment.
        goto :fail
    )
    echo [OK] Created .venv successfully.
) else (
    echo [OK] Existing .venv detected.
)

set "VENV_PY=%CD%\.venv\Scripts\python.exe"
set "VENV_PIP=%CD%\.venv\Scripts\pip.exe"
set "SOC_CLI=%CD%\.venv\Scripts\soc-agent.exe"

REM --- STEP 3: Check & install missing dependencies + editable package ---
echo.
echo [3/5] Checking required packages ^& soc-agent CLI ...
set "NEED_DEPS=0"
"%VENV_PY%" -c "import elasticsearch, networkx, pydantic, httpx, yaml, fastapi, uvicorn, jinja2, pytest" >nul 2>&1
if errorlevel 1 set "NEED_DEPS=1"

set "NEED_AD=0"
if "%WITH_LIVE_AD%"=="1" (
    "%VENV_PY%" -c "import winrm" >nul 2>&1
    if errorlevel 1 set "NEED_AD=1"
)

set "NEED_CLI=0"
if not exist "%SOC_CLI%" set "NEED_CLI=1"
if "%FORCE_INSTALL%"=="1" (
    set "NEED_DEPS=1"
    set "NEED_CLI=1"
)

if "%NEED_DEPS%"=="1" goto :install_all
if "%NEED_AD%"=="1" goto :install_ad
if "%NEED_CLI%"=="1" goto :install_cli
echo [OK] All core packages and soc-agent CLI are already installed.
goto :step4

:install_all
echo [INFO] Missing Python dependencies detected. Installing packages ...
"%VENV_PY%" -m pip install --upgrade pip
if "%WITH_LIVE_AD%"=="1" (
    "%VENV_PIP%" install -e ".[live-ad,dev]"
) else (
    "%VENV_PIP%" install -e ".[dev]"
)
if errorlevel 1 (
    echo [ERROR] Dependency installation failed. Check internet/proxy connection and retry.
    goto :fail
)
echo [OK] Dependencies and soc-agent CLI installed.
goto :step4

:install_ad
echo [INFO] Installing optional live-ad dependency [pywinrm] ...
"%VENV_PIP%" install pywinrm>=0.4.3
if errorlevel 1 (
    echo [ERROR] Failed to install pywinrm for live AD WinRM support.
    goto :fail
)
echo [OK] Installed live-ad extra.
goto :step4

:install_cli
echo [INFO] Dependencies present. Registering soc-agent CLI entrypoint ...
"%VENV_PIP%" install -e . --no-deps
if errorlevel 1 (
    echo [ERROR] Failed to register soc-agent CLI entrypoint.
    goto :fail
)
echo [OK] Registered soc-agent CLI.

:step4
REM --- STEP 4: Ensure config files & create .env from template if missing ---
echo.
echo [4/5] Checking configuration files ^& .env ...
set "CFG_MISSING=0"
for %%F in ("config\settings.yaml" "config\assets.yaml" "config\soar_policy.yaml" "config\attack_offline.json" "config\playbooks.yaml") do (
    if not exist %%F (
        echo [ERROR] Missing required config file: %%~F
        set "CFG_MISSING=1"
    )
)
if "%CFG_MISSING%"=="1" goto :fail

if exist ".env" (
    echo [OK] Existing .env preserved - not overwritten.
) else if exist ".env.example" (
    copy /Y ".env.example" ".env" >nul
    echo [OK] Created .env from .env.example with safe MOCK defaults.
) else (
    echo [WARN] .env.example not found; skipping .env creation.
)

REM --- STEP 5: Run self-check (doctor --mock) and offline pytest ---
echo.
echo [5/5] Running health check [soc-agent doctor --mock] ...
"%SOC_CLI%" doctor --mock >nul
if errorlevel 1 (
    echo [ERROR] soc-agent doctor --mock reported a failure. Verbose output:
    "%SOC_CLI%" doctor --mock
    goto :fail
)
echo [OK] soc-agent doctor --mock PASSED.

if "%SKIP_TESTS%"=="0" (
    echo [INFO] Running offline pytest verification suite ...
    "%CD%\.venv\Scripts\pytest.exe" -q
    if errorlevel 1 (
        echo [ERROR] One or more offline tests failed.
        goto :fail
    )
    echo [OK] Full offline pytest suite PASSED.
) else (
    echo [INFO] Skipping pytest because --skip-tests was specified.
)

echo.
echo ============================================================================
echo   SETUP COMPLETE -- READY TO USE!
echo   Next steps:
echo     * Offline 1-click Demo UI : run_demo.bat
echo     * Live SIEM / LLM / SOAR  : edit .env, config\assets.yaml,
echo                                 config\soar_policy.yaml then run run_live.bat
echo ============================================================================
if "%NO_PAUSE%"=="0" pause
exit /b 0

:fail
echo.
echo [FAILED] Setup stopped due to errors above.
if "%NO_PAUSE%"=="0" pause
exit /b 1
