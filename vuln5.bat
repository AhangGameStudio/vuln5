@echo off
chcp 65001 >nul
cd /d %~dp0
title vuln5
setlocal enabledelayedexpansion

echo ============================================
echo   vuln5 - startup check
echo ============================================
echo.

rem ---- [1/2] Locate Python ----
set "PY="
where python >nul 2>nul
if not errorlevel 1 (
    set "PY=python"
) else (
    where py >nul 2>nul
    if not errorlevel 1 (
        set "PY=py -3"
    )
)
if not defined PY (
    echo [ERROR] Python not found. Install Python 3.8+ first:
    echo         https://www.python.org/downloads/
    echo         Tick "Add Python to PATH" during install.
    echo.
    pause
    exit /b 1
)

echo [1/2] Python: %PY%
%PY% --version

rem ---- [2/2] Dependency check: requests + yaml ----
%PY% -c "import requests, yaml" >nul 2>nul
if errorlevel 1 (
    echo.
    echo [2/2] Dependencies missing, installing requests pyyaml ...
    %PY% -m pip install requests pyyaml
    if errorlevel 1 (
        echo       Global install failed, retrying as user install...
        %PY% -m pip install --user requests pyyaml
    )
    %PY% -c "import requests, yaml" >nul 2>nul
    if errorlevel 1 (
        echo.
        echo [ERROR] Dependency install failed. Run manually:
        echo         %PY% -m pip install requests pyyaml
        echo.
        pause
        exit /b 1
    )
    echo       [OK] Dependencies installed.
) else (
    echo [2/2] Dependencies OK: requests yaml
)
echo.

set "FIRSTARGS=%*"
:loop
echo.
echo ============================================
echo   vuln5 loop scan mode
echo   Auto-start a new round after each scan.
echo   Close this window to exit.
echo ============================================
if defined FIRSTARGS (
    %PY% -u vuln5.py %FIRSTARGS%
    set "FIRSTARGS="
) else (
    %PY% -u vuln5.py
)
echo.
echo ============================================
echo   Round finished. Next round starts in 3s...
echo   Window stays open. Close it to exit.
echo ============================================
timeout /t 3 /nobreak >nul
goto loop
