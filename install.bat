@echo off
rem ============================================================
rem  vuln5 - One-click dependency installer
rem  Installs: requests (HTTP), pyyaml (YAML POC parsing)
rem  Usage: double-click this file
rem ============================================================
chcp 65001 >nul
setlocal enabledelayedexpansion
title vuln5 Dependency Installer

echo ============================================
echo  vuln5 - One-click dependency installer
echo ============================================
echo.

rem ---- Locate Python (python, then py launcher) ----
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
    echo [ERROR] Python not found.
    echo         Please install Python 3.8+ first:  https://www.python.org/downloads/
    echo         Remember to tick "Add Python to PATH" during install.
    echo.
    pause
    exit /b 1
)

echo [1/3] Python version check...
%PY% --version
if errorlevel 1 (
    echo [ERROR] Python check failed.
    pause
    exit /b 1
)
echo.

echo [2/3] Upgrade pip...
%PY% -m pip install --upgrade pip --disable-pip-version-check --quiet
echo.

echo [3/3] Installing dependencies: requests pyyaml ...
%PY% -m pip install requests pyyaml
if errorlevel 1 (
    echo.
    echo [WARN] Global install failed, retrying as user install...
    %PY% -m pip install --user requests pyyaml
)
if errorlevel 1 (
    echo.
    echo [ERROR] Dependency install failed. Please run manually:
    echo.
    echo     %PY% -m pip install requests pyyaml
    echo.
    pause
    exit /b 1
)

echo.
echo ============================================
echo  [OK] Dependencies installed successfully.
echo       - requests   (HTTP)
echo       - pyyaml     (YAML POC parsing)
echo ============================================
echo.
echo  Next step: double-click vuln5.bat to start scanning.
echo.
pause
