@echo off
chcp 65001 >nul
cd /d %~dp0
set "FIRSTARGS=%*"
:loop
echo.
echo ============================================
echo   vuln5 loop scan mode
echo   Auto-start a new round after each scan.
echo   Close this window to exit.
echo ============================================
if defined FIRSTARGS (
    python -u vuln5.py %FIRSTARGS%
    set "FIRSTARGS="
) else (
    python -u vuln5.py
)
echo.
echo ============================================
echo   Round finished. Next round starts in 3s...
echo   Window stays open. Close it to exit.
echo ============================================
timeout /t 3 /nobreak >nul
goto loop
