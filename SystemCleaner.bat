@echo off
:: ============================================================================
:: SYSTEM CLEANER PRO - Launcher
:: Auto-elevates to Administrator and launches the PowerShell engine
:: Double-click to run. No manual right-click needed.
:: ============================================================================

setlocal
set "SCP_SELF=%~f0"
set "SCP_ARGS=%*"

:: Check for Admin privileges
fltmc >nul 2>&1
if %errorLevel% equ 0 goto :admin

echo Requesting Administrator privileges...
powershell -NoProfile -Command "$p=@{FilePath=$env:SCP_SELF;Verb='RunAs'}; if($env:SCP_ARGS){$p.ArgumentList=$env:SCP_ARGS}; try{Start-Process @p -ErrorAction Stop}catch{exit 1}"
if %errorLevel% neq 0 (
    echo.
    echo  The cleaner needs Administrator permission. Nothing was cleaned.
    echo  Start it again and select Yes.
    pause
)
exit /b

:admin

:: Set window title
title System Cleaner Pro

:: Get the directory where this .bat file lives
set "SCRIPT_DIR=%~dp0"

:: Launch the PowerShell engine
:: -ExecutionPolicy Bypass: allows the script to run without changing system policy
:: -NoProfile: skips loading user profile for faster startup
:: -File: runs the .ps1 script
powershell.exe -ExecutionPolicy Bypass -NoProfile -File "%SCRIPT_DIR%SystemCleaner.ps1" %*

:: Keep window open if there was an error
if %errorLevel% neq 0 (
    echo.
    echo  [ERROR] The cleaner encountered an issue. See above for details.
    pause
)

exit /b
