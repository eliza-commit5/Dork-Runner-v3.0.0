@echo off
rem One-click setup: creates this folder's venv, installs requirements, checks Tk, adds Desktop and
rem Start Menu shortcuts, then opens Dork Runner.
rem Safe to run again any time (it reuses the venv and just re-checks the install).
setlocal
cd /d "%~dp0"
title Dork Runner setup
echo.
echo  Dork Runner setup
echo  =================
echo  Folder: %CD%
echo.

where py >nul 2>nul
if errorlevel 1 (
    echo  Python was not found. Install Python 3.11 from https://www.python.org/downloads/windows/
    echo  and leave "tcl/tk and IDLE" and "py launcher" checked in the installer. Then run this again.
    goto :fail
)

set "PYCMD=py -3.11"
py -3.11 -c "import sys" >nul 2>nul
if errorlevel 1 (
    echo  Python 3.11 not found - using your default Python 3 instead.
    set "PYCMD=py -3"
)

if not exist "venv\Scripts\python.exe" (
    echo  [1/4] Creating virtual environment...
    %PYCMD% -m venv venv
    if errorlevel 1 goto :fail
) else (
    echo  [1/4] Virtual environment already exists.
)

echo  [2/4] Installing requirements...
"venv\Scripts\python.exe" -m pip install --no-cache-dir --disable-pip-version-check -q -r requirements.txt
if errorlevel 1 goto :fail

echo  [3/4] Checking the window library (Tk)...
"venv\Scripts\python.exe" -c "import tkinter" >nul 2>nul
if errorlevel 1 (
    echo  Tk is missing. Re-run the Python installer, choose Modify, and check "tcl/tk and IDLE".
    goto :fail
)

echo  [4/4] Adding Desktop and Start Menu shortcuts...
set "DR_DIR=%CD%"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ws = New-Object -ComObject WScript.Shell; foreach ($d in @([Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('Programs'))) { $s = $ws.CreateShortcut((Join-Path $d 'Dork Runner.lnk')); $s.TargetPath = (Join-Path $env:DR_DIR 'venv\Scripts\pythonw.exe'); $s.Arguments = '-m dorkrunner'; $s.WorkingDirectory = $env:DR_DIR; $s.IconLocation = (Join-Path $env:DR_DIR 'dorkrunner\assets\icon.ico'); $s.Description = 'Dork Runner'; $s.Save() }"
if errorlevel 1 echo  Could not create shortcuts - you can still use "Dork Runner.bat" in this folder.

echo.
echo  Setup complete. Opening Dork Runner...
echo  From now on, open it from the Desktop or Start Menu shortcut.
echo  If you move this folder, run Setup.bat again to fix the shortcuts.
start "" "venv\Scripts\pythonw.exe" -m dorkrunner
timeout /t 4 >nul
exit /b 0

:fail
echo.
echo  Setup did not finish - see the messages above.
pause
exit /b 1
