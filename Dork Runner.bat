@echo off
rem Opens the Dork Runner desktop app from this folder's venv (no console window).
rem First time? This runs Setup.bat for you.
cd /d "%~dp0"
if not exist "venv\Scripts\pythonw.exe" (
    echo First run - setting up Dork Runner...
    call "%~dp0Setup.bat"
    exit /b
)
start "" "venv\Scripts\pythonw.exe" -m dorkrunner
