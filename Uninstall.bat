@echo off
rem One-click uninstall. Removes Dork Runner's shortcuts, saved settings, saved Web Risk key variable,
rem and its Python environment, then offers to delete this folder. Case folders are never touched.
setlocal
cd /d "%~dp0"
set "DR_DIR=%CD%"
title Dork Runner uninstall
echo.
echo  Dork Runner uninstall
echo  =====================
echo  Folder: %DR_DIR%
echo.
echo  This removes: the Desktop and Start Menu shortcuts, saved settings,
echo  the DORKRUNNER_WEBRISK_KEY variable if set, and the venv folder.
echo  Your Cases folders and run outputs elsewhere are NOT touched. Python itself stays installed.
echo.
choice /c YN /m " Continue"
if errorlevel 2 exit /b 0

powershell -NoProfile -ExecutionPolicy Bypass -Command "foreach ($d in @([Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('Programs'))) { $p = Join-Path $d 'Dork Runner.lnk'; if (Test-Path $p) { Remove-Item $p; Write-Host '  Removed shortcut' $p } }; $f = Join-Path $env:USERPROFILE '.dorkrunner.json'; if (Test-Path $f) { Remove-Item $f; Write-Host '  Removed settings' $f }; if ([Environment]::GetEnvironmentVariable('DORKRUNNER_WEBRISK_KEY', 'User')) { [Environment]::SetEnvironmentVariable('DORKRUNNER_WEBRISK_KEY', $null, 'User'); Write-Host '  Removed DORKRUNNER_WEBRISK_KEY' }"

if exist "venv" (
    echo   Removing venv...
    rmdir /s /q "venv"
)

rem Refuse to offer folder deletion if case output ended up inside the tool folder.
powershell -NoProfile -ExecutionPolicy Bypass -Command "$hits = Get-ChildItem -Path $env:DR_DIR -Recurse -File -Include 'dork_results_*.csv','dork_summary_*.txt','dork_report_*.html','dork_hashes_*.txt','url_check_*','case_profile_*.json','dorks_*.txt' | Where-Object { $_.FullName -notlike '*\examples\*' }; if ($hits) { Write-Host ''; Write-Host '  Case files were found inside this folder:'; $hits | Select-Object -First 10 | ForEach-Object { Write-Host '   ' $_.FullName }; exit 3 }"
if errorlevel 3 (
    echo.
    echo  Move those files to your Cases folder, then delete this folder yourself.
    echo  Uninstall finished - everything else was removed.
    pause
    exit /b 0
)

echo.
choice /c YN /m " Also delete the Dork Runner folder itself"
if errorlevel 2 (
    echo  Uninstall finished. You can delete the folder later.
    pause
    exit /b 0
)
if not exist "%DR_DIR%\dorkrunner\__init__.py" (
    echo  This does not look like the Dork Runner folder - not deleting it.
    pause
    exit /b 1
)
echo  Deleting the folder and closing...
cd /d "%TEMP%"
start "" /min cmd /c "timeout /t 2 /nobreak >nul & rmdir /s /q "%DR_DIR%""
exit /b 0
