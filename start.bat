@echo off
rem Starts the Network Monitor as Administrator. Options are passed on, for example:  start.bat --tray
cd /d "%~dp0"
net session >nul 2>&1
if %errorlevel% neq 0 (
    if "%~1"=="" (
        powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    ) else (
        powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs"
    )
    exit /b
)
where pythonw >nul 2>&1 && (
    start "" pythonw app.py %*
    exit /b
)
python app.py %*
pause
