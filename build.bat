@echo off
setlocal
cd /d "%~dp0"
title Network Monitor setup

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Asking for Administrator rights...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

echo ===== Network Monitor setup =====
echo.

echo [1/5] Checking Python...
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo Python was not found. Installing it...
    winget install -e --id Python.Python.3.12 --accept-package-agreements --accept-source-agreements
    echo.
    echo Python is installed. Close this window and run build.bat one more time.
    pause
    exit /b
)

echo [2/5] Installing the Python packages...
python -m pip install -r requirements.txt
if %errorlevel% neq 0 (
    echo The Python packages could not be installed. Check the internet connection and run build.bat again.
    pause
    exit /b 1
)

echo [3/5] Checking nmap...
where nmap >nul 2>&1 && goto nmap_ok
if exist "%ProgramFiles(x86)%\Nmap\nmap.exe" goto nmap_ok
if exist "%ProgramFiles%\Nmap\nmap.exe" goto nmap_ok
echo nmap was not found. Installing it...
echo (The nmap installer shows an Npcap window. Click through it once.)
winget install -e --id Insecure.Nmap --accept-package-agreements --accept-source-agreements
:nmap_ok

echo [4/5] Opening the web page port (1717 only) for this network only...
netsh advfirewall firewall delete rule name="Network Monitor web page" >nul 2>&1
netsh advfirewall firewall add rule name="Network Monitor web page" dir=in action=allow protocol=TCP localport=1717 remoteip=localsubnet profile=any >nul

echo [5/5] Creating the desktop shortcut...
powershell -NoProfile -Command "$s=(New-Object -ComObject WScript.Shell).CreateShortcut([Environment]::GetFolderPath('Desktop')+'\Network Monitor.lnk'); $s.TargetPath='%~dp0start.bat'; $s.WorkingDirectory='%~dp0'; $s.IconLocation='%~dp0netmon.ico'; $s.Save()"

echo.
echo Setup is finished. Start the app with the "Network Monitor" shortcut on the desktop (or start.bat).
echo To make NetworkMonitor.exe (one double-click file with the app icon) run build_exe.bat.
echo The first time, open https://localhost:1717 on this PC to set the web admin password.
echo (The browser warns once about the certificate: the app makes its own. See README.txt, "HTTPS".)
pause
