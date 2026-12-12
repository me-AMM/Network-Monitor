@echo off
rem Starts the Network Monitor hidden in the tray every time you log in to Windows (as Administrator, without a prompt).
rem For a copy run from the source folder (the installed app has its own option in the setup).
rem Uses NetworkMonitor.exe when it exists (build.bat makes it), otherwise app.py with Python.
rem   autostart.bat        turn it on
rem   autostart.bat off    turn it off
setlocal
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
if /i "%~1"=="off" (
    schtasks /delete /tn "Network Monitor" /f >nul 2>&1
    echo The Network Monitor no longer starts when you log in.
    pause
    exit /b
)
if exist "%~dp0NetworkMonitor.exe" (
    set "RUN=%~dp0NetworkMonitor.exe"
    set "ARGS=--tray"
    goto register
)
set RUN=
for /f "delims=" %%p in ('where pythonw 2^>nul') do if not defined RUN set "RUN=%%p"
if not defined RUN (
    echo Neither NetworkMonitor.exe nor pythonw was found. Run build.bat first.
    pause
    exit /b 1
)
set "ARGS=\"%~dp0app.py\" --tray"
:register
rem no 3-day time limit and no stop on battery power (the defaults of a scheduled task)
powershell -NoProfile -Command "$a = New-ScheduledTaskAction -Execute '%RUN%' -Argument '%ARGS%' -WorkingDirectory '%~dp0'; $t = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME; $s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit 0 -MultipleInstances IgnoreNew; $p = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Highest; Register-ScheduledTask -TaskName 'Network Monitor' -Action $a -Trigger $t -Settings $s -Principal $p -Force | Out-Null"
if %errorlevel% neq 0 (
    echo The task could not be created.
    pause
    exit /b 1
)
echo Done. From your next login the Network Monitor starts by itself, hidden in the tray (next to the clock).
echo To turn this off again run:  autostart.bat off
pause
