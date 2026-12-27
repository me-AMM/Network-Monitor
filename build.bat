@echo off
rem ==================================================================================================
rem  Network Monitor - the ONE build file. Double-click it, say Yes to the Administrator question, wait.
rem  It makes NetworkMonitor-Setup.exe, the single setup file you give to people:
rem    1. Python 3                    installed with winget if it is missing
rem    2. the Python packages and PyInstaller, exactly the versions in requirements*.txt
rem    3. dist\NetworkMonitor\        the whole app as one folder, Python included
rem    4. Inno Setup 6                installed with winget if it is missing
rem    5. NetworkMonitor-Setup.exe    installs the app; it offers to install nmap from nmap.org itself
rem    6. install.ps1                 gets the new setup file's version and SHA-256 (see pin_release.ps1)
rem  At the end it offers to install Network Monitor on this PC.
rem  To run the app straight from the source instead (development): start.bat, after this ran once.
rem ==================================================================================================
setlocal EnableExtensions
cd /d "%~dp0"
title Building Network Monitor

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Asking for Administrator rights...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

rem Only an open window is in the way. The services and their icon are stopped by the setup itself.
powershell -NoProfile -Command "if (Get-CimInstance Win32_Process -Filter \"Name='NetworkMonitor.exe'\" | Where-Object { $_.SessionId -ne 0 -and $_.CommandLine -notmatch ' --(service|web-service|icon)\s*$' }) { exit 1 }"
if %errorlevel% neq 0 (
    echo Network Monitor is running. Quit it first ^(tray icon ^> Quit^), then run build.bat again.
    pause
    exit /b 1
)

echo ===== Building Network Monitor =====
echo.

rem ---------------------------------------------------------------- 1. Python
echo [1/5] Checking Python...
call :find_python
if not defined PY (
    where winget >nul 2>&1 || (
        echo Python 3.13 is missing and winget is not available. Install Python 3.13 from https://www.python.org/downloads/
        echo and run build.bat again.
        pause
        exit /b 1
    )
    echo No supported Python ^(3.11 to 3.13^) was found. Installing Python 3.13 with winget...
    echo       ^(Newer Pythons such as 3.15 can still be used for other things: they are left alone.^)
    winget install -e --id Python.Python.3.13 --accept-package-agreements --accept-source-agreements
    call :refresh_path
    call :find_python
)
if not defined PY (
    echo Python was installed, but this window cannot see it yet. Close this window and run build.bat again.
    pause
    exit /b 1
)
for /f "delims=" %%v in ('%PY% --version 2^>^&1') do echo       Using %%v

rem ---------------------------------------------------------------- 2. packages
echo [2/5] Installing the Python packages and the build tool...
%PY% -m pip install --require-hashes --only-binary :all: -r requirements.txt -r requirements-build.txt
if %errorlevel% neq 0 (
    echo The Python packages could not be installed. Check the internet connection and run build.bat again.
    pause
    exit /b 1
)

rem ---------------------------------------------------------------- 3. NetworkMonitor.exe
echo [3/5] Building NetworkMonitor.exe (this takes a minute or two)...
if not exist netmon.ico %PY% -c "import tray; tray.save_ico('netmon.ico')"
rem remove the old copy first, so a failed build can never look like a good one
if exist NetworkMonitor.exe del /q NetworkMonitor.exe
if exist dist\NetworkMonitor rmdir /s /q dist\NetworkMonitor
rem --onedir, not --onefile: a one-file program unpacks its libraries to a temporary folder at every start. With
rem Administrator rights that is not safe, because someone could swap them there (see the PyInstaller manual).
rem No --uac-admin: app.py asks for Administrator rights itself. The web page service must start without them.
%PY% -m PyInstaller --noconfirm --clean --onedir --windowed --name NetworkMonitor ^
    --icon "%~dp0netmon.ico" --version-file "%~dp0version_info.txt" ^
    --add-data "%~dp0rules.csv;." --add-data "%~dp0rules_v420.csv;." --add-data "%~dp0device_types.csv;." --add-data "%~dp0netmon.ico;." --add-data "%~dp0web_assets;web_assets" ^
    --collect-all customtkinter --hidden-import pystray._win32 --hidden-import win32timezone ^
    --hidden-import keyring.backends.Windows --copy-metadata keyring --hidden-import cheroot.ssl.builtin ^
    --exclude-module test_v2 --exclude-module test_extras --exclude-module test_totp --exclude-module test_outside --exclude-module test_window --exclude-module test_web_admin --exclude-module test_split --exclude-module test_store --exclude-module test_security --exclude-module conftest --exclude-module test_scan_chain --exclude-module testenv --exclude-module test_scan_states --exclude-module test_device_ids --exclude-module test_data_dir --exclude-module test_rules --exclude-module test_ports --exclude-module test_matching --exclude-module test_udp --exclude-module test_ping --exclude-module test_references --exclude-module test_release --exclude-module test_service --exclude-module test_service_icon --exclude-module numpy --exclude-module yaml ^
    --distpath "%~dp0dist" --workpath "%~dp0build" --specpath "%~dp0build" app.py
if not exist dist\NetworkMonitor\NetworkMonitor.exe (
    echo NetworkMonitor.exe could not be built. Read the messages above.
    pause
    exit /b 1
)
rmdir /s /q build >nul 2>&1
rem Start the new exe once in check mode: it loads its native parts (cryptography for HTTPS, the mail
rem server, the tray) and writes OK or the error. A bundle that is missing a DLL stops here.
echo       Checking that the new exe can load all its parts...
set "CHECK=%TEMP%\netmon_build_check.txt"
if exist "%CHECK%" del /q "%CHECK%"
start "" /wait "%~dp0dist\NetworkMonitor\NetworkMonitor.exe" --check-build "%CHECK%"
findstr /b /c:"OK" "%CHECK%" >nul 2>&1
if %errorlevel% neq 0 (
    echo.
    echo The new NetworkMonitor.exe is broken: some of its parts do not load.
    if exist "%CHECK%" type "%CHECK%"
    rmdir /s /q dist\NetworkMonitor
    echo It was deleted, so it cannot go into the setup. Send the messages above to whoever maintains the build.
    pause
    exit /b 1
)
echo       All parts load.

rem ---------------------------------------------------------------- 4. Inno Setup
echo [4/5] Checking Inno Setup 6...
call :find_iscc
if not defined ISCC (
    where winget >nul 2>&1 || (
        echo Inno Setup 6 is missing and winget is not available. Install it from https://jrsoftware.org/isdl.php
        echo and run build.bat again.
        pause
        exit /b 1
    )
    echo Inno Setup was not found. Installing it with winget...
    winget install -e --id JRSoftware.InnoSetup --accept-package-agreements --accept-source-agreements
    call :find_iscc
)
if not defined ISCC (
    echo Inno Setup 6 was not found after installing it. Close this window and run build.bat again.
    pause
    exit /b 1
)

rem ---------------------------------------------------------------- 5. NetworkMonitor-Setup.exe
echo [5/5] Making NetworkMonitor-Setup.exe...
if exist NetworkMonitor-Setup.exe del /q NetworkMonitor-Setup.exe
"%ISCC%" /Q installer.iss
if not exist NetworkMonitor-Setup.exe (
    echo The setup file could not be made. Read the messages above.
    pause
    exit /b 1
)

rem pin the new setup file's version and SHA-256 into install.ps1 (the one-command install)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0pin_release.ps1"
if %errorlevel% neq 0 (
    echo install.ps1 could not be updated with the new hash. The one-command install will refuse this setup file.
)

echo.
echo ===== Done =====
echo NetworkMonitor-Setup.exe is ready in this folder. That one file is all people need.
echo.
choice /C YN /M "Install Network Monitor on this PC now"
if errorlevel 2 (
    pause
    exit /b 0
)
start "" "%~dp0NetworkMonitor-Setup.exe"
exit /b 0

rem ---------------------------------------------------------------- helpers
:find_python
rem Only Python 3.11 to 3.13: PyInstaller does not bundle everything newer Pythons need. With 3.15 the
rem exe lost python3t.dll, so cryptography (and with it HTTPS) failed.
rem The py launcher first: it is found even right after Python was installed in this same window.
set "PY="
for %%V in (3.13 3.12 3.11) do if not defined PY (py -%%V --version >nul 2>&1 && set "PY=py -%%V")
if not defined PY (python -c "import sys; sys.exit(0 if (3, 11) <= sys.version_info[:2] <= (3, 13) else 1)" >nul 2>&1 && set "PY=python")
goto :eof

:refresh_path
rem Read PATH again from the registry, so programs that winget just installed are found without a restart.
for /f "usebackq delims=" %%P in (`powershell -NoProfile -Command "[Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User')"`) do set "PATH=%%P"
goto :eof

:find_iscc
set "ISCC="
if exist "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if exist "%ProgramFiles%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles%\Inno Setup 6\ISCC.exe"
if exist "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe" set "ISCC=%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe"
if not defined ISCC for /f "delims=" %%i in ('where ISCC.exe 2^>nul') do if not defined ISCC set "ISCC=%%i"
goto :eof
