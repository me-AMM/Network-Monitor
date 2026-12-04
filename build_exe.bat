@echo off
rem Builds NetworkMonitor.exe (with its icon) in this folder and puts a "Network Monitor" shortcut on the desktop.
rem Run build.bat first (it installs Python, the packages and nmap). nmap is not inside the .exe.
setlocal
cd /d "%~dp0"
title Building NetworkMonitor.exe

python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo Python was not found. Run build.bat first.
    pause
    exit /b 1
)
tasklist /fi "imagename eq NetworkMonitor.exe" 2>nul | find /i "NetworkMonitor.exe" >nul && (
    echo NetworkMonitor.exe is running. Quit it first (tray icon ^> Quit^), then run build_exe.bat again.
    pause
    exit /b 1
)

echo [1/3] Installing the build tool...
python -m pip install --upgrade -r requirements.txt pyinstaller
if %errorlevel% neq 0 (
    echo The build tool could not be installed. Check the internet connection and try again.
    pause
    exit /b 1
)

echo [2/3] Building NetworkMonitor.exe (this takes a minute or two)...
if not exist netmon.ico python -c "import tray; tray.save_ico('netmon.ico')"
python -m PyInstaller --noconfirm --clean --onefile --windowed --uac-admin --name NetworkMonitor ^
    --icon "%~dp0netmon.ico" --version-file "%~dp0version_info.txt" ^
    --add-data "%~dp0rules.csv;." --add-data "%~dp0device_types.csv;." --add-data "%~dp0netmon.ico;." ^
    --collect-all customtkinter --hidden-import pystray._win32 ^
    --hidden-import keyring.backends.Windows --copy-metadata keyring --hidden-import cheroot.ssl.builtin ^
    --exclude-module test_v2 --exclude-module test_extras --exclude-module selftest --exclude-module numpy --exclude-module yaml ^
    --distpath "%~dp0." --workpath "%~dp0build" --specpath "%~dp0build" app.py
if not exist NetworkMonitor.exe (
    echo The build failed. Read the messages above.
    pause
    exit /b 1
)
rmdir /s /q build >nul 2>&1

echo [3/3] Creating the desktop shortcut...
powershell -NoProfile -Command "$s=(New-Object -ComObject WScript.Shell).CreateShortcut([Environment]::GetFolderPath('Desktop')+'\Network Monitor.lnk'); $s.TargetPath='%~dp0NetworkMonitor.exe'; $s.WorkingDirectory='%~dp0'; $s.IconLocation='%~dp0NetworkMonitor.exe,0'; $s.Description='Network Monitor'; $s.Save()"

echo.
echo Done. Start the app with the "Network Monitor" shortcut on the desktop, or double-click NetworkMonitor.exe.
echo It asks for Administrator rights, like start.bat, so nmap can find operating systems and MAC addresses.
echo Your devices, incidents and settings stay in this folder, next to NetworkMonitor.exe.
pause
