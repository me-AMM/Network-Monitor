# Network Monitor - one-command install (Windows 10/11).
#
# Run this in PowerShell (it asks for Administrator rights itself):
#   irm https://raw.githubusercontent.com/me-AMM/Network-Monitor/main/install.ps1 | iex
#
# What it does:
#   1. downloads NetworkMonitor-Setup.exe from the GitHub Release named below (v<Version>)
#   2. checks its SHA-256 against the value pinned in THIS file, and stops if they differ
#   3. runs the setup as Administrator (the normal wizard: it installs the app, locks the install folder so
#      only Administrators can change it, and offers to install nmap)
#   4. deletes the downloaded setup file, whatever happened
#
# The two lines below are written by build.bat every time it makes a new setup file. Commit and push this
# file together with publishing the Release, or the hash will not match and nothing gets installed.

& {
$Version        = '4.1.0'
$ExpectedSha256 = 'FF6EB8337B0F8857D49F0FE4879AD727582D38AF752C29FCD527763903CEB625'

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'Continue'
$Repo = 'me-AMM/Network-Monitor'
$Url  = "https://github.com/$Repo/releases/download/v$Version/NetworkMonitor-Setup.exe"

if ($env:OS -ne 'Windows_NT') { Write-Host 'Network Monitor installs on Windows only.' -ForegroundColor Red; return }
if ($ExpectedSha256 -notmatch '^[0-9A-Fa-f]{64}$') {
    Write-Host 'No release has been published for this installer yet. Try again later.' -ForegroundColor Red
    return
}

# Windows PowerShell 5.1 may still default to TLS 1.0; GitHub needs TLS 1.2
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$Dir  = Join-Path $env:TEMP ('NetworkMonitor-install-' + [guid]::NewGuid().ToString('N'))
$File = Join-Path $Dir 'NetworkMonitor-Setup.exe'
New-Item -ItemType Directory -Path $Dir -Force | Out-Null

try {
    Write-Host "Downloading Network Monitor $Version from GitHub..." -ForegroundColor Cyan
    Write-Host "  $Url"
    try {
        Start-BitsTransfer -Source $Url -Destination $File -DisplayName 'Network Monitor' -Description 'Downloading the setup'
    } catch {
        Write-Host '  (background download not available, using a direct download)'
        Invoke-WebRequest -Uri $Url -OutFile $File -UseBasicParsing
    }
    $MB = [math]::Round((Get-Item $File).Length / 1MB, 1)
    Write-Host "  Downloaded $MB MB."

    Write-Host 'Checking the file (SHA-256)...' -ForegroundColor Cyan
    $Actual = (Get-FileHash -Path $File -Algorithm SHA256).Hash
    if ($Actual -ne $ExpectedSha256.ToUpper()) {
        Write-Host '  The file does NOT match the expected hash. It was not run.' -ForegroundColor Red
        Write-Host "  expected $($ExpectedSha256.ToUpper())"
        Write-Host "  got      $Actual"
        return
    }
    Write-Host '  OK, the file is the published one.'
    Unblock-File -Path $File

    Write-Host 'Starting the setup (say Yes to the Administrator question)...' -ForegroundColor Cyan
    try {
        $Setup = Start-Process -FilePath $File -Verb RunAs -Wait -PassThru
    } catch {
        Write-Host '  The Administrator question was answered No, so nothing was installed.' -ForegroundColor Yellow
        return
    }
    switch ($Setup.ExitCode) {
        0       { Write-Host 'Network Monitor is installed. Start it from the Start menu or the desktop shortcut.' -ForegroundColor Green }
        { $_ -in 2, 5 } { Write-Host 'The setup was cancelled. Nothing was installed.' -ForegroundColor Yellow }
        default { Write-Host "The setup ended with code $($Setup.ExitCode). Nothing may have been installed." -ForegroundColor Red }
    }
}
finally {
    Remove-Item -Path $Dir -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path $Dir) { Write-Host "Could not delete $Dir; delete it by hand." -ForegroundColor Yellow }
    else { Write-Host 'The downloaded setup file was deleted.' }
}
}
