# Called by build.bat after it makes NetworkMonitor-Setup.exe. Writes the version and the SHA-256 of the new
# setup file into install.ps1 (so the one-command install only runs THIS exact file), writes
# NetworkMonitor-Setup.exe.sha256 next to it, and prints what to publish on GitHub.
$ErrorActionPreference = 'Stop'
Set-Location -Path $PSScriptRoot

$Version = ([regex]::Match((Get-Content 'installer.iss' -Raw), '#define AppVersion "([^"]+)"')).Groups[1].Value
if (-not $Version) { throw 'AppVersion was not found in installer.iss' }
$Hash = (Get-FileHash -Path 'NetworkMonitor-Setup.exe' -Algorithm SHA256).Hash

$Text = Get-Content 'install.ps1' -Raw
$Text = [regex]::Replace($Text, "(?m)^\`$Version\s*=[^\r\n]*", "`$Version        = '$Version'")
$Text = [regex]::Replace($Text, "(?m)^\`$ExpectedSha256\s*=[^\r\n]*", "`$ExpectedSha256 = '$Hash'")
[IO.File]::WriteAllText((Join-Path $PSScriptRoot 'install.ps1'), $Text, (New-Object Text.UTF8Encoding($false)))
[IO.File]::WriteAllText((Join-Path $PSScriptRoot 'NetworkMonitor-Setup.exe.sha256'), "$Hash  NetworkMonitor-Setup.exe`r`n")

Write-Host ''
Write-Host "install.ps1 now expects version $Version, SHA-256 $Hash"
Write-Host 'To publish this version:'
Write-Host "  1. git add install.ps1 (and your other changes), git commit, git push"
Write-Host "  2. On GitHub: Releases > Draft a new release > tag v$Version"
Write-Host '  3. Attach NetworkMonitor-Setup.exe (and NetworkMonitor-Setup.exe.sha256), then Publish'
Write-Host 'Install command for any PC:'
Write-Host '  irm https://raw.githubusercontent.com/me-AMM/Network-Monitor/main/install.ps1 | iex'
