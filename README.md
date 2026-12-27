<p align="center"><img src="logo/netmon_logo_1024.png" alt="Network Monitor logo" width="320"></p>

# Network Monitor

A Windows network monitoring tool that pings your devices, scans them with **Nmap**, and opens an incident when something goes offline or looks risky. It checks open ports against a list of 196 rules, 85 of which open an incident, explains findings in plain English, and alerts the admin by email, tray notification, GUI, or web dashboard.

> **Authorized use only.** Scan only devices and networks you own or have written permission to test. The app asks for explicit scan consent on first run and does not scan until you give it.

## Features

- **Uptime monitoring:** pings every device every 30 s; one incident opens after three failed checks in a row and closes when the device returns.
- **Quick, Deep and UDP scans:** the quick scan (every port with a rule + the 200 most common) runs every 30 minutes with staggered slots per device; the deep scan (every port with a rule + the 1,000 most common + OS detection) on demand; the UDP scan once a day.
- **Service matching:** rules follow the service that answered, on any port. Every finding says why it matters, how to fix it and how sure the app is (Confirmed, Likely, Not confirmed).
- **Baselines:** each device keeps a normal state per scan type and reports *new open port*, *software changed*, and *device changed (MAC)*.
- **Device list upload:** in the desktop window, *Devices > Upload device list (CSV)* replaces the whole list with a checked `device_name,ip_address` file, and *Empty device list* clears it. Both ask first, keep a backup (newest 20) and are written to the audit journal.
- **Risk rules:** built-in rules plus your own in `data\my_rules.csv` (port, service, meaning, risk, action), kept apart so upgrades never touch yours, with validated upload, automatic backups, and restore.
- **Moved-device detection:** finds a known MAC at a new IP and asks the admin to confirm (never changes the address automatically).
- **Alerts:** email (SMTP, grouped to avoid floods), tray icon states, desktop popups.
- **Built-in mail server and local mailbox:** starts with the app on `127.0.0.1:2525` and keeps the newest 1,000 alert emails (as `.eml` files in `data\mailbox\`); no mail account needed. Only the app can deliver to it (SMTP AUTH with a secret made at every start), it never relays, and other PCs cannot connect to it.
- **Mailbox page:** other devices read the alert emails in a browser at `https://<pc-ip>:1725`, a page separate from the monitoring website, with its own mailbox password (HTTPS only, lockout after 5 wrong passwords, 30-minute idle sign-out). The desktop window has a Mailbox window too.
- **Interfaces:** desktop GUI (CustomTkinter), system tray, and an HTTPS web dashboard with viewer/admin roles; a server mode without a window (`python app.py --headless`).
- **Security hardening (v4):**
  - Single instance and a fixed web port
  - HTTPS with a self-signed certificate and fingerprint display
  - Secure, HttpOnly, SameSite cookies, with session timeouts
  - Two-step admin sign-in: after the password, a one-time 6-digit code is sent to the local mailbox (single use, 5 minutes, same address only, newest code only, lockout after 5 wrong tries)
  - CSV formula-injection protection
  - Tamper-evident, HMAC-chained audit journal, with the key in Windows Credential Manager (or in an admin-only file when that cannot be used). It shows changes made outside the app; it cannot stop an administrator who has the key

## Install (end users)

**One command** (PowerShell, Windows 10/11):

```powershell
irm https://raw.githubusercontent.com/me-AMM/Network-Monitor/main/install.ps1 | iex
```

It downloads `NetworkMonitor-Setup.exe` from the Release that `install.ps1` names, checks its SHA-256 against the value pinned in `install.ps1` (and refuses to run anything that does not match), runs the setup as Administrator, and deletes the downloaded file afterwards. Nothing is built on your PC and no source code is left on it.

Or download **`NetworkMonitor-Setup.exe`** from [Releases](https://github.com/me-AMM/Network-Monitor/releases) yourself:

Run **`NetworkMonitor-Setup.exe`** and follow the wizard. It installs the whole app as one program (Python included), makes the shortcuts, opens the firewall ports for your local network (you can untick this) and offers to install nmap from nmap.org. Everyone can read and run the program, but its data (settings, keys, passwords, incidents, mailbox) is in a `data` folder that only administrators can open. Then launch **Network Monitor**, open `https://localhost:1717`, set the admin password, and add your devices. Each admin sign-in on the web page then asks for a one-time code that arrives in the app's Mailbox. Set the mailbox password in Settings > Local mailbox so other devices can read the alert emails at `https://<pc-ip>:1725`.

## Build it (developers)

On a Windows PC, double-click **`build.bat`** and say Yes to the Administrator question. That one file does everything: it uses Python 3.13, 3.12 or 3.11 (installing 3.13 with winget if none is there; newer Pythons such as 3.15 are not used because PyInstaller cannot yet pack them fully) and installs Inno Setup with winget if it is missing, installs the packages, builds `dist\NetworkMonitor` (the app as a folder, because a one-file exe would unpack its libraries to a temporary folder), checks that the new exe can load all its parts, and makes `NetworkMonitor-Setup.exe`. At the end it offers to install the app on that PC.

It also writes the new setup file's version and SHA-256 into `install.ps1` (via `pin_release.ps1`). To publish: commit and push `install.ps1` with your changes, then create a GitHub Release tagged `v<version>` (e.g. `v4.3.0`) and attach `NetworkMonitor-Setup.exe` and `NetworkMonitor-Setup.exe.sha256`. If `install.ps1` and the Release don't match, the one-command install refuses to run.

To run straight from source instead (after `build.bat` ran once), use `start.bat`, or from a Command Prompt opened as Administrator:

```bat
pip install --require-hashes -r requirements.txt
python app.py
```

Full instructions (server mode, email setup, rules, upgrading) are in [`docs/USER_GUIDE.txt`](docs/USER_GUIDE.txt). How it works, in plain English, is in [`docs/EXPLAIN.md`](docs/EXPLAIN.md). Version history is in [`CHANGELOG.txt`](CHANGELOG.txt).

## Web interface

Open **https://localhost:1717** to see the public landing page. Use **Features** and **About** to open their own pages, or select **Log in** to sign in (or configure the admin password on first use). Signed-in users see device status; admins can use the sidebar to open the incident dashboard, scans, incidents, device editing and passwords. The local mailbox remains separate (its own password and port), with the same new purple and teal visual identity. The tray’s Open mailbox button opens the mailbox website when it is enabled; otherwise the desktop mailbox is shown. The new logo is also used by the desktop window, taskbar, tray and Windows installer. The public page contains no live network data. The web layout and brand assets live in `web_assets/` and are bundled by `build.bat`.

## Configuration

Copy `settings.example.json` to `data\settings.json` and `devices.example.csv` to `data\devices.csv`, or let the app create them on first run. For email, prefer the `NETMON_SMTP_PASSWORD` environment variable over storing the password in the file.

## Tests

No other device is contacted. Some tests scan this PC itself (127.0.0.1); they are skipped when nmap is not installed.

```bat
py -3.13 -m venv .venv
.venv\Scripts\python -m pip install --require-hashes -r requirements.txt -r requirements-test.txt
.venv\Scripts\python -m pytest
```

## Lab results

We measured the scans in an isolated lab of 16 containers with 13 risky services. The automatic scans of 4.2.0 found 3 of them, those of 4.3.0 found 11. The lab also showed a false alarm and a bug in the 4.3.0 deep scan. All results, also the bad ones, and what they do not prove are in [`docs/LAB_RESULTS.md`](docs/LAB_RESULTS.md).

## Tech

Python, Nmap, Flask + Cheroot (HTTPS), aiosmtpd (built-in mail server), CustomTkinter, pystray, cryptography, keyring.

## Status

Version 4. A hands-on cybersecurity learning project.

## License

[MIT](LICENSE). This covers our own code. The packages installed with the app keep their own licenses; most are MIT, BSD or Apache, and pystray is LGPL-3.0. Nmap is not included and has its own license.
