<p align="center"><img src="logo/netmon_logo_1024.png" alt="Network Monitor logo" width="320"></p>

# Network Monitor

A Windows network monitoring tool that pings your devices, scans them with **Nmap**, and opens an incident when something goes offline or looks risky. It checks open ports against a list of 196 rules, 85 of which open an incident, explains findings in plain English, and alerts the admin on its web page, by email and with tray messages.

> **Authorized use only.** Scan only devices and networks you own or have written permission to test. The app asks for explicit scan consent on first run and does not scan until you give it.

## Demo video

[![Watch the 5-minute demo on YouTube](docs/demo_preview.jpg)](https://youtu.be/KLA3natRr9A)

[Watch the 5-minute demo on YouTube](https://youtu.be/KLA3natRr9A). It has no voice; pop-up text explains each step.

## Features

- **Uptime monitoring:** pings every device every 30 s; one incident opens after three failed checks in a row and closes when the device returns.
- **Quick, Deep and UDP scans:** the quick scan (every port with a rule + the 200 most common) runs every 30 minutes with staggered slots per device; the deep scan (every port with a rule + the 1,000 most common + OS detection) on demand; the UDP scan once a day.
- **Service matching:** rules follow the service that answered, on any port. Every finding says why it matters, how to fix it and how sure the app is (Confirmed, Likely, Not confirmed).
- **Baselines:** each device keeps a normal state per scan type and reports *new open port*, *software changed*, and *device changed (MAC)*.
- **Device list upload:** replaces the whole list with a checked `device_name,ip_address` file. Every change keeps a backup (newest 20) and is written to the audit journal.
- **Risk rules:** built-in rules plus your own in `data\my_rules.csv` (port, service, meaning, risk, action), kept apart so upgrades never touch yours, with validated upload, automatic backups, and restore.
- **Moved-device detection:** finds a known MAC at a new IP and asks the admin to confirm (never changes the address automatically).
- **Alerts:** email or Telegram (grouped to avoid floods; Telegram without IP addresses), tray icon states, desktop popups. An optional heartbeat lets an outside service warn you when the monitoring PC itself dies.
- **Web page as the main interface:** everything is done in the browser, with viewer and admin roles. The Windows program is a tray icon and a small window for the first-time setup.
- **Windows service (optional):** starts before anyone signs in. The web page then runs as a second service whose account cannot read the data.
- **One database:** SQLite with daily backups. The files of 4.3.0 are moved and compared row by row.
- **Security hardening (v4):**
  - Single instance and a fixed web port
  - HTTPS with a self-signed certificate and fingerprint display
  - Secure, HttpOnly, SameSite cookies, with session timeouts
  - Two-step admin sign-in with an authenticator app (TOTP, RFC 6238), one-time recovery codes, and lockouts per address and per user
  - CSV formula-injection protection
  - Tamper-evident, HMAC-chained audit journal, with the key in the admin-only `data` folder. It shows changes made outside the app; it cannot stop an administrator who has the key

## Install (end users)

**One command** (PowerShell, Windows 10/11):

```powershell
irm https://raw.githubusercontent.com/me-AMM/Network-Monitor/main/install.ps1 | iex
```

It downloads `NetworkMonitor-Setup.exe` from the Release that `install.ps1` names, checks its SHA-256 against the value pinned in `install.ps1` (and refuses to run anything that does not match), runs the setup as Administrator, and deletes the downloaded file afterwards. Nothing is built on your PC and no source code is left on it.

Or download **`NetworkMonitor-Setup.exe`** from [Releases](https://github.com/me-AMM/Network-Monitor/releases) yourself:

Run **`NetworkMonitor-Setup.exe`** and follow the wizard. It installs the whole app as one program (Python included), makes the shortcuts, opens the firewall ports for your local network (you can untick this) and offers to install nmap from nmap.org. Everyone can read and run the program, but its data (settings, keys, password hashes, incidents) is in a `data` folder that only administrators can open. Then launch **Network Monitor**, choose the admin password, and connect an authenticator app at the first sign-in on `https://localhost:1717`.

## Build it (developers)

On a Windows PC, double-click **`build.bat`** and say Yes to the Administrator question. That one file does everything: it uses Python 3.13, 3.12 or 3.11 (installing 3.13 with winget if none is there; newer Pythons such as 3.15 are not used because PyInstaller cannot yet pack them fully) and installs Inno Setup with winget if it is missing, installs the packages, builds `dist\NetworkMonitor` (the app as a folder, because a one-file exe would unpack its libraries to a temporary folder), checks that the new exe can load all its parts, and makes `NetworkMonitor-Setup.exe`. At the end it offers to install the app on that PC.

It also writes the new setup file's version and SHA-256 into `install.ps1` (via `pin_release.ps1`). To publish: commit and push `install.ps1` with your changes, then create a GitHub Release tagged `v<version>` (e.g. `v5.0.0`) and attach `NetworkMonitor-Setup.exe` and `NetworkMonitor-Setup.exe.sha256`. If `install.ps1` and the Release don't match, the one-command install refuses to run.

To run straight from source instead (after `build.bat` ran once), use `start.bat`, or from a Command Prompt opened as Administrator:

```bat
pip install --require-hashes -r requirements.txt
python app.py
```

Full instructions (server mode, email setup, rules, upgrading) are in [`docs/USER_GUIDE.txt`](docs/USER_GUIDE.txt). How it works, in plain English, is in [`docs/EXPLAIN.md`](docs/EXPLAIN.md). Version history is in [`CHANGELOG.txt`](CHANGELOG.txt).

## Web interface

Open **https://localhost:1717** and select **Log in**. You see your network as a map, grouped by the kind of device. Admins pick what needs them and get three steps: what is wrong, why it matters, how to fix it. **History** shows what happened day by day, and **Settings** holds everything else, such as devices, alerts, rules, the tamper-evident log and passwords. Viewers only see whether devices are up or down. It also works on a phone, and in light or dark. The public start page shows no data about your network. The page is made of our own files in `web_assets/`; nothing is loaded from the internet.

## Configuration

Everything is set on the **Settings** page. `devices.example.csv` shows the format for a device list upload. To keep the mail password out of the database, use the `NETMON_SMTP_PASSWORD` environment variable.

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

Python, Nmap, SQLite, Flask + Cheroot (HTTPS), pywin32 (service and named pipe), CustomTkinter, pystray, cryptography, keyring.

## Status

Version 4. A hands-on cybersecurity learning project.

## License

[MIT](LICENSE). This covers our own code. The packages installed with the app keep their own licenses; most are MIT, BSD or Apache, and pystray is LGPL-3.0. Nmap is not included and has its own license.
