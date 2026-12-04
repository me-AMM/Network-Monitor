<p align="center"><img src="logo/netmon_logo_1024.png" alt="Network Monitor logo" width="320"></p>

# Network Monitor

A cross-platform (Windows and Linux) network monitoring tool that pings your devices, scans them with **Nmap**, and opens an incident when something goes offline or looks risky. It checks open ports against a rules list of about 196 known risky services (informed by MITRE ATT&CK and CVE data), explains findings in plain English, and alerts the admin by email, tray notification, GUI, or web dashboard.

> **Authorized use only.** Scan only devices and networks you own or have written permission to test. The app asks for explicit scan consent on first run and does not scan until you give it.

## Features

- **Uptime monitoring:** pings every device every 30 s; one incident opens when a device goes down and closes when it returns.
- **Quick and Deep scans:** quick scan (top 200 ports) runs automatically with staggered slots per device; deep scan (top 1,000 ports + OS detection) on demand.
- **Baselines:** each device keeps a normal state per scan type and reports *new open port*, *software changed*, and *device changed (MAC)*.
- **Risk rules:** editable `rules.csv` (port, service, meaning, risk, action) with validated upload, automatic backups, and restore.
- **Moved-device detection:** finds a known MAC at a new IP and asks the admin to confirm (never changes the address automatically).
- **Alerts:** email (SMTP, grouped to avoid floods), tray icon states, desktop popups.
- **Interfaces:** desktop GUI (CustomTkinter), system tray, and an HTTPS web dashboard with viewer/admin roles; headless server mode on Linux.
- **Security hardening (v4):**
  - Single instance and a fixed web port
  - HTTPS with a self-signed certificate and fingerprint display
  - Secure, HttpOnly, SameSite cookies, with session timeouts
  - CSV formula-injection protection
  - Tamper-evident, HMAC-chained audit journal, with the key stored in the OS keyring

## Quick start

**Windows:** run `build.bat` as Administrator, then launch the "Network Monitor" shortcut.
**Linux:**

```bash
chmod +x install.sh run.sh launch-gui.sh
./install.sh              # desktop; use --server for headless
sudo ./run.sh
```

Then open `https://localhost:1717`, set the admin password, and add your devices. Requires Python 3 and [Nmap](https://nmap.org/).

```bash
pip install -r requirements.txt
python app.py
```

Full instructions (server mode, email setup, rules, upgrading) are in [`docs/USER_GUIDE.txt`](docs/USER_GUIDE.txt). Version history is in [`CHANGELOG.txt`](CHANGELOG.txt).

## Configuration

Copy `settings.example.json` to `settings.json` and `devices.example.csv` to `devices.csv`, or let the app create them on first run. For email, prefer the `NETMON_SMTP_PASSWORD` environment variable over storing the password in the file.

## Tests

No network needed:

```bash
python selftest.py
python test_v2.py
python test_extras.py
python test_security.py
```

## Tech

Python, Nmap, Flask + Cheroot (HTTPS), CustomTkinter, pystray, cryptography, keyring.

## Status

Version 4. Personal project, developed as a hands-on cybersecurity learning project.
