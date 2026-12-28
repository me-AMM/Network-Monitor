# Network Monitor 5.0.0

A new look, and a stronger base underneath.

## Install

In PowerShell on Windows 10 or 11:

```powershell
irm https://raw.githubusercontent.com/me-AMM/Network-Monitor/main/install.ps1 | iex
```

## The new page

- Your network is a map, grouped by the kind of device. What needs you is red.
- Every problem has three steps: what is wrong, why it matters, how to fix it. "I did it, check again" starts a real check.
- Devices that go quiet together are shown as one problem, with a guess where to look first.
- A history by day, and one place for all settings. For phones too, light or dark.

## The base

- Runs as a Windows service, if you choose that in the setup. The web page is then a second service with almost no rights.
- One database instead of many files. Your old files are compared row by row and kept.
- Admins sign in with an authenticator app on their phone, plus recovery codes. The built-in mail server is gone.
- Alerts by email or Telegram, and an optional heartbeat that warns you when the monitoring PC itself stops.
- Up to 100 devices.

## Upgrading from 4.3.0

1. Back up the `data` folder as an administrator.
2. Quit the app (tray icon > Quit), then run the setup.
3. Sign in as admin on the monitoring PC. The page connects your authenticator app. Save the recovery codes.

## Good to know

- Tested with 100 pretend devices, not with 100 real ones.
- Upgrades were tried on one PC. Keep the backup until everything works for you.
- We have not repeated the lab measurement for this version. `docs/LAB_RESULTS.md` has the numbers of 4.2.0, 4.3.0 and the MQTT fix.
- The setup is not signed, so Windows may warn about an unknown publisher.
- Scan only devices and networks that you own or have written permission to test.
