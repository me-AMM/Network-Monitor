# Network Monitor 4.3.0

**Security fix: please upgrade from 4.2.0, 4.1.0 or older.**

## Security

In 4.2.0 and 4.1.0, every Windows user of the PC could read the app's settings, password files, keys and mailbox. With `secret.key`, a local user could make an admin sign-in for the web page without the password or the code.

In 4.3.0 all data is in a `data` folder that only Administrators and SYSTEM can open. The setup moves your data there and replaces the web page key and the HTTPS certificate.

**After upgrading:**

1. Set new passwords: admin, viewer and mailbox, and the email account if its password was saved in the app.
2. Expect to be signed out once, and to see the browser's certificate warning again.
3. Delete copies of old data that you made yourself in the program folder.

PCs with only one Windows user are less exposed, but any program running as a normal user could read the files too.

## Better detection

- Every TCP port with a rule is scanned. A new UDP scan runs once a day per device.
- Rules follow the service that answered, on the ports that are scanned: Telnet on 8023 is found, and a web page on port 23 is not called Telnet.
- Every finding says why it matters, how to fix it and how sure the app is.
- A ping incident opens after three failed checks in a row, not one.
- Your own rules are kept apart from the built-in ones, so upgrades keep them.

## Other fixes

- Port incidents now close when a device has no open ports left.
- Incidents are no longer lost while `incident_reports.csv` is open in Excel.
- Devices with similar names no longer share a baseline.

## Good to know

- After the upgrade, new incidents may appear (ports that were not scanned before) and some may close.
- Scan time was measured on one PC only. Devices behind a firewall may take longer.
- A UDP service that does not answer is shown as unknown.
- The setup is not signed, so Windows may warn about an unknown publisher.

Upgrade: quit the app (tray icon > Quit), then run `NetworkMonitor-Setup.exe`. Details are in `docs/USER_GUIDE.txt`.
