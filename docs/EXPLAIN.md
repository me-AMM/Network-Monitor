# How Network Monitor works, in plain English

For the team and for examiners. Each phase adds a chapter.

## Phase 1: four bug fixes

### 1. The private data folder (`data_dir.py`, `installer.iss`)

**The problem.** Settings, password files, keys, incidents and the mailbox were next to the program, and every Windows user of the PC could read that folder. One of the files, `secret.key`, signs the web page's sign-in cookies. With it, someone could make their own admin cookie and skip both the password and the one-time code.

**The fix.** There are two folders now:

| Folder | Who can open it |
|---|---|
| `Network Monitor\` (the program) | Everyone can read and run it. Only administrators can change it. |
| `Network Monitor\data\` (everything it writes) | Only Administrators and SYSTEM. |

**Upgrading.** `data_dir.prepare()` does this once, in this order:

1. Make the `data` folder and close it to normal users, before anything is in it.
2. Copy every old file into it and compare each copy with its original (SHA-256).
3. Only when all copies are correct, delete the originals.
4. Delete the old `secret.key`, `web_key.pem` and `web_cert.pem` without copying them. The program makes new ones.

If a copy fails, nothing is deleted and the next start tries again. If a file already exists in `data` with other content, both are kept: the second one goes to `data\older_files\`.

**Why copy instead of move?** A file that is moved on the same disk keeps its old permissions, so it would still be readable.

### 2. Three kinds of scan result (`scanner.py`, `parser.py`)

**The problem.** We ran nmap with `--open`. Then nmap leaves out a device that has no open ports, so the program thought it was switched off, and a "Telnet is open" incident stayed open after Telnet was closed.

**The fix.** `--open` is gone, and the parser tells these apart:

| nmap says | Status | May close incidents? |
|---|---|---|
| Device is up, scan complete, no open ports | `ok` | Yes |
| Device did not answer | `host_down` | No |
| Device is up, scan ran out of time | `timeout` | No |
| Result cut short or incomplete | `error` | No |

The rule: only a complete scan is proof that a port is closed.

### 3. The incident file is open in Excel (`monitor.py`, `worker.py`)

**The problem.** Excel locks `incident_reports.csv`. The program wrote the incident to its journal, failed on the CSV, and never tried again. The integrity check then saw a difference between the two and reported tampering.

**The fix.** A change that cannot be written goes to `incident_pending.json`. The incident counts and the alert is sent straight away. Every round (30 seconds) the program tries to write the CSV again.

The pending file holds only our own changes (new rows, changed fields, rows to archive), not a copy of the whole list. So when someone edits the CSV in the meantime, that edit is still there and is still reported.

If even the journal cannot be written (disk full), nothing is recorded yet, and the program tries again in the next round.

### 4. A permanent ID for each device (`device_ids.py`)

**The problem.** Files were named after the device, with special characters replaced. "cam 1" and "cam_1" both became `cam_1`, so they shared one baseline (the saved normal state). And after an IP change, the new device was compared with the old device's baseline.

**The fix.** Each device gets a random ID, kept in `scans\device_ids.json`, and its files are named after that.

| What happens | ID and baseline |
|---|---|
| Someone types a new IP address | New: it may be another device |
| An admin confirms a move (same MAC address) | Kept |
| The device is removed and added again with the same IP | Kept |
| The device is renamed | New: the program cannot know it is the same device |
| A scan finishes after its device got a new IP or was removed | The result is thrown away |

### Known limits

- An administrator, or malware running as one, can still read everything. The files are not encrypted.
- Running from source (`start.bat`) uses a `data` folder too, but does not change its permissions.
- Copies you made yourself in the program folder under other names are not moved, and stay readable.
- When Windows Credential Manager cannot be used, the journal key is a file (`journal\journal.key`). An upgrade moves that key but does not replace it, because a new key could not check the old entries.
- A device behind a firewall that hides all its ports counts as "no open ports": the scan can only see what this PC can reach.
- If the same field of the same incident is edited in Excel while our own change to it is waiting, ours wins.

### Check by hand on a real installation

The automatic tests never change Windows permissions, so these need a real installation:

1. Upgrade a 4.2.0 installation. The setup must say that the data moved and ask for new passwords.
2. Sign in as a **standard** Windows user and open `C:\Program Files\Network Monitor\data`: Windows must refuse. Do not type an administrator password there.
3. As administrator: `icacls "C:\Program Files\Network Monitor\data"` must list only Administrators and SYSTEM.
4. Next to the program there must be no `secret.key`, `users.json`, `settings.json`, `web_key.pem` or `mailbox`.
5. Devices, incidents, rules and mailbox messages must still be there, and Log integrity must say OK.
6. Run the same setup again, then repeat steps 2 and 3.
7. In the window, try *Devices > Restore a saved device list* and *Rules > Restore previous rules*.

### Five questions an examiner may ask

**1. Why was a readable `secret.key` worse than a readable password file?**
The password file holds only a hash, which still has to be cracked, and an admin also needs the one-time code. The key signs the cookie that says "this person has already signed in". Whoever has it can write that sentence themselves.

**2. Why replace the keys, if the folder is protected now?**
Protection starts today. Someone may have copied the keys before, and a copied key works until it is changed. That is also why we ask for new passwords.

**3. How do you know a port is closed, and not just hidden by a failed scan?**
We accept only a scan that nmap finished, for a device that answered. A timeout, a device that is off, or an incomplete result closes nothing.

**4. If you hide the "tampering" message while Excel has the file open, can an attacker use that?**
We do not switch the check off. It compares the journal with the CSV plus our own waiting changes. An edit by anyone else is still a difference and is still reported. There is a test for this (`test_real_outside_edits_are_still_reported`).

**5. Why not use the MAC address as the device ID?**
We often do not know it: it is only visible on the same network, not through a router. It can also be copied, and phones change theirs. So we use it as evidence for a move, and an admin confirms it.

## Phase 2: real detection

### 1. Two rule files (`rules.py`)

**The problem.** Built-in rules and the user's changes were in one file. An upgrade had to either overwrite the changes or leave the old rules forever.

**The fix.** `rules.csv` belongs to the program. `data\my_rules.csv` holds only the user's rules, and wins for the same port. When an old 4.2.0 table is found, we compare it with the table 4.2.0 shipped (`rules_v420.csv`) and keep only the rows that differ. A rule the user had deleted becomes a rule that opens no incident.

If the rules cannot be read, a scan says "not judged" and changes no incident. Before, it found nothing and closed everything.

### 2. Every rule port is scanned (`scanner.py`, `scan_incidents.py`)

**The problem.** The scans looked at nmap's most common ports. Of the 85 rules that open incidents, the quick scan covered 31 and the deep scan 52.

**The fix.** We give nmap an exact list: every port with a rule plus the common ones (302 for a quick scan, 1,058 for a deep scan).

**Old baselines.** A baseline is the saved normal state. It cannot say whether port 8123 is new if it never looked there. So a port that is scanned for the first time joins the baseline quietly. A risky service on it still opens an incident.

### 3. The service decides, then the port (`matching.py`)

| What nmap tells us | How sure | Example |
|---|---|---|
| It recognised the service (`method="probed"`) | Confirmed | Telnet on port 8023 is flagged |
| It names a product, but is not certain | Likely | A Telnet server with a login prompt |
| Only a name from its port table | Not confirmed | Port 23 is open but says nothing |

A name from the port table is a guess from the number, so we never use it as evidence. nmap's port table has no product names, so a product name means that something answered.

A risky port that says nothing still opens an incident, marked "not confirmed": silence could hide a real risk. When another service is recognised there, the port's rule does not apply.

nmap does not recognise the same service in every scan. We remember a recognised service for 24 hours, as long as the port stays open. Otherwise incidents would open and close all day.

### 4. The UDP scan (`scanner.py`, `parser.py`, `scheduler.py`)

UDP has no greeting. A closed port usually sends back "nothing here", but an open one may stay silent, and so does a firewall. nmap calls that `open|filtered`. We call it unknown: it opens nothing and closes nothing.

The scan has two steps: a quick look, then a closer look at only the ports that answered. On our test PC a closer look at every port took 32 seconds instead of 2.

It covers the 24 rules that say `udp` or `tcp+udp`: 7, 9, 13, 17, 19, 37, 53, 69, 88, 111, 123, 161, 389, 427, 464, 623, 1194, 1900, 2049, 3283, 5060, 6881, 11211 and 17500. All other rules are for TCP.

### 5. Three failed pings (`monitor.py`)

One lost ping is normal, for example on Wi-Fi. An incident opens after three in a row, about a minute after the first. A device that never answered since the start gets the same incident, labelled "Already down when monitoring started".

### 6. References (`references.py`)

Every ATT&CK and CVE number was read at the official source on 26 December 2026. Rules without a clearly fitting page have none, for example Radmin, rlogin and the industrial protocols. A CVE is shown only when nmap was certain about the product and the version is in the affected range.

### Scan times

Measured on 127.0.0.1 only, one run after the other, so **not** a promise for real devices:

| Scan | 4.2.0 | Now |
|---|---|---|
| Quick (2 runs each) | 11.5 s | 11.5 s |
| Deep (1 run each) | 48.9 s | 48.7 s |
| UDP | did not exist | 1.6 s |

This PC answers at once on every port. A device behind a firewall stays silent, and there every extra port costs time. Measure your own devices with `python benchmark.py compare`.

### Known limits

- The real cost on a network is not measured yet, and neither are misses and false alarms. That is Phase 3.
- A UDP service that stays silent is never found. When SNMP is fixed with a firewall that drops packets, its incident stays open, because silence is not proof.
- If a harmless service is replaced by a silent risky one on the same port, the old name is used for up to 24 hours.
- A web page on a port such as 9200 opens a "Normally Elasticsearch, not confirmed" incident even if it is something else.
- A version number is not proof of a weakness: Linux distributions often repair a program without changing it.
- An incident keeps the text it had when it opened, also when a later scan is more certain.
- Scanning can disturb old industrial equipment (Modbus, Siemens S7). Do not add such devices without permission from whoever runs them.

### Check by hand

1. Upgrade the real installation, then look at *Scan results*: Quick, Deep and UDP each show a result, and each finding has the three lines.
2. If you had changed rules: *Rules* must still show them, and `data\my_rules.csv` must hold only those.
3. Unplug a device you own: no incident after the first missed check, one after about a minute, closed when it is back.
4. Run `python benchmark.py compare` against devices you own and write the times down.

### Five questions an examiner may ask

**1. Why not simply trust the name nmap prints?**
For a port that says nothing, nmap prints the usual name for that number. Port 23 is printed as "telnet" even when a web page runs there. We look at how nmap learned the name.

**2. Why open an incident that is "not confirmed"?**
Missing a real Telnet server is worse than checking a port once. We say honestly that we are not sure, so the reader can judge.

**3. You scan more ports. Why is there no flood of "new port" incidents after the upgrade?**
"New" means: closed before, open now. For a port nobody looked at before, we cannot say that. It joins the baseline the first time, and only a change after that is new.

**4. Why does a silent UDP port not count as open, when nmap says `open|filtered`?**
That means "open or blocked, I cannot tell". Counting it as open would raise false alarms on every device with a firewall. We list those ports as unknown instead of hiding them.

**5. How do you know your CVE references are right?**
Each was read in the CVE Program's own record, and the tests check versions just inside and just outside each range. We still write "possible", because a version number cannot show whether the repair was added separately.

## Phase 3: proof

### 1. One command runs every test (`conftest.py`, `pytest.ini`)

Six of our test files were long scripts of their own. They are pytest tests now, so `python -m pytest` runs everything. We compared the label of every check before and after: all 259 are still there.

`conftest.py` does two things. All data goes to a temporary folder, never to the real one. And every test file starts with an empty folder and fresh settings, so one file cannot spoil the next.

### 2. Pinned packages (`requirements*.txt`)

We write down which packages we want in the `.in` files. The `.txt` files are made from them and hold the exact version and the SHA-256 fingerprint of every file. If a file on the internet is changed later, the installation stops.

`pip-audit` compares our versions with a public list of known vulnerabilities. It found one, in Pillow: CVE-2026-137940. It crashes programs that use a function called ImageMath on a crafted picture. We never use ImageMath and only open our own logo, and the repaired version was not published yet on 27 December 2026. So it is written down as an exception, with the reason, in `.github/workflows/tests.yml`.

### 3. GitHub runs the tests (`.github/workflows/tests.yml`)

Every push starts a fresh Windows PC at GitHub that runs all tests and the vulnerability check. nmap is not installed there, so the 6 tests that need it are shown as skipped. They run on our own PCs.

### 4. The lab (`lab/`)

The lab is 16 small containers: eight with risky services, seven that must stay quiet and one that is unclear. Their network has no way out, and nothing is opened on the PC.

**How we keep it honest:**

- `lab/expected.csv` says what should be found. It was committed before the first scan, so we could not fit it to the results.
- Before measuring, `measure.py` reads from Linux itself which ports are really open in each container. It stops when that differs from the list.
- Both versions use the same nmap 7.993 in the same lab, and take turns in going first.
- Only the start of nmap is replaced: it runs inside the lab, because Windows cannot reach containers directly. The nmap options, the rules and the incidents are each version's own code.

**What came out** (all numbers are in [`LAB_RESULTS.md`](LAB_RESULTS.md)): of 13 risky services, 4.2.0 found 3 by itself and 4.3.0 found 11. The lab also found a bug in 4.3.0 that no test had caught.

### 5. The MQTT bug (`parser.py`)

MQTT is a message service for smart devices. In a Deep scan, nmap runs a small script that asks the MQTT broker about itself, and writes the answer where the service name belongs: "mosquitto version 2.1.4" instead of "mqtt". Our rule did not know that name. So the Deep scan closed the correct incident, and the next Quick scan opened it again.

Real service names have no spaces and do not start with a version number. When we see such text, we store it as the product and call the service "mqtt".

### Known limits

- The lab was made by the same people as the rules. It proves that these cases work, not that every network works.
- Two of the 13 services are still missed: Redis on a port no scan looks at, and TFTP, which does not answer nmap.
- A web page on port 9200 is still a false alarm, marked "not confirmed".
- The GitHub workflow has been written but has not run yet: that needs a push. GitHub's PC has no nmap, so 6 tests are skipped there.
- Pillow has a known vulnerability that does not affect us. Update it as soon as version 13.1.0 is out.

### Check by hand

1. Run `python -m pytest`: everything passes, and nothing is skipped on a PC with nmap.
2. After the first push, open the *Actions* tab on GitHub: both jobs must be green.
3. Start the lab and run `python lab/measure.py check`: it must say that the lab is closed off.
4. Run `build.bat` once: it now installs the pinned packages.

### Five questions an examiner may ask

**1. You built the lab yourselves. Is that not cheating?**
It limits what the result means, and we say so. But the list of expected results was committed before the first scan, the raw results are published, and the lab made us look bad twice: a bug in our own release and a false alarm.

**2. Why did 4.2.0 find only 3 of 13?**
It looked at the 200 most common ports, had no UDP scan, and judged by the port number alone. Seven services were on ports it did not scan or on UDP, and three were called a web page because of their port.

**3. Why not scan all 65,535 ports, so nothing is missed?**
Time. Every device would take much longer, above all the ones behind a firewall. We look at the ports with a rule and the common ones, and say openly what that misses.

**4. How do you know the lab really runs what your list says?**
We do not ask nmap, because nmap is what we test. The script reads the open ports from Linux inside each container and stops if one is missing or extra. That check found a mistake in the lab before the first scan.

**5. Why pin packages, if new versions repair problems?**
Pinning does not mean never updating. It means that an update is a decision: we change the list, run the tests, and everyone gets the same files. The audit tells us when an update is needed.

## Phase 4: a stronger base

Not done yet from the plan: a new lab run for 5.0.0. The lab numbers in this document are from the versions named there.

### 1. A Windows service (`winservice.py`, `app.run_service`)

A normal program stops when you sign out. A Windows service starts with the PC. Ours runs as SYSTEM, because nmap needs full rights to recognise operating systems. If it crashes, it ends with an error code and Windows starts it again.

The program is now packed as a folder. A one-file program unpacks its libraries into a temporary folder at every start, and with full rights that would give an attacker a place to swap one.

Windows never lets a service show an icon. So a small program of its own does that (`service_icon.py`), for each person who signs in. It has no Administrator rights and cannot read the private data. It only asks Windows whether the two services run. To stop or start them, Windows asks for Administrator rights. The engine writes the address of the web page into `web_address.txt`, because the icon cannot read the settings.

### 2. One database (`store.py`, `old_files.py`)

SQLite is one file and part of Python. A change is written completely or not at all, so a power cut cannot leave half an incident.

The move from the old files goes in this order: write everything into a new file, read it back, compare every row with the old files, and only then rename the new file. Before the rename the old files count, after it the database. We cut the move off at every single file operation in a test, and no data was lost.

An incident is written in two places, the journal and the database. A small note called "unfinished" is saved first. If the PC stops in between, the next start reads the note and finishes the job.

### 3. The web page as its own process (`web_service.py`, `pipe.py`, `engine_api.py`)

The web page is the part that strangers on the network can reach. So it runs under a Windows account that has almost no rights and cannot open the data folder. It talks to the engine through a named pipe, a kind of phone line inside the PC that only these two accounts can use.

The engine answers only what is on a fixed list (every function marked with `@allow`). It checks the session on every request. Someone who breaks into the web page still cannot read the database, the keys or a password hash.

### 4. The web page does everything (`engine_actions.py`, `web_admin.py`, `gui.py`)

`engine_actions.py` does the work, `web_admin.py` hands the buttons of the page on to it. The window shrank from 1,889 to about 240 lines. It keeps what the web page cannot do itself: the first password, another port when the page cannot start, and the reset of the admin sign-in.

The mail password is never sent to the browser. If you change the mail server, you must type the password again. Otherwise someone with a stolen session could enter their own server and receive the saved password.

### 5. The authenticator app (`totp.py`, `users.py`)

The phone and the PC share a secret key. Both calculate six digits from the key and the time, new every 30 seconds. We accept one step before and after, because clocks differ a little. The last used step is saved, so a code never works twice, not even after a restart.

Recovery codes are for a lost phone. We store only their hashes. The key itself must be stored readable, because the engine needs it to calculate.

### 6. Telegram alerts and the heartbeat (`outside.py`)

Both are off until an admin switches them on. They need no extra package.

**Telegram** gets the same alerts as email. The class `Telegram` is a `Mailer` with another way to send, so alerts within 20 seconds become one message and a failed one is tried once more. Telegram keeps messages on its servers. So we leave out the details and replace every IP and MAC address with `[address]`. Device names do go out.

**The heartbeat** solves a different problem: a dead PC cannot send an alert. The engine calls one web address every 5 minutes. A service outside notices when the calls stop, and warns. The call is only made when monitoring really works: the main loop runs and a round of pings ended in the last 5 minutes. A program that hangs therefore looks the same as a PC that is off. A pause that somebody chose does not stop the calls.

The bot token and the heartbeat address are secrets, like the mail password. They are in the private database, and are never shown again, logged or put into an error message. The program follows no redirects and accepts only real certificates.

### Known limits

- Both services run on a real installation with the right accounts and rights. Not proven: the start before anyone signs in. After two logged restarts the services started by themselves about 2 minutes 20 seconds after Windows, but each time somebody had signed in shortly before. Windows is set to start them without a sign-in. Step 2 below would prove it.
- Not tried on the real installation: the web page while the engine is stopped (step 5), and the reset of the admin sign-in (step 6). The automatic tests cover both.
- As a service there is no popup for a new incident, and the icon next to the clock does not count them. Use email or Telegram alerts.
- When the internet is down, Telegram and most email alerts are lost after one more try. The incident stays on the web page, and the heartbeat service warns.
- The heartbeat service learns the public address of the network and when the PC is on.
- A device that has an address in its name shows the last number of it in Telegram, for example `camera-17`.
- Someone who takes over the web page process can misuse the session of an admin who is signed in at that moment.
- An administrator of the PC can read the key of the authenticator app and reset the sign-in.
- The key is typed into the phone by hand. A QR code would need one more package.

### Check by hand

1. Back up the `data` folder. Install the new version over 4.3.0 with the service switched on. All devices and incidents are there, and the Log page says OK.
2. Restart the PC and do not sign in. After about three minutes, open the web page from another device.
3. Sign in on the PC, connect your phone, save the recovery codes. Sign in from another PC with a new code. Try the same code twice: the second time fails.
4. As a normal Windows user, open `data` and `web`: Windows refuses both.
5. In `services.msc` stop "Network Monitor": the web page says that the engine is off. Start it again.
6. Stop the service, start the program, use "Reset the admin sign-in", and connect the phone again.
7. Telegram: make a bot, press "Save and find my chat", send a test message, then switch off a monitored device. The message comes within about two minutes and has no address.
8. Heartbeat: make a check at a monitoring service (period 5 minutes, grace 10), call it once, then stop the service "Network Monitor" for 20 minutes. The service must warn you. Start it again.
9. Uninstall: both services and the firewall rule are gone, and `data` is still there.

### Five questions an examiner may ask

**1. Why two processes? One is simpler.**
The engine needs full rights for nmap. The web page is what others can reach. If both are one process, a mistake in the web page gives away the whole PC. Apart, it gives away a process that can only ask for a fixed list of things.

**2. Why SQLite and not a database server?**
One program on one PC writes to it. A server would be another service to install, protect and update. SQLite is a file with safe writes and is already part of Python.

**3. How does the PC know the code of the phone without internet?**
Both have the same key and the same time. The code is HMAC-SHA1 of the key and the number of 30-second steps since 1970, cut to six digits. Our function gives the official test values of RFC 6238.

**4. SHA-1 is broken. Why do you use it?**
Collisions were found in SHA-1: two texts with the same hash. HMAC does not depend on that, and nobody knows a practical attack on HMAC-SHA1. Many authenticator apps support only this variant.

**5. Six digits are only a million possibilities. Can they be guessed?**
Not in practice. The attacker needs the password first. After 5 wrong tries the address waits 5 minutes, and after 10 wrong codes from any addresses that user waits too. That is about 2,900 tries a day against codes that change every 30 seconds, with three valid at a time: a chance of under 1% per day, and every try is in the log.

## Phase 4, part 2: the new look

### 1. One page that asks for data (`web.py`, `web_assets/app.js`)

Before, the server drew a new page for every click. Now the browser loads one page and a few small scripts, and then only asks for data (`/api/net`, `/api/history` ...). Every button sends a form and gets a short text back. That makes the zoom and the live updates possible.

The rules for security did not change. The engine still checks the session and the role on every request. The scripts are our own files: the page forbids scripts from other places and scripts inside the page. A device name can hold anything, even program code, so every text goes through one function (`esc`) before it is shown.

### 2. The map (`net.js`, `art.js`)

Devices are grouped by kind (`kinds.py`). The kind is a guess from the scan: ports, maker, operating system. An admin can overrule it. Each group is a patch of honeycomb. A group starts at the eye and moves outwards until it overlaps nothing, so the map fits for 1 device and for 100. The drawings are written by us as shapes, so there are no image files to load.

### 3. Three steps instead of a report (`stories.py`, `device.js`)

`stories.py` turns an incident into five things: a short name, what is wrong, why it matters, how to fix it, and how sure we are. The texts come from the rules and the scan. The page shows one step at a time.

"I did it, check again" starts a real check in the engine. The page notes the time. Only a check or scan that ended after that time counts as an answer. If the scan could not finish, the page says that it does not know. It never says "fixed" because of an old result.

### 4. "They went quiet together"

If three or more devices stop answering within 60 seconds, one shared box is the likely cause. So the page shows one problem, not twenty. If one of the devices is a router or Wi-Fi box, it is named as the place to start. We cannot see cables, so the page calls this a guess.

### 5. History (`history.js`)

The same incidents as before, told as sentences and sorted by day. An outage of many devices is one entry. The CSV export still has every incident.

### Known limits

- Tested with pretend devices in Edge without a window, also at phone size. Not tested with 100 real devices, on a real phone, or in Firefox and Safari.
- A viewer sees names, but no kinds, addresses or risks. So all devices have the same picture there.
- Two causes at the same moment look like one outage. An outage where devices drop out more than 60 seconds apart looks like several.
- The page needs JavaScript. Without it only the start page and the sign-in work.
- Old incidents that ended long ago are only in the CSV export.

### Check by hand

1. Open the page, pick a group, then a device. The Back button and Esc go one step back.
2. Switch off a device you own. After about two minutes it is red. Switch it on, choose "I did it, check again": it says the device is back.
3. Switch off a Wi-Fi box with three or more devices behind it. The page shows one problem.
4. Open the page on your phone. Sign in as the viewer and as the admin.
5. Settings: change the kind of one device, and choose light, then dark.

### Five questions an examiner may ask

**1. Why no framework such as React?**
The page has three places and about 1,000 lines. A framework would add hundreds of packages to check and update, and the team must be able to explain every line.

**2. The browser now gets data and draws it. Can a viewer read hidden data?**
No. The engine leaves it out before it answers. A viewer's answer holds only name, status and time. A test checks this, and that every admin button refuses a viewer.

**3. What if a device calls itself `<script>...`?**
It is shown as text. Two walls stand in the way: `esc()` turns the signs into harmless text, and the browser is told to run only scripts from our own files.

**4. How do you know that "fixed" is true?**
The check must have ended after the button was pressed, it must have finished, and the incident must be closed by the engine. If one of these is missing, the page does not say it.

**5. How sure is the "went quiet together" message?**
It is a guess from the time only, and the page says so. It changes no data: every device still has its own incident in the log and in the export.
