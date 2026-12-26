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
- Without the `rules.csv` table a scan finds no risky services. This is older than Phase 1 and is planned for Phase 2.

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
