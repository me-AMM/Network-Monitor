"""Upload and empty the device list (desktop window only).

Upload REPLACES the device list with a checked CSV file (first line: device_name,ip_address).
Empty clears it. Both save a copy of the current list first (backups\\devices, newest 20 kept),
so a mistake can be undone by uploading the copy again.
"""
import csv, glob, hashlib, os
from datetime import datetime

import csv_safe, monitor, shared, store

BACKUP_DIR = os.path.join(monitor.DATA_DIR, "backups", "devices")
KEEP_BACKUPS = 20
MAX_FILE_BYTES = 256 * 1024           # a 50-device list is a few KB; anything this big is the wrong file
NAME_COLUMNS = ("device_name", "name", "device")
IP_COLUMNS = ("ip_address", "ip")


def _norm(header):
    return (header or "").strip().lower().replace(" ", "_")


def read_upload(path):
    """(devices, problems). devices is a list of (name, ip) only when problems is empty.
    Every row is checked; all problems are listed at once so the file can be fixed in one go."""
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            return [], [f"The file is larger than {MAX_FILE_BYTES // 1024} KB. Pick the device list CSV file."]
        with open(path, newline="", encoding="utf-8-sig") as f:
            rows = list(csv.reader(f))
    except UnicodeDecodeError:
        return [], ["The file is not a text CSV file (save it as CSV UTF-8)."]
    except OSError as e:
        return [], [f"The file could not be read ({e})."]

    rows = [r for r in rows if any(cell.strip() for cell in r)]
    if not rows:
        return [], ["The file is empty. To remove every device, use Empty device list instead."]
    header = [_norm(h) for h in rows[0]]
    name_col = next((header.index(c) for c in NAME_COLUMNS if c in header), None)
    ip_col = next((header.index(c) for c in IP_COLUMNS if c in header), None)
    if name_col is None or ip_col is None:
        return [], ["The first line must be: device_name,ip_address"]

    problems = [f"Line {r}, column {c}: starts with = + - @ (a spreadsheet formula), which is not allowed."
                for r, c in csv_safe.find_formula_cells(rows[1:])]

    devices, seen = [], {}
    for i, row in enumerate(rows[1:], start=2):
        name = row[name_col].strip() if name_col < len(row) else ""
        ip = row[ip_col].strip() if ip_col < len(row) else ""
        one, error = shared.validate_devices([(name, ip)])
        if error:
            problems.append(f"Line {i}: {error}")
            continue
        key = name.lower()
        if key in seen:
            problems.append(f"Line {i}: the name {name} is already used on line {seen[key]}.")
            continue
        seen[key] = i
        devices.append(one[0])

    if not devices and not problems:
        problems.append("The file has no devices. To remove every device, use Empty device list instead.")
    if len(devices) > shared.MAX_DEVICES:
        problems.append(f"The file has {len(devices)} devices. The limit is {shared.MAX_DEVICES}.")
    return (devices, []) if not problems else ([], problems)


def file_sha256(path):
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return ""


def list_backups():
    """The names of the saved lists, newest first."""
    return sorted((os.path.basename(p) for p in glob.glob(os.path.join(BACKUP_DIR, "devices_*.csv"))), reverse=True)


def backup():
    """Writes the current list as a CSV file into backups\\devices. Returns its path, or None if the list is empty."""
    devices = store.db.devices()
    if not devices:
        return None
    os.makedirs(BACKUP_DIR, exist_ok=True)
    stamp = datetime.now().strftime("%Y-%m-%d_%H%M%S")
    target = os.path.join(BACKUP_DIR, f"devices_{stamp}.csv")
    n = 2
    while os.path.exists(target):
        target = os.path.join(BACKUP_DIR, f"devices_{stamp}_{n}.csv")
        n += 1
    csv_safe.write_rows(target, ["device_name", "ip_address"], devices)
    for old in sorted(glob.glob(os.path.join(BACKUP_DIR, "devices_*.csv")), key=os.path.getmtime, reverse=True)[KEEP_BACKUPS:]:
        try:
            os.remove(old)
        except OSError:
            pass
    return target
