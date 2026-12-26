"""Gives every device a permanent ID. The baseline and scan files are named after the ID, not the device name.

scans\\device_ids.json:   {"cam 1": {"id": "3fa9c1d27b60", "ip": "192.168.1.30"}, ...}

When does a device keep its ID (and so its baseline and scan results)?
- nothing changed, or an admin confirmed that it moved to a new IP address (same MAC):   same ID
- someone typed a new IP address: it may be another device:                              new ID, old files deleted
- removed from the list: the ID is kept, so adding it again with the same IP address undoes the removal
- renamed: the app cannot know that it is the same device:                               new ID
"""
import json, os, re, secrets, threading

LOCK = threading.RLock()        # take this one before monitor.FILE_LOCK, never the other way round
KINDS = ("quick", "deep", "udp")


def _registry(folder):
    return os.path.join(folder, "device_ids.json")


def _read(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(folder, entries):
    os.makedirs(folder, exist_ok=True)
    path = _registry(folder)
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        json.dump(entries, f, indent=1)
    os.replace(path + ".tmp", path)


def _new_id():
    return secrets.token_hex(6)


def load(folder):
    """{name: {"id", "ip", "removed"}}. Raises OSError when the file exists but cannot be read now: starting an
    empty list then would give every device a new ID and lose all baselines."""
    path = _registry(folder)
    with LOCK:
        try:
            with open(path, encoding="utf-8") as f:
                return dict(json.load(f))
        except FileNotFoundError:
            return {}
        except (ValueError, TypeError):                # damaged: keep it for inspection and start again
            os.replace(path, path + ".damaged")
            return {}


def file_path(folder, what, name, kind):
    """Where the 'baseline' or 'latest' file of this device is. A name seen for the first time gets an ID."""
    with LOCK:
        entries = load(folder)
        if name not in entries:
            entries[name] = {"id": _new_id(), "ip": ""}
            _save(folder, entries)
        return os.path.join(folder, f"{what}_{entries[name]['id']}_{kind.lower()}.json")


def is_current(folder, name, ip):
    """False when the device was removed or got another IP address (for example while it was being scanned)."""
    entry = load(folder).get(name)
    return entry is None or (not entry.get("removed") and entry["ip"] in ("", ip))


def sync(folder, devices):
    """Call this with the device list at start-up and after every change of the list."""
    with LOCK:
        entries = load(folder)
        before = json.dumps(entries)
        dropped = []
        for name, ip in devices:
            entry = entries.get(name)
            if entry is None:
                entry = {"id": _new_id(), "ip": ip}
                _adopt_old_files(folder, name, ip, entry["id"])
            elif entry["ip"] not in ("", ip):
                dropped.append(entry["id"])
                entry = {"id": _new_id(), "ip": ip}
            entries[name] = {"id": entry["id"], "ip": ip}
        names = {name for name, _ in devices}
        for name, entry in entries.items():
            if name not in names:
                entry["removed"] = True
        if json.dumps(entries) != before:
            _save(folder, entries)                     # first the list, then the files nobody uses any more
        for old_id in dropped:
            for what in ("baseline", "latest"):
                for kind in KINDS:
                    _remove(os.path.join(folder, f"{what}_{old_id}_{kind}.json"))


def move(folder, name, new_ip):
    """An admin confirmed that this device (same MAC) now uses new_ip: it keeps its ID."""
    with LOCK:
        entries = load(folder)
        if name in entries:
            entries[name]["ip"] = new_ip
            _save(folder, entries)


def _remove(path):
    try:
        os.remove(path)
    except OSError:
        pass


def _adopt_old_files(folder, name, ip, new_id):
    """Version 4.2.0 and older named the files after the device name, so 'cam 1' and 'cam_1' shared them, and a
    changed IP address kept them. Takes over only the files that belong to this device: same IP address, or the
    same MAC as its newest scan. The others stay where they are and are not used."""
    old = re.sub(r"[^A-Za-z0-9_.-]", "_", name)

    def files(what):                                   # version 1 had no scan type: that was the Deep scan
        for ending, kind in (("_quick", "quick"), ("_deep", "deep"), ("", "deep")):
            path = os.path.join(folder, f"{what}_{old}{ending}.json")
            data = _read(path)
            if data:
                yield path, os.path.join(folder, f"{what}_{new_id}_{kind}.json"), data

    macs = set()
    for path, target, result in list(files("latest")):
        if result.get("name") == name and result.get("ip") == ip:
            macs.add(str((result.get("scan") or {}).get("mac") or "").lower())
            _take(path, target)
    for path, target, scan in list(files("baseline")):
        if scan.get("ip") == ip or (scan.get("mac") and scan["mac"].lower() in macs):
            _take(path, target)


def _take(path, target):
    if not os.path.exists(target):
        try:
            os.replace(path, target)
        except OSError:
            pass
