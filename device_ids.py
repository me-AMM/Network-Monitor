"""Gives every device a permanent ID. Its baselines and scan results are stored under the ID, not the device name.

document "device_ids":   {"cam 1": {"id": "3fa9c1d27b60", "ip": "192.168.1.30"}, ...}

When does a device keep its ID (and so its baseline and scan results)?
- nothing changed, or an admin confirmed that it moved to a new IP address (same MAC):   same ID
- someone typed a new IP address: it may be another device:                              new ID, old results deleted
- removed from the list: the ID is kept, so adding it again with the same IP address undoes the removal
- renamed: the app cannot know that it is the same device:                               new ID
"""
import json, secrets, threading

import store

LOCK = threading.RLock()        # take this one before monitor.FILE_LOCK, never the other way round
KINDS = ("quick", "deep", "udp")


def _save(entries):
    store.db.put("device_ids", entries)


def _new_id():
    return secrets.token_hex(6)


def load():
    """{name: {"id", "ip", "removed"}}. Raises OSError when it cannot be read now: starting an empty list then would give
    every device a new ID and lose all baselines."""
    return store.db.get("device_ids", {})


def document(what, name, kind):
    """The name of the 'baseline' or 'latest' document of this device. A device name seen for the first time gets an ID."""
    with LOCK:
        entries = load()
        if name not in entries:
            entries[name] = {"id": _new_id(), "ip": ""}
            _save(entries)
        return f"{what}/{entries[name]['id']}/{kind.lower()}"


def is_current(name, ip):
    """False when the device was removed or got another IP address (for example while it was being scanned)."""
    entry = load().get(name)
    return entry is None or (not entry.get("removed") and entry["ip"] in ("", ip))


def sync(devices):
    """Call this with the device list at start-up and after every change of the list."""
    with LOCK:
        entries = load()
        before = json.dumps(entries)
        dropped = []
        for name, ip in devices:
            entry = entries.get(name)
            if entry is None:
                entry = {"id": _new_id()}
            elif entry["ip"] not in ("", ip):
                dropped.append(entry["id"])
                entry = {"id": _new_id()}
            entries[name] = {"id": entry["id"], "ip": ip}
        names = {name for name, _ in devices}
        for name, entry in entries.items():
            if name not in names:
                entry["removed"] = True
        if json.dumps(entries) != before:
            _save(entries)                             # first the list, then the results nobody uses any more
        if dropped:
            store.db.delete(*(f"{what}/{old}/{kind}" for old in dropped for what in ("baseline", "latest") for kind in KINDS))


def move(name, new_ip):
    """An admin confirmed that this device (same MAC) now uses new_ip: it keeps its ID."""
    with LOCK:
        entries = load()
        if name in entries:
            entries[name]["ip"] = new_ip
            _save(entries)
