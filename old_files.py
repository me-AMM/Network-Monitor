"""Moves the CSV and JSON files of 4.3.0 and older into the database, once (store.py).

    1. read every old file and write everything into a NEW database, netmon.db.new
    2. read it back and compare every row and every document with what the files said
    3. only when all of it is equal, rename it to netmon.db. This one step is the switch: before it, only the old files count.
    4. move the old files to backups\\before_database_<time>\\. The program never deletes them.

It can stop at any point. Before the switch, the next start begins again. After it, the next start only does step 4."""
import csv, json, os, re, secrets, time

import csv_safe, data_dir, store

KINDS = ("quick", "deep", "udp")
SCAN_FILE = re.compile(r"^(baseline|latest)_(.+?)(?:_(quick|deep|udp))?\.json$")
SCAN_PREFIXES = ("Risky service open", "New open port", "Software changed", "Device changed")


def _json(path, damaged):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return data
    except FileNotFoundError:
        return {}
    except ValueError:
        pass
    damaged.append(os.path.basename(path))          # 4.3.0 also went on without it; the file itself is kept
    return {}


def read_devices(path):
    try:
        with open(path, newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            reader.fieldnames = [h.strip().lower().replace(" ", "_") for h in reader.fieldnames or []]
            rows = [(csv_safe.csv_unsafe(r.get("device_name") or r.get("name") or r.get("device")),
                     csv_safe.csv_unsafe(r.get("ip_address") or r.get("ip"))) for r in reader]
    except FileNotFoundError:
        return []
    return [(name.strip(), ip.strip()) for name, ip in rows if name and ip]


def _guess_found_by(row):
    if row["incident_type"] == "No ping response":
        return "Ping"
    return "Deep" if row["incident_type"].startswith(SCAN_PREFIXES) else ""       # version 1 only had the thorough scan


def read_incidents(path):
    try:
        with open(path, newline="", encoding="utf-8") as f:
            rows = [{k: csv_safe.csv_unsafe(r.get(k) or "") for k in store.FIELDS} for r in csv.DictReader(f)]
    except FileNotFoundError:
        return []
    return [dict(r, found_by=r["found_by"] or _guess_found_by(r)) for r in rows]


def _different_ids(rows):
    """In a file edited by hand two rows can have the same ID. Both are kept; the second one gets "-2"."""
    out = {}
    for row in rows:
        iid, n = row["incident_id"], 2
        while iid in out:
            iid, n = f"{row['incident_id']}-{n}", n + 1
        out[iid] = dict(row, incident_id=iid)
    return list(out.values())


def _incidents(data, damaged):
    """(current, archived), with the changes that 4.3.0 could not write yet (incident_pending.json)."""
    current, archived = (read_incidents(os.path.join(data, n)) for n in ("incident_reports.csv", "incident_archive.csv"))
    waiting = _json(os.path.join(data, "incident_pending.json"), damaged)
    ids = {r["incident_id"] for r in current}
    current += [r for r in waiting.get("new", []) if r["incident_id"] not in ids]
    ids = {r["incident_id"] for r in archived}
    archived += [r for r in waiting.get("archive", []) if r["incident_id"] not in ids]
    archived = _different_ids(archived)
    ids = {r["incident_id"] for r in archived}
    current = _different_ids([r for r in current if r["incident_id"] not in ids])
    return [dict(r, **waiting.get("changed", {}).get(r["incident_id"], {})) for r in current], archived


def _scans(data, devices, damaged):
    """(device_ids, {document name: scan}). 4.3.0 names scan files after the device ID, older versions after the device name."""
    folder = os.path.join(data, "scans")
    ids = _json(os.path.join(folder, "device_ids.json"), damaged)
    files = {}
    for name in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
        m = SCAN_FILE.match(name)
        if m:
            files[m[1], m[2], m[3] or "deep"] = _json(os.path.join(folder, name), damaged)
    documents = {}
    for (what, key, kind), scan in files.items():
        if scan and key in {e["id"] for e in ids.values()}:
            documents[f"{what}/{key}/{kind}"] = scan
    for name, ip in devices:
        if name not in ids:
            ids[name] = {"id": secrets.token_hex(6), "ip": ip}
            documents.update(_of_older_version(files, name, ip, ids[name]["id"]))
    return ids, documents


def _of_older_version(files, name, ip, new_id):
    """In 4.2.0 "cam 1" and "cam_1" shared their files, and a changed IP address kept them. So only files that belong to this
    device count: same IP address, or the same MAC address as its newest scan."""
    old, out, macs = re.sub(r"[^A-Za-z0-9_.-]", "_", name), {}, set()
    for kind in KINDS:
        latest = files.get(("latest", old, kind)) or {}
        if latest.get("name") == name and latest.get("ip") == ip:
            macs.add(str((latest.get("scan") or {}).get("mac") or "").lower())
            out[f"latest/{new_id}/{kind}"] = latest
    for kind in KINDS:
        base = files.get(("baseline", old, kind)) or {}
        if base and (base.get("ip") == ip or (base.get("mac") and base["mac"].lower() in macs)):
            out[f"baseline/{new_id}/{kind}"] = base
    return out


def _present(data):
    folder = os.path.join(data, "scans")
    scans = [os.path.join("scans", n) for n in (os.listdir(folder) if os.path.isdir(folder) else [])
             if SCAN_FILE.match(n) or n.startswith("device_ids.json")]
    return [n for n in store.OLD_FILES if os.path.exists(os.path.join(data, n))] + scans


def _put_away(data, files):
    """Moves the old files to the backup folder. One that is open in another program is moved at the next start."""
    folder, left = os.path.join(data, "backups", "before_database_" + time.strftime("%Y-%m-%d_%H%M%S")), []
    for name in files:
        target = os.path.join(folder, name)
        try:
            os.makedirs(os.path.dirname(target), exist_ok=True)
            os.replace(os.path.join(data, name), target)
        except OSError:
            left.append(name)
    return folder, left


def import_old(data=None):
    """Returns a report, or None when there was nothing to do. Raises OSError when it could not be done; the old files are then
    untouched and still count."""
    data = data or data_dir.DATA_DIR
    files = _present(data)
    if not files:
        return None
    final = os.path.join(data, "netmon.db")
    if os.path.exists(final):                      # already switched: never import twice
        folder, left = _put_away(data, files)
        return {"imported": False, "folder": folder, "left": left, "damaged": [], "incidents": 0, "devices": 0}
    damaged = []
    try:
        devices = read_devices(os.path.join(data, "devices.csv"))
        current, archived = _incidents(data, damaged)
        ids, documents = _scans(data, devices, damaged)
    except (UnicodeDecodeError, csv.Error, KeyError, TypeError, AttributeError) as e:
        raise OSError(f"An old data file could not be understood ({type(e).__name__}: {e}).") from e
    documents["device_ids"] = ids
    for name in ("settings", "users"):
        documents[name] = _json(os.path.join(data, name + ".json"), damaged)
    _build(final + ".new", devices, current, archived, documents)
    store.db.close()
    os.replace(final + ".new", final)
    folder, left = _put_away(data, files)
    return {"imported": True, "folder": folder, "left": left, "damaged": damaged,
            "incidents": len(current) + len(archived), "devices": len(devices)}


def _build(path, devices, current, archived, documents):
    if os.path.exists(path):
        os.remove(path)
    new = store.Database(path)
    try:
        with new.change() as con:
            store.add_incidents(con, archived, 1)
            store.add_incidents(con, current)
            con.executemany("INSERT INTO devices (name, ip) VALUES (?, ?)", devices)
            con.executemany("INSERT INTO documents VALUES (?, ?)", [(n, json.dumps(v)) for n, v in documents.items()])
        new.close()                                # compare what is really in the file, not what is in memory
        by_id = lambda rows: sorted(rows, key=lambda r: r["incident_id"])
        same = (new.devices() == devices and by_id(new.incidents(False)) == by_id(current)
                and by_id(new.incidents(True)) == by_id(archived)
                and all(new.get(n) == v for n, v in documents.items()) and not new.problem())
    finally:
        new.close()
    if not same:
        raise OSError("The new database does not contain exactly what the old files say. The old files were not changed.")
