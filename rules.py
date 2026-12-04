"""Matches open ports to the rules table and returns plain-English findings.

rules.csv lists the known risky services and ports covered. Upload merges a new file into it (same port
replaces the old row, new ports are added). Before every change the old file is copied to
backups\\rules\\rules_YYYY-MM-DD_HHMMSS.csv and the newest 20 copies are kept.
"""
import csv, glob, io, os, shutil
from datetime import datetime

import monitor

RULES_FILE = monitor.data_file("rules.csv")             # next to app.py, or next to NetworkMonitor.exe
BACKUP_DIR = os.path.join(monitor.BASE_DIR, "backups", "rules")
KEEP_BACKUPS = 20
COLUMNS = ["port", "service", "title", "meaning", "risk", "opens_incident", "action"]
RISKS = ["High", "Medium", "Low", "Unverified"]
ORDER = {"High": 0, "Medium": 1, "Unverified": 2, "Low": 3}
LIMITS = {"service": 40, "title": 80, "meaning": 400, "action": 300}
MAX_FILE = 1024 * 1024
MAX_ROWS = 5000

_cache = {"stamp": None, "rules": {}}


def load_rules():
    """{port: row}. Read again only when rules.csv changed."""
    try:
        st = os.stat(RULES_FILE)
        stamp = (st.st_mtime_ns, st.st_size)
    except OSError:
        return {}
    if stamp != _cache["stamp"]:
        rules = {}
        try:
            with open(RULES_FILE, newline="", encoding="utf-8-sig") as f:
                for r in csv.DictReader(f):
                    try:
                        rules[int(r["port"])] = r
                    except (ValueError, KeyError, TypeError):
                        continue
        except OSError:
            return _cache["rules"]
        _cache.update(stamp=stamp, rules=rules)
    return _cache["rules"]


def count():
    return len(load_rules())


def evaluate(scan):
    rules = load_rules()
    findings = []
    for p in scan.get("ports", []):
        r = rules.get(p["port"])
        if r:
            findings.append({"port": p["port"], "title": r["title"], "meaning": r["meaning"], "risk": r["risk"],
                             "action": r["action"], "opens_incident": (r.get("opens_incident") or "").strip().lower() == "yes",
                             "known": True})
        else:
            name = p.get("service") or "Unknown service"
            findings.append({"port": p["port"], "title": f"{name} on port {p['port']}",
                             "meaning": "This service is not in the built-in list, so its risk is not known. Treat it with caution until someone checks it.",
                             "risk": "Unverified", "action": "Find out what runs on this port and whether it is needed.",
                             "opens_incident": False, "known": False})
    findings.sort(key=lambda f: (ORDER.get(f["risk"], 2), f["port"]))
    return findings


def highest_risk(findings):
    if not findings:
        return "None found"
    return min((f["risk"] for f in findings), key=lambda r: ORDER.get(r, 2))


# ---------------------------------------------------------------- checking a rules file

def check_file(path):
    """Reads and checks a rules file. Returns (rows, problems). rows is None when anything is wrong.
    Each problem names the row (as numbered in a spreadsheet, the header is row 1) and the column."""
    try:
        if os.path.getsize(path) > MAX_FILE:
            return None, ["The file is larger than 1 MB. A rules file is normally a few kilobytes."]
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as e:
        return None, [f"The file could not be opened ({e.strerror or e})."]
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None, ["The file is not saved as UTF-8 text. In Excel use Save As > CSV UTF-8."]
    return check_text(text)


def check_text(text):
    problems = []
    reader = csv.reader(io.StringIO(text))
    try:
        header = next(reader)
    except StopIteration:
        return None, ["The file is empty."]
    except csv.Error as e:
        return None, [f"Row 1: the file is not a valid CSV file ({e})."]
    header = [h.strip().lower() for h in header]
    missing = [c for c in COLUMNS if c not in header]
    extra = [h for h in header if h and h not in COLUMNS]
    if missing:
        problems.append(f"Row 1 (header): missing column{'s' if len(missing) > 1 else ''} {', '.join(missing)}. "
                        f"The first row must be: {','.join(COLUMNS)}")
    if extra:
        problems.append(f"Row 1 (header): unknown column{'s' if len(extra) > 1 else ''} {', '.join(extra)}.")
    if problems:
        return None, problems
    pos = {c: header.index(c) for c in COLUMNS}
    rows, seen = [], {}
    try:
        for line_no, cells in enumerate(reader, start=2):
            if not any(c.strip() for c in cells):
                continue                                   # blank line
            if len(rows) >= MAX_ROWS:
                problems.append(f"The file has more than {MAX_ROWS} rows.")
                break
            if len(cells) > len(header):
                problems.append(f"Row {line_no}: has {len(cells)} values but the header has {len(header)} columns "
                                f"(a comma inside a text needs quotes around the text).")
                continue
            cells = cells + [""] * (len(header) - len(cells))
            row = {c: cells[pos[c]].strip() for c in COLUMNS}
            label = f"Row {line_no}" + (f" (port {row['port']})" if row["port"] else "")
            bad = lambda col, why: problems.append(f"{label}, column {col}: {why}")
            if not row["port"].isdigit() or not 1 <= int(row["port"]) <= 65535:
                bad("port", f"'{row['port']}' is not a port number from 1 to 65535.")
            else:
                row["port"] = str(int(row["port"]))
                if row["port"] in seen:
                    bad("port", f"port {row['port']} is listed twice (also in row {seen[row['port']]}).")
                seen.setdefault(row["port"], line_no)
            for col, limit in LIMITS.items():
                if not row[col]:
                    bad(col, "is empty.")
                elif len(row[col]) > limit:
                    bad(col, f"is longer than {limit} characters.")
                elif row[col][0] in "=+-@":
                    bad(col, "must not start with = + - or @ (spreadsheets treat that as a formula).")
            risk = next((r for r in RISKS if r.lower() == row["risk"].lower()), None)
            if risk is None:
                bad("risk", f"'{row['risk']}' must be one of {', '.join(RISKS)}.")
            else:
                row["risk"] = risk
            if row["opens_incident"].lower() not in ("yes", "no"):
                bad("opens_incident", f"'{row['opens_incident']}' must be yes or no.")
            else:
                row["opens_incident"] = row["opens_incident"].lower()
            rows.append(row)
    except csv.Error as e:
        problems.append(f"Row {reader.line_num}: the file is not a valid CSV file ({e}).")
    if not rows and not problems:
        problems.append("The file has a header but no rules.")
    return (None, problems) if problems else (rows, [])


# ---------------------------------------------------------------- backups, merge and restore

def _write(rows, path):
    tmp = path + ".tmp"
    with open(tmp, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows(sorted(rows, key=lambda r: int(r["port"])))
    os.replace(tmp, path)


def backup():
    """Copies the current rules.csv into the backups folder. Returns the copy's path (or None if no rules file)."""
    if not os.path.exists(RULES_FILE):
        return None
    os.makedirs(BACKUP_DIR, exist_ok=True)
    stamp = datetime.now().strftime("%Y-%m-%d_%H%M%S")
    target = os.path.join(BACKUP_DIR, f"rules_{stamp}.csv")
    n = 2
    while os.path.exists(target):
        target = os.path.join(BACKUP_DIR, f"rules_{stamp}_{n}.csv")
        n += 1
    shutil.copy2(RULES_FILE, target)
    for old in list_backups()[KEEP_BACKUPS:]:
        try:
            os.remove(old["path"])
        except OSError:
            pass
    return target


def list_backups():
    """Newest first: [{path, name, when, rules}]."""
    out = []
    for path in glob.glob(os.path.join(BACKUP_DIR, "rules_*.csv")):
        name = os.path.basename(path)
        try:
            with open(path, newline="", encoding="utf-8-sig") as f:
                n = sum(1 for _ in csv.DictReader(f))
        except (OSError, csv.Error, UnicodeDecodeError):
            n = 0
        when = name[6:-4].replace("_", " ", 1)
        when = when[:13] + ":" + when[13:15] + ":" + when[15:] if len(when) >= 17 else when
        out.append({"path": path, "name": name, "when": when, "rules": n, "mtime": os.path.getmtime(path)})
    out.sort(key=lambda b: (b["name"], b["mtime"]), reverse=True)
    return out


def merge_file(path):
    """Checks `path` and merges it into rules.csv. Returns a dict:
    ok=False, problems=[...]                        nothing was changed
    ok=True, replaced=N, added=N, backup=path        rules.csv was updated"""
    rows, problems = check_file(path)
    if rows is None:
        return {"ok": False, "problems": problems}
    current = {str(p): {c: r.get(c, "") for c in COLUMNS} for p, r in load_rules().items()}
    replaced = sum(1 for r in rows if r["port"] in current)
    for r in rows:
        current[r["port"]] = r
    saved = backup()
    _write(current.values(), RULES_FILE)
    _cache["stamp"] = None
    return {"ok": True, "replaced": replaced, "added": len(rows) - replaced, "backup": saved,
            "backup_dir": BACKUP_DIR, "total": len(current)}


def restore(backup_path):
    """Puts a backup back as rules.csv. The current file is backed up first, so a restore can be undone."""
    rows, problems = check_file(backup_path)
    if rows is None:
        return {"ok": False, "problems": problems}
    saved = backup()
    _write(rows, RULES_FILE)
    _cache["stamp"] = None
    return {"ok": True, "total": len(rows), "backup": saved, "backup_dir": BACKUP_DIR}
