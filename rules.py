"""Matches open ports to the rules and returns plain-English findings.

There are two tables, so an upgrade can improve the first one without touching the second:
    rules.csv             the built-in rules. They ship inside the program and are replaced by every upgrade.
    data\\my_rules.csv     only the rules you added or changed. For the same port, your rule wins.

Upload adds rules to my_rules.csv. Before every change the old file is copied to
backups\\rules\\my_rules_YYYY-MM-DD_HHMMSS.csv and the newest 20 copies are kept.
Version 4.2.0 and older kept one mixed table in data\\rules.csv. _upgrade_old_table() picks your changes out of it.
"""
import csv, glob, io, os, re, shutil
from datetime import datetime

import events, matching, monitor, references

BUILTIN_FILE = os.path.join(monitor.BUNDLE_DIR, "rules.csv")
V420_FILE = os.path.join(monitor.BUNDLE_DIR, "rules_v420.csv")     # the table as 4.2.0 shipped it, to recognise your changes
USER_FILE = os.path.join(monitor.DATA_DIR, "my_rules.csv")
OLD_FILE = os.path.join(monitor.DATA_DIR, "rules.csv")
BACKUP_DIR = os.path.join(monitor.DATA_DIR, "backups", "rules")
KEEP_BACKUPS = 20
COLUMNS = ["port", "service", "title", "meaning", "risk", "opens_incident", "action"]
OPTIONAL = ["protocol", "matches", "attack"]            # see matching.py and references.py. Left empty: taken from the built-in rule
PROTOCOLS = ["tcp", "udp", "tcp+udp"]
RISKS = ["High", "Medium", "Low", "Unverified"]
ORDER = matching.ORDER
LIMITS = {"service": 40, "title": 80, "meaning": 400, "action": 300}
MAX_FILE = 1024 * 1024
MAX_ROWS = 5000

_cache = {"stamp": None, "rules": {}}


class RulesError(Exception):
    """The rules cannot be used. Nobody may conclude from this that a device is safe."""


def forget():
    """The next load_rules() reads the files again."""
    _cache["stamp"] = None


def _stamp(path):
    try:
        st = os.stat(path)
        return path, st.st_mtime_ns, st.st_size
    except OSError:
        return path, None, None


def _read(path):
    """The rows of one of our own files. A file with a mistake is refused, never half used."""
    try:
        with open(path, encoding="utf-8-sig", newline="") as f:
            rows, problems = _parse(f.read())
    except (OSError, UnicodeDecodeError) as e:
        raise RulesError(f"{os.path.basename(path)} could not be read ({e}).")
    if problems:
        raise RulesError(f"{os.path.basename(path)} has a mistake. {problems[0]}")
    return rows


def check_built_in():
    """For the build check: both tables that ship with the program are there and correct."""
    for path in (BUILTIN_FILE, V420_FILE):
        if len(_read(path)) < 100:
            raise RulesError(f"{os.path.basename(path)} is not complete.")


def _user_rows():
    return _read(USER_FILE) if os.path.exists(USER_FILE) else []


def load_rules():
    """{port: row}: the built-in rules with yours on top. Read again only when a file changed. May raise RulesError."""
    if os.path.exists(OLD_FILE):
        _upgrade_old_table()
    stamp = (_stamp(BUILTIN_FILE), _stamp(USER_FILE))
    if stamp != _cache["stamp"]:
        table = {int(r["port"]): r for r in _read(BUILTIN_FILE)}
        if not table:
            raise RulesError("The built-in rules are empty.")
        for r in _user_rows():
            builtin = table.get(int(r["port"]), {})
            table[int(r["port"])] = dict(r, **{c: r[c] or builtin.get(c, "") for c in OPTIONAL})
        _cache.update(stamp=stamp, rules=table)
    return _cache["rules"]


def count():
    """How many ports have a rule (for the screens). 0 when the rules cannot be used."""
    try:
        return len(load_rules())
    except RulesError:
        return 0


# ---------------------------------------------------------------- your rules, separate from the built-in ones

def _own_rows(rows, table_file):
    """The rows that differ from the built-in table in `table_file`, as {port: row}."""
    builtin = {r["port"]: r for r in _read(table_file)}

    def same(row, other):
        return other and all(row[c] == other[c] for c in COLUMNS) and all(row[c] in ("", other[c]) for c in OPTIONAL)
    return {r["port"]: r for r in rows if not same(r, builtin.get(r["port"]))}


def _changes_of_old_table(rows):
    """What the user changed in a whole table of 4.2.0. A deleted rule becomes a rule that opens no incidents,
    because leaving it out would bring the incidents back."""
    own, there = _own_rows(rows, V420_FILE), {r["port"] for r in rows}
    for r in _read(V420_FILE):
        if r["port"] not in there and r["opens_incident"] == "yes":
            own[r["port"]] = dict(r, opens_incident="no")
    return own


def _upgrade_old_table():
    """Once: saves the user's changes in my_rules.csv, then moves the old table to the backups."""
    try:
        with open(OLD_FILE, encoding="utf-8-sig", newline="", errors="replace") as f:
            rows, problems = _parse(f.read())
        # A rule with a mistake is neither changed nor deleted: the built-in one is used.
        bad = {p.split("(port ")[1].split(")")[0] for p in problems if "(port " in p}
        own = {port: r for port, r in _changes_of_old_table(rows).items() if port not in bad} if rows else {}
        own.update({r["port"]: r for r in _user_rows()})
        if own:
            _write(own.values(), USER_FILE)
        os.replace(OLD_FILE, _backup_name("rules_"))
    except OSError as e:
        raise RulesError(f"Your changed rules could not be moved to my_rules.csv ({e}).")
    if problems:
        monitor.warn("Some of your old rules had a mistake, so the built-in rules are used there. The old table is in the "
                     f"rule backups. First problem: {problems[0]}")
    events.audit("RULES_UPGRADED", "system", "local", kept=len(own), problems=len(problems))


def _how_sure(port, rule, sure):
    """One sentence for the reader: how sure we are and what that is based on."""
    seen = " ".join(x for x in (port.get("product"), port.get("version")) if x)
    name = port.get("service") or ""
    answer = f"{name} ({seen})" if seen else name
    if sure == "Confirmed":
        text = f"Confirmed: the service answered as {answer}."
        if name == "snmp" and port.get("extra") in ("public", "private"):
            text += f" It accepts the well-known default password '{port['extra']}'."
    elif sure == "Likely":
        text = f"Likely: the answer looks like {answer}, but nmap was not certain."
    elif rule and matching.port_is_the_warning(rule):
        text = "Not confirmed: this port number is a warning sign by itself."
        text += f" The service answered as {answer}." if matching.confidence(port) != sure else ""
    elif matching.confidence(port) != sure:                    # recognised, but that does not prove this rule
        text = f"Not confirmed: {answer} answers on this port. That does not prove what it is used for."
    else:
        text = "Not confirmed: the port is open, but the service did not say what it is."
        if rule is None and name not in matching.SAYS_NOTHING:
            text += f" The name {name} is only a guess from the port number."
    if port.get("earlier"):
        text += f" It was recognised in the scan of {port['seen_at']}, not in the newest one."
    return text


def _finding(port, table):
    """One open port: what it is (title), why it matters (meaning), how to fix it (action), how sure we are (sure)."""
    n = port["port"]
    label = "UDP port" if port.get("protocol") == "udp" else "port"
    rule, sure = matching.find_rule(port, table)
    out = {"port": n, "protocol": port.get("protocol") or "tcp", "where": f"{label[0].upper()}{label[1:]} {n}",
           "confidence": sure, "sure": _how_sure(port, rule, sure),
           "references": references.for_finding(port, rule, sure)}
    if rule:
        title = rule["title"] if int(rule["port"]) == n else f"{rule['title']} on {label} {n}"
        if sure == "Not confirmed" and not matching.port_is_the_warning(rule):
            title = f"Normally {title}, not confirmed"
        return dict(out, title=title, meaning=rule["meaning"], risk=rule["risk"], action=rule["action"],
                    opens_incident=rule["opens_incident"] == "yes", known=True)
    name = port.get("service") if sure != "Not confirmed" else ""
    meaning = "This service is not in the built-in list, so its risk is not known. Treat it with caution until someone checks it."
    if name and n in table:
        meaning = f"This port is normally used for {table[n]['title']}, but something else answered. " + meaning
    return dict(out, title=f"{name or 'Unknown service'} on {label} {n}", meaning=meaning, risk="Unverified",
                action="Find out what runs on this port and whether it is needed.", opens_incident=False, known=False)


def evaluate(scan):
    """The findings for every open port, the highest risk first. May raise RulesError."""
    table = load_rules()
    findings = [_finding(p, table) for p in scan.get("ports", [])]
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
    rows, problems = _parse(text)
    if not rows and not problems and not _is_own_backup(path):
        problems = ["The file has a header but no rules."]
    return (None, problems) if problems else (rows, [])


def _parse(text):
    """Returns (the rows without a mistake, the problems)."""
    problems = []
    reader = csv.reader(io.StringIO(text))
    try:
        header = next(reader)
    except StopIteration:
        return [], ["The file is empty."]
    except csv.Error as e:
        return [], [f"Row 1: the file is not a valid CSV file ({e})."]
    header = [h.strip().lower() for h in header]
    missing = [c for c in COLUMNS if c not in header]
    extra = [h for h in header if h and h not in COLUMNS + OPTIONAL]
    if missing:
        problems.append(f"Row 1 (header): missing column{'s' if len(missing) > 1 else ''} {', '.join(missing)}. "
                        f"The first row must be: {','.join(COLUMNS)}")
    if extra:
        problems.append(f"Row 1 (header): unknown column{'s' if len(extra) > 1 else ''} {', '.join(extra)}.")
    if problems:
        return [], problems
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
            row.update({c: cells[header.index(c)].strip().lower() if c in header else "" for c in OPTIONAL})
            found_before = len(problems)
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
            if row["protocol"] and row["protocol"] not in PROTOCOLS:
                bad("protocol", f"'{row['protocol']}' must be empty or one of {', '.join(PROTOCOLS)}.")
            if len(row["matches"]) > 200 or row["matches"][:1] in ("=", "+", "-", "@"):
                bad("matches", "must be at most 200 characters and must not start with = + - or @.")
            if not re.fullmatch(r"(t\d{4}(\.\d{3})?(;|$))*", row["attack"]):
                bad("attack", "must be empty or ATT&CK technique IDs such as T1021.001, separated by ; .")
            risk = next((r for r in RISKS if r.lower() == row["risk"].lower()), None)
            if risk is None:
                bad("risk", f"'{row['risk']}' must be one of {', '.join(RISKS)}.")
            else:
                row["risk"] = risk
            if row["opens_incident"].lower() not in ("yes", "no"):
                bad("opens_incident", f"'{row['opens_incident']}' must be yes or no.")
            else:
                row["opens_incident"] = row["opens_incident"].lower()
            if len(problems) == found_before:
                rows.append(row)
    except csv.Error as e:
        problems.append(f"Row {reader.line_num}: the file is not a valid CSV file ({e}).")
    return rows, problems


# ---------------------------------------------------------------- backups, merge and restore

def _write(rows, path):
    tmp = path + ".tmp"
    with open(tmp, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS + OPTIONAL)
        w.writeheader()
        w.writerows(sorted(rows, key=lambda r: int(r["port"])))
    os.replace(tmp, path)


def _backup_name(prefix):
    os.makedirs(BACKUP_DIR, exist_ok=True)
    stamp = datetime.now().strftime("%Y-%m-%d_%H%M%S")
    target, n = os.path.join(BACKUP_DIR, f"{prefix}{stamp}.csv"), 2
    while os.path.exists(target):
        target = os.path.join(BACKUP_DIR, f"{prefix}{stamp}_{n}.csv")
        n += 1
    return target


def _is_own_backup(path):
    return os.path.basename(path).startswith("my_rules")


def backup():
    """Copies my_rules.csv into the backups folder (an empty table when you have no rules yet). Returns the copy's path."""
    target = _backup_name("my_rules_")
    if os.path.exists(USER_FILE):
        shutil.copy2(USER_FILE, target)
    else:
        _write([], target)
    for old in list_backups()[KEEP_BACKUPS:]:
        try:
            os.remove(old["path"])
        except OSError:
            pass
    return target


def list_backups():
    """Newest first: [{path, name, when, rules}]. rules_... files are whole tables from version 4.2.0 or older."""
    out = []
    for path in glob.glob(os.path.join(BACKUP_DIR, "*rules_*.csv")):
        name = os.path.basename(path)
        try:
            with open(path, newline="", encoding="utf-8-sig") as f:
                n = sum(1 for _ in csv.DictReader(f))
        except (OSError, csv.Error, UnicodeDecodeError):
            n = 0
        stamp = name.split("rules_", 1)[1][:-4]
        when = stamp.replace("_", " ", 1)
        when = when[:13] + ":" + when[13:15] + ":" + when[15:] if len(when) >= 17 else when
        out.append({"path": path, "name": name, "when": when, "rules": n, "mtime": os.path.getmtime(path), "stamp": stamp})
    out.sort(key=lambda b: (b["stamp"], b["mtime"]), reverse=True)
    return out


def merge_file(path):
    """Checks `path` and adds its rules to yours. Returns a dict:
    ok=False, problems=[...]                        nothing was changed
    ok=True, replaced=N, added=N, backup=path        my_rules.csv was updated"""
    rows, problems = check_file(path)
    if rows is None:
        return {"ok": False, "problems": problems}
    current = load_rules()
    replaced = sum(1 for r in rows if int(r["port"]) in current)
    own = {r["port"]: r for r in _user_rows()}
    for r in rows:
        own[r["port"]] = r
    saved = backup()
    _write(_own_rows(own.values(), BUILTIN_FILE).values(), USER_FILE)      # a copy of a built-in rule is not a change
    forget()
    return {"ok": True, "replaced": replaced, "added": len(rows) - replaced, "backup": saved,
            "backup_dir": BACKUP_DIR, "total": len(load_rules())}


def restore(backup_path):
    """Puts back your rules from a backup. The current ones are backed up first, so a restore can be undone."""
    rows, problems = check_file(backup_path)
    if rows is None:
        return {"ok": False, "problems": problems}
    own = rows if _is_own_backup(backup_path) else _changes_of_old_table(rows).values()
    saved = backup()
    _write(own, USER_FILE)
    forget()
    return {"ok": True, "total": len(load_rules()), "backup": saved, "backup_dir": BACKUP_DIR}
