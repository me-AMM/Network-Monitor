import glob, os, re, shutil, subprocess, sys, threading, time
from datetime import datetime, timedelta

import csv_safe, data_dir, events, store  # spreadsheet-safe cells (NM-SEC-03), the tamper-evident log (NM-SEC-04)

BASE_DIR = data_dir.PROGRAM_DIR                              # the program: everyone may read it
DATA_DIR = data_dir.DATA_DIR                                 # everything it writes: private, see data_dir.py
BUNDLE_DIR = getattr(sys, "_MEIPASS", BASE_DIR)              # files packed inside the .exe (read-only)


def data_file(name):
    """A file the user may change (device_types.csv): kept in the data folder.
    The program copies its built-in version there the first time."""
    path = os.path.join(DATA_DIR, name)
    if not os.path.exists(path):
        try:
            shutil.copyfile(os.path.join(BUNDLE_DIR, name), path)
        except OSError:
            return os.path.join(BUNDLE_DIR, name)
    return path


def resource(name):
    """A file that only ships with the program, for example the icon."""
    path = os.path.join(BASE_DIR, name)
    return path if os.path.exists(path) else os.path.join(BUNDLE_DIR, name)


LOG_FILE = os.path.join(DATA_DIR, "monitor_log.txt")        # easy to read, today only
CSV_LOG = os.path.join(DATA_DIR, "monitor_log.csv")         # device_name,ip_address,result,timestamp,event
LOG_DIR = os.path.join(DATA_DIR, "logs")                    # older days: logs/monitor_log_YYYY-MM-DD.txt/.csv
INTERVAL = 30                                               # seconds between checks
FAILS_BEFORE_INCIDENT = 3                                   # one lost ping is normal, three in a row are an outage
LOG_KEEP_DAYS = 14                                          # rotated status logs are kept this many days
ARCHIVE_AFTER_DAYS = 90                                     # resolved incidents move to the archive after this
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"                           # one timestamp format for everything

FIELDS = store.FIELDS
CSV_LOG_HEADER = "device_name,ip_address,result,timestamp,event"
SCAN_PREFIXES = ("Risky service open", "New open port", "Software changed", "Device changed")

FILE_LOCK = threading.RLock()   # the ping worker, the scanners and the web page all use the incident list
LOG_LOCK = threading.RLock()

ALERTS = []  # warnings shown on the screen (for example a file open in Excel)


def now():
    return datetime.now().strftime(TIME_FORMAT)


def warn(message):
    if message not in ALERTS:
        ALERTS.append(message)


# ---------------------------------------------------------------- ping

def check(ip):
    cmd = ["ping", "-n", "1", "-w", "1000", ip]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=5,
                           stdin=subprocess.DEVNULL,
                           creationflags=subprocess.CREATE_NO_WINDOW)      # no black window for every ping
    except subprocess.TimeoutExpired:
        return "no_response"
    out = r.stdout.upper()
    return "reachable" if r.returncode == 0 and ("TTL=" in out) else "no_response"


# ---------------------------------------------------------------- status logs
# Written on changes only, plus a short summary each hour. A new file every day; older days move to logs\
# and are deleted after LOG_KEEP_DAYS days.

_log = {"day": None, "changes": 0}
_LOG_NAME = re.compile(r"^monitor_log_(\d{4}-\d{2}-\d{2})(?:_\w+)?\.(txt|csv)$")


def _today():
    return datetime.now().strftime("%Y-%m-%d")


def _move_to_log_dir(path, day, tag=""):
    os.makedirs(LOG_DIR, exist_ok=True)
    base, ext = os.path.splitext(os.path.basename(path))
    target = os.path.join(LOG_DIR, f"{base}_{day}{tag}{ext}")
    n = 2
    while os.path.exists(target):
        target = os.path.join(LOG_DIR, f"{base}_{day}{tag}_{n}{ext}")
        n += 1
    os.rename(path, target)


def _prune_logs(today):
    cutoff = (datetime.strptime(today, "%Y-%m-%d") - timedelta(days=LOG_KEEP_DAYS)).strftime("%Y-%m-%d")
    for path in glob.glob(os.path.join(LOG_DIR, "monitor_log_*.*")):
        m = _LOG_NAME.match(os.path.basename(path))
        if m and m.group(1) < cutoff:
            try:
                os.remove(path)
            except OSError:
                pass


def _rotate_if_needed():
    today = _today()
    if _log["day"] == today:
        return
    with LOG_LOCK:
        if _log["day"] == today:
            return
        for path in (LOG_FILE, CSV_LOG):
            try:
                if os.path.exists(path) and os.path.getsize(path) > 0:
                    day = datetime.fromtimestamp(os.path.getmtime(path)).strftime("%Y-%m-%d")
                    if day != today:
                        _move_to_log_dir(path, day)
            except OSError:
                warn(f"Cannot move {os.path.basename(path)} to the logs folder. Close it in Excel.")
        try:   # a log from version 1 has no 'event' column: keep it apart so today's file stays tidy
            if os.path.exists(CSV_LOG) and os.path.getsize(CSV_LOG) > 0:
                with open(CSV_LOG, encoding="utf-8") as f:
                    first = f.readline().strip()
                if first != CSV_LOG_HEADER:
                    _move_to_log_dir(CSV_LOG, today, "_old")
        except OSError:
            pass
        _prune_logs(today)
        _log["day"] = today
        if not os.path.exists(LOG_FILE) or os.path.getsize(LOG_FILE) == 0:
            _append(LOG_FILE, f"{'TIME':<19} | {'DEVICE':<10} | {'IP':<15} | STATUS\n" + "-" * 62 + "\n")
        if not os.path.exists(CSV_LOG) or os.path.getsize(CSV_LOG) == 0:
            _append(CSV_LOG, CSV_LOG_HEADER + "\n")


def _append(path, text):
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write(text)
    except OSError:
        warn(f"Cannot write to {os.path.basename(path)}. Close it in Excel, or check the free disk space.")


def append_text(path, text):
    with LOG_LOCK:
        _rotate_if_needed()
        _append(path, text)


def log_text(text):
    append_text(LOG_FILE, text + "\n")


def start_logs():
    log_text(f"=== Monitor started {now()} (status is written on changes only, plus a summary each hour) ===")


def _csv_field(value):
    value = str(csv_safe.csv_safe(value))
    return '"' + value.replace('"', '""') + '"' if any(c in value for c in ',"\n') else value


def log(name, ip, result, ts, prev=None, event="change"):
    """Writes one status line to both logs."""
    append_text(CSV_LOG, ",".join(_csv_field(v) for v in (name, ip, result, ts, event)) + "\n")
    note = ""
    if prev and prev != "not_checked" and prev != result:
        note = f"   <-- CHANGED: {prev} -> {result}"
    log_text(f"{ts} | {name:<10} | {ip:<15} | {result:<11}{note}".rstrip())


def log_change(name, ip, before, result, ts):
    """Logs a check only when the status changed (the first result after 'not checked' counts as a change)."""
    if before == result:
        return False
    _log["changes"] += 1
    log(name, ip, result, ts, prev=before)
    return True


def log_summary(rows, ts=None):
    """rows = list of (name, ip, status). One summary line in the text log and one row per device in the CSV."""
    ts = ts or now()
    counts = {"reachable": 0, "no_response": 0, "not_checked": 0}
    for _, _, st in rows:
        counts[st] = counts.get(st, 0) + 1
    down = [n for n, _, st in rows if st == "no_response"]
    text = (f"{ts} | SUMMARY    | {counts['reachable']} reachable, {counts['no_response']} no response, "
            f"{counts['not_checked']} not checked | {_log['changes']} change{'s' if _log['changes'] != 1 else ''} in the last hour")
    if down:
        text += " | no response: " + ", ".join(down[:10]) + (" and more" if len(down) > 10 else "")
    if events.JOURNAL is not None:
        text += f" | log anchor {events.head()}"            # proves later what the tamper-evident log said now
    log_text(text)
    append_text(CSV_LOG, "".join(",".join(_csv_field(v) for v in (n, ip, st, ts, "hourly")) + "\n" for n, ip, st in rows))
    _log["changes"] = 0


# ---------------------------------------------------------------- incidents
# They are in the database (store.py). A copy is kept in memory and is read again only when the file changed on disk.
#
# Every change is recorded twice: in the tamper-evident journal and in the database. One of the two is always first, and the
# program can stop between them. So _record() works in three steps:
#   1. the database remembers what is going to happen, under "unfinished"
#   2. the journal gets its line
#   3. the database gets the change, and "unfinished" goes away in the same step
# When "unfinished" is still there later, finish_change() does what is missing. Nothing is lost and nothing is done twice.

_cache = {"rows": None, "stamp": None}
_version = [0]


def version():
    """Goes up by one every time an incident is opened, closed or archived. The window redraws only then."""
    return _version[0]


def current_version():
    """Like version(), but first notices if another program changed the database."""
    with FILE_LOCK:
        _rows()
        return _version[0]


def _rows():
    """The cached incident list (do not change it, use the functions below)."""
    with FILE_LOCK:
        stamp = store.db.version()
        if _cache["rows"] is None or stamp != _cache["stamp"]:
            _cache.update(rows=store.db.incidents(archived=False), stamp=stamp)
            _version[0] += 1
        return _cache["rows"]


def _record(what, incidents, archive=False):
    """what = the word in the journal for each incident, incidents = the complete rows as they are from now on."""
    finish_change()
    store.db.put("unfinished", {"what": what, "rows": incidents, "archive": archive})                         # step 1
    finish_change(leftover=False)


def finish_change(leftover=True):
    """Steps 2 and 3 of a change. Raises OSError when it is not possible now; the next call tries again.
    leftover = the change was cut off earlier: its journal line may be there already, and nobody was told about it."""
    with FILE_LOCK:
        todo = store.db.get("unfinished")
        if not todo:
            return
        what, rows = todo["what"], todo["rows"]
        if not (leftover and events.has_incidents(what, rows)):
            events.incident_events(list(zip(what, rows)))                                                     # step 2
        with store.db.change() as con:                                                                        # step 3
            store.add_incidents(con, rows, int(todo["archive"]))
            con.execute("DELETE FROM documents WHERE name = 'unfinished'")
        _cache["rows"] = None
    if leftover and not todo["archive"]:
        _tell("opened" if what[0] == "INCIDENT_OPENED" else "resolved", rows)


def generate_incident_id():
    time.sleep(0.000002)            # ids are made from the clock, so two incidents in one call never share one
    return f"INC-{datetime.now().strftime('%Y%m%d%H%M%S%f')}"


def get_open_incident(device_name, incident_type=None):
    """Id of an open incident for this device. incident_type=None means any type."""
    with FILE_LOCK:
        for incident in _rows():
            if (incident["device_name"] == device_name and incident["status"] == "Open"
                    and (incident_type is None or incident["incident_type"] == incident_type)):
                return incident["incident_id"]
    return None


def open_incidents(device_name=None):
    with FILE_LOCK:
        return [dict(r) for r in _rows() if r["status"] == "Open" and (device_name is None or r["device_name"] == device_name)]


def create_incident(device_name, ip_address, ts, details="No ping response after a reachable check",
                    incident_type="No ping response", severity="High", found_by="Ping"):
    with FILE_LOCK:
        if get_open_incident(device_name, incident_type):      # one issue = one incident
            return None
        incident = {
            "incident_id": generate_incident_id(),
            "device_name": device_name,
            "ip_address": ip_address,
            "incident_type": incident_type,
            "severity": severity,
            "status": "Open",
            "detected_at": ts,
            "resolved_at": "",
            "details": details,
            "found_by": found_by,
        }
        _record(["INCIDENT_OPENED"], [incident])
    _tell("opened", [incident])
    return incident["incident_id"]


def resolve_incident(device_name, ts, details="Device is responding to ping again", incident_type="No ping response",
                     found_by=None):
    """Closes open incidents of this device. incident_type=None closes every type; details=None keeps the old text.
    found_by (a tuple like ("Quick",)) limits it to incidents found that way."""
    with FILE_LOCK:
        closed = []
        for incident in get_incident_reports():
            if (incident["device_name"] == device_name and incident["status"] == "Open"
                    and (incident_type is None or incident["incident_type"] == incident_type)
                    and (found_by is None or incident["found_by"] in found_by)):
                incident["status"] = "Resolved"
                incident["resolved_at"] = ts
                if details is not None:
                    incident["details"] = details
                closed.append(incident)
        if closed:
            _record(["INCIDENT_ACCEPTED_AS_NORMAL" if r["details"].endswith("Accepted as normal.") else "INCIDENT_RESOLVED"
                     for r in closed], closed)
    _tell("resolved", closed)
    return bool(closed)


LISTENERS = []      # functions called as fn("opened" or "resolved", incident) - used for email and tray alerts


def _tell(event, incidents):
    """Tells the listeners, outside the file lock. A listener that fails never stops the monitor."""
    for incident in incidents:
        for fn in list(LISTENERS):
            try:
                fn(event, dict(incident))
            except Exception:
                pass


def get_incident_reports():
    with FILE_LOCK:
        return [dict(r) for r in _rows()]


def archive_old(days=ARCHIVE_AFTER_DAYS, today=None):
    """Moves resolved incidents older than `days` to the archive. Returns how many were moved."""
    cutoff = ((today or datetime.now()) - timedelta(days=days)).strftime(TIME_FORMAT)
    with FILE_LOCK:
        old = [r for r in _rows() if r["status"] == "Resolved" and r["resolved_at"] and r["resolved_at"] < cutoff]
        if not old:
            return 0
        _record(["INCIDENT_ARCHIVED"] * len(old), [dict(r) for r in old], archive=True)
        return len(old)


def get_all_incidents():
    """Archived and current incidents together (used for Export CSV)."""
    with FILE_LOCK:
        return store.db.incidents(archived=True) + get_incident_reports()


def apply_incident_rules(st, name, ip, result, ts):
    """Opens or closes the ping incident of one device after a check, and keeps the count of failed checks in `st`
    (the device's state). When the incident cannot be saved this raises OSError, and the next check tries it again."""
    if result == "reachable":
        st["fails"], st["seen"] = 0, True
    else:
        st["fails"] = st.get("fails", 0) + 1
        if st["fails"] == 1:
            st["down_since"] = ts
    is_open = get_open_incident(name, "No ping response")
    if is_open and result == "reachable":
        old = next(r["details"] for r in open_incidents(name) if r["incident_type"] == "No ping response")
        resolve_incident(name, ts, f"{old} Device is responding to ping again.")
    elif not is_open and st["fails"] >= FAILS_BEFORE_INCIDENT:
        text = f"No reply to {st['fails']} checks in a row, since {st['down_since']}."
        create_incident(name, ip, ts, text if st.get("seen") else f"Already down when monitoring started. {text}")
    st["incident"] = get_open_incident(name)
