import csv, glob, json, os, re, shutil, subprocess, sys, threading, time
from datetime import datetime, timedelta

import csv_safe, data_dir, events  # spreadsheet-safe cells (NM-SEC-03) and the tamper-evident log (NM-SEC-04)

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


CSV_FILE = os.path.join(DATA_DIR, "devices.csv")            # first line must be: device_name,ip_address
LOG_FILE = os.path.join(DATA_DIR, "monitor_log.txt")        # easy to read, today only
CSV_LOG = os.path.join(DATA_DIR, "monitor_log.csv")         # device_name,ip_address,result,timestamp,event
LOG_DIR = os.path.join(DATA_DIR, "logs")                    # older days: logs/monitor_log_YYYY-MM-DD.txt/.csv
INCIDENT_FILE = os.path.join(DATA_DIR, "incident_reports.csv")
ARCHIVE_FILE = os.path.join(DATA_DIR, "incident_archive.csv")   # resolved incidents older than ARCHIVE_AFTER_DAYS
INTERVAL = 30                                               # seconds between checks
FAILS_BEFORE_INCIDENT = 3                                   # one lost ping is normal, three in a row are an outage
LOG_KEEP_DAYS = 14                                          # rotated status logs are kept this many days
ARCHIVE_AFTER_DAYS = 90                                     # resolved incidents move to the archive after this
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"                           # one timestamp format for everything

FIELDS = [
    "incident_id",
    "device_name",
    "ip_address",
    "incident_type",
    "severity",
    "status",
    "detected_at",
    "resolved_at",      # empty while the incident is still open
    "details",
    "found_by",         # Ping, Quick, Deep or UDP (a Quick scan never closes what a Deep scan found)
]
CSV_LOG_HEADER = "device_name,ip_address,result,timestamp,event"
SCAN_PREFIXES = ("Risky service open", "New open port", "Software changed", "Device changed")

if sys.stdout is not None and sys.stdout.isatty():
    os.system("")  # lets the Windows terminal show colors (skipped in the .exe so no black window flashes)

GREEN, RED, GREY, BOLD, RESET = "\033[92m", "\033[91m", "\033[90m", "\033[1m", "\033[0m"
COLORS = {"reachable": GREEN, "no_response": RED, "not_checked": GREY}

FILE_LOCK = threading.RLock()   # the ping worker, the scanners and the web page all use incident_reports.csv
LOG_LOCK = threading.RLock()

ALERTS = []  # warnings shown on the screen (for example a file open in Excel)


def now():
    return datetime.now().strftime(TIME_FORMAT)


def warn(message):
    if message not in ALERTS:
        ALERTS.append(message)


# ---------------------------------------------------------------- devices and ping

def load_devices(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        reader.fieldnames = [h.strip().lower().replace(" ", "_") for h in reader.fieldnames]
        devices = []
        for r in reader:
            name = csv_safe.csv_unsafe(r.get("device_name") or r.get("name") or r.get("device"))
            ip = csv_safe.csv_unsafe(r.get("ip_address") or r.get("ip"))
            if name and ip:
                devices.append((name.strip(), ip.strip()))
    return devices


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
# incident_reports.csv stays the source of truth. A copy is kept in memory and is read again only when the
# file changes on disk (for example someone edited it). Every change is written to the file straight away.
#
# When the file cannot be written (open in Excel, disk full), the change waits in incident_pending.json and is
# tried again every round. Only the app's own changes wait there, never whole copies of the list, so an edit
# made outside the app in the meantime stays visible to the integrity check.
#   new      rows to add
#   changed  {incident id: {field: new value}}
#   archive  rows to move to incident_archive.csv
# Applying the same change twice does no harm, so a crash halfway is safe.

_cache = {"rows": None, "stamp": None, "path": None}
_pending = {"new": [], "changed": {}, "archive": []}
LOCKED = ("Cannot write to incident_reports.csv. Close it in Excel. The incidents are recorded and will be "
          "saved to the file as soon as it is free.")
_version = [0]


def version():
    """Goes up by one every time an incident is opened, closed or archived. The window redraws only then."""
    return _version[0]


def current_version():
    """Like version(), but first notices if someone changed incident_reports.csv outside the app."""
    with FILE_LOCK:
        _rows()
        return _version[0]


def _stamp():
    try:
        st = os.stat(INCIDENT_FILE)
        return st.st_mtime_ns, st.st_size
    except OSError:
        return None


def _guess_found_by(row):
    t = row.get("incident_type", "")
    if t == "No ping response":
        return "Ping"
    if t.startswith(SCAN_PREFIXES):
        return "Deep"            # version 1 only had the thorough scan
    return ""


def initialize_incident_report():
    if not os.path.exists(INCIDENT_FILE):
        with open(INCIDENT_FILE, "w", newline="", encoding="utf-8") as file:
            csv.DictWriter(file, fieldnames=FIELDS).writeheader()


def _safe_row(row):
    """The same row with every cell made safe to open in Excel (security task NM-SEC-03)."""
    return {k: csv_safe.csv_safe(v) for k, v in row.items()}


def _write_all(rows, path=None):
    path = path or INCIDENT_FILE
    tmp = path + ".tmp"
    try:
        with open(tmp, "w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=FIELDS)
            writer.writeheader()
            writer.writerows(_safe_row(r) for r in rows)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def _read_file(path):
    with open(path, "r", newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        old_format = "found_by" not in (reader.fieldnames or [])
        rows = []
        for r in reader:
            row = {k: csv_safe.csv_unsafe(r.get(k) or "") for k in FIELDS}
            if not row["found_by"]:
                row["found_by"] = _guess_found_by(row)
            rows.append(row)
    return rows, old_format


def _pending_file():
    return os.path.join(os.path.dirname(INCIDENT_FILE), "incident_pending.json")


def _load_pending():
    """At start-up: the changes that could not be written before the program was closed."""
    _pending.update(new=[], changed={}, archive=[])
    path = _pending_file()
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        _pending.update(new=list(data["new"]), changed=dict(data["changed"]), archive=list(data["archive"]))
    except FileNotFoundError:
        pass
    except (ValueError, KeyError, TypeError):
        warn("incident_pending.json is damaged and was kept as incident_pending.json.damaged.")
        os.replace(path, path + ".damaged")


def _with_pending(rows):
    """The rows of incident_reports.csv with the waiting changes applied."""
    ids = {r["incident_id"] for r in rows}
    rows = rows + [r for r in _pending["new"] if r["incident_id"] not in ids]
    gone = {r["incident_id"] for r in _pending["archive"]}
    return [dict(r, **_pending["changed"].get(r["incident_id"], {})) for r in rows if r["incident_id"] not in gone]


def _archived_rows():
    """incident_archive.csv plus the rows still waiting to be written there."""
    rows = _read_file(ARCHIVE_FILE)[0] if os.path.exists(ARCHIVE_FILE) else []
    ids = {r["incident_id"] for r in rows}
    return rows + [r for r in _pending["archive"] if r["incident_id"] not in ids]


def _forget_pending_file():
    try:
        os.remove(_pending_file())
    except OSError:                                   # normally there is no such file; if it is in use: next round
        pass


def flush_pending():
    """Tries to write the waiting changes to the CSV files. Returns True when nothing is waiting any more."""
    with FILE_LOCK:
        if _cache["rows"] is None:
            _rows()                                   # also loads incident_pending.json
        if not any(_pending.values()):
            _forget_pending_file()
            return True
        try:
            if _pending["archive"]:
                _write_all(_archived_rows(), ARCHIVE_FILE)     # archive first, so no row is ever in neither file
            _write_all(_rows())
        except OSError:
            return False
        _pending.update(new=[], changed={}, archive=[])
        _cache["stamp"] = _stamp()
        _forget_pending_file()
        return True


def _save_change(new=(), changed=None, archive=()):
    """Every change to the incident list goes through here (after it was written to the journal)."""
    _pending["new"] += new
    for iid, fields in (changed or {}).items():
        _pending["changed"].setdefault(iid, {}).update(fields)
    _pending["archive"] += archive
    _cache["rows"] = _with_pending(_cache["rows"])
    _version[0] += 1
    if flush_pending():
        return
    warn(LOCKED)
    path = _pending_file()
    try:
        with open(path + ".tmp", "w", encoding="utf-8") as f:
            json.dump(_pending, f)
        os.replace(path + ".tmp", path)
    except OSError:
        warn("The newest incidents are only in memory. Check the free disk space before closing the program.")


def _rows():
    """The cached incident list (do not change it, use the functions below)."""
    with FILE_LOCK:
        if _cache["path"] != INCIDENT_FILE or _cache["rows"] is None:
            _load_pending()
        initialize_incident_report()
        stamp = _stamp()
        if _cache["rows"] is None or _cache["path"] != INCIDENT_FILE or stamp != _cache["stamp"]:
            rows, old_format = _read_file(INCIDENT_FILE)
            if old_format:                  # add the found_by column to a version 1 file
                try:
                    _write_all(rows)
                    stamp = _stamp()
                except OSError:
                    warn("Cannot update incident_reports.csv. Close it in Excel.")
            _cache.update(rows=_with_pending(rows), stamp=stamp, path=INCIDENT_FILE)
            _version[0] += 1
        return _cache["rows"]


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
        events.incident_event("INCIDENT_OPENED", incident)       # the journal first, then the CSV file
        _save_change(new=[incident])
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
        if closed:                                               # the journal first, then the CSV file
            events.incident_events([("INCIDENT_ACCEPTED_AS_NORMAL" if (r["details"] or "").endswith("Accepted as normal.")
                                     else "INCIDENT_RESOLVED", r) for r in closed])
            _save_change(changed={r["incident_id"]: {k: r[k] for k in ("status", "resolved_at", "details")}
                                  for r in closed})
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
    """Moves resolved incidents older than `days` to incident_archive.csv. Returns how many were moved."""
    cutoff = ((today or datetime.now()) - timedelta(days=days)).strftime(TIME_FORMAT)
    with FILE_LOCK:
        old = [r for r in _rows() if r["status"] == "Resolved" and r["resolved_at"] and r["resolved_at"] < cutoff]
        if not old:
            return 0
        events.incident_events([("INCIDENT_ARCHIVED", r) for r in old])
        _save_change(archive=old)
        return len(old)


def get_all_incidents():
    """Archived and current incidents together (used for Export CSV)."""
    with FILE_LOCK:
        current = get_incident_reports()             # first: it also loads the waiting changes
        return _archived_rows() + current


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


# ---------------------------------------------------------------- screen (python monitor.py, no window)

def show(devices, states):
    print("\033[H\033[J", end="")
    print(f"{BOLD}=== Network Monitor ==={RESET}  (checks every {INTERVAL}s, Ctrl+C to stop)\n")
    for name, ip in devices:
        st = states[name]
        print(f"{name:<8} ------ ip {ip:<15} {COLORS[st['status']]}{st['status']}{RESET}")
        print(f"         last checked : {st['time']}")
        if st["prev_status"]:
            c = COLORS[st["prev_status"]]
            print(f"         last ping was: {c}{st['prev_status']}{RESET} at {st['prev_time']}")
        else:
            print(f"         last ping was: {GREY}none yet{RESET}")
        if st["incident"]:
            print(f"         incident     : {RED}OPEN {st['incident']}{RESET}")
        else:
            print(f"         incident     : {GREY}none{RESET}")
        print()
    while ALERTS:
        print(f"{RED}! {ALERTS.pop(0)}{RESET}")


# ---------------------------------------------------------------- main loop

def main(max_rounds=None):
    devices = load_devices(CSV_FILE)
    if not devices:
        print("No devices found in devices.csv (first line must be: device_name,ip_address)")
        return

    initialize_incident_report()
    states = {
        name: {"status": "not_checked", "time": "never",
               "prev_status": None, "prev_time": None,
               "incident": get_open_incident(name)}
        for name, _ in devices
    }

    start_logs()
    show(devices, states)
    hour = datetime.now().strftime("%Y%m%d%H")

    round_no = 0
    try:
        while max_rounds is None or round_no < max_rounds:
            start = time.time()
            round_no += 1
            try:
                flush_pending()
            except OSError:
                pass
            for name, ip in devices:
                st = states[name]
                before = st["status"]
                result = check(ip)
                ts = now()

                if before != "not_checked":
                    st["prev_status"], st["prev_time"] = before, st["time"]
                st["status"], st["time"] = result, ts

                log_change(name, ip, before, result, ts)
                try:
                    apply_incident_rules(st, name, ip, result, ts)
                except OSError:                     # not even the journal could be written: try again next round
                    warn("Could not record an incident. It will be tried again. Check the free disk space.")
            if datetime.now().strftime("%Y%m%d%H") != hour:
                hour = datetime.now().strftime("%Y%m%d%H")
                log_summary([(n, ip, states[n]["status"]) for n, ip in devices])
            show(devices, states)
            time.sleep(max(0, INTERVAL - (time.time() - start)))
    except KeyboardInterrupt:
        log_text(f"=== Monitor stopped {now()} ===")
        print("\nStopped.")


if __name__ == "__main__":
    main()
