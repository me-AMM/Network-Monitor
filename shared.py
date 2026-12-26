"""Data shared between the window, the scanners and the web page (all run in one process)."""
import ipaddress, queue, re, threading, time
from datetime import datetime

MAX_DEVICES = 50
NAME_RE = re.compile(r"^[A-Za-z0-9 _.\-]{1,20}$")

LOCK = threading.RLock()
STATE = {"devices": [], "snaps": {}, "reports": [], "scans": {},
         "moves": {},         # name -> {"old_ip", "new_ip", "mac", "found_at"}: waiting for an admin to confirm
         "busy": {}}          # name -> "Quick", "Deep" or "UDP" while a scan runs
WEB_COMMANDS = queue.Queue()          # the web page asks the window to apply changes through this
WEB = {"port": None, "error": "", "first_run": False, "scheme": "http", "busy": False}


def web_url(host="localhost"):
    """The web page address, for example https://localhost:1717 ("" while it is not running)."""
    return f"{WEB['scheme']}://{host}:{WEB['port']}" if WEB["port"] else ""


def validate_devices(devices):
    """devices = list of (name, ip). Returns (clean_list, error_message)."""
    clean, seen = [], set()
    for name, ip in devices:
        name, ip = name.strip(), ip.strip()
        if not NAME_RE.match(name):
            return None, f"Bad name '{name}'. Use letters, numbers, spaces, dots, dashes and underscores, up to 20 characters."
        if name.lower() in seen:
            return None, f"The name {name} is used twice."
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            return None, f"{ip or 'An empty address'} is not a valid IPv4 address."
        seen.add(name.lower())
        clean.append((name, ip))
    if not clean:
        return None, "Add at least one device."
    if len(clean) > MAX_DEVICES:
        return None, f"You can add up to {MAX_DEVICES} devices."
    return clean, ""


def age_text(ts, now=None):
    """'2026-11-16 14:03:00' -> 'just now', '5 min ago', '3 h ago', '2 days ago'."""
    try:
        then = datetime.strptime(ts, "%Y-%m-%d %H:%M:%S").timestamp()
    except (TypeError, ValueError):
        return ""
    s = max(0, (now or time.time()) - then)
    if s < 60:
        return "just now"
    if s < 3600:
        return f"{int(s // 60)} min ago"
    if s < 86400:
        return f"{int(s // 3600)} h ago"
    d = int(s // 86400)
    return f"{d} day{'s' if d != 1 else ''} ago"
