"""Settings remembered between runs, saved in settings.json next to the program.

The desktop window changes them in Settings. On a server with no window, edit settings.json by hand
(see README) and test the mail settings with:  python app.py --test-email
"""
import json, os, platform, threading

import monitor

SETTINGS_FILE = os.path.join(monitor.BASE_DIR, "settings.json")
LOCK = threading.Lock()

DEFAULTS = {
    "theme": "dark",                # dark or light
    # ---- running in the background
    "close_to_tray": platform.system() == "Windows",   # the close button hides the window, monitoring keeps running
    "tray_popups": True,            # a short message next to the tray icon for every new incident
    # ---- email alerts (sent for every new incident and for a device that seems to have moved)
    "email_enabled": False,
    "email_resolved": False,        # also send an email when an incident is resolved
    "smtp_host": "",
    "smtp_port": 587,
    "smtp_security": "starttls",    # starttls (port 587), ssl (port 465) or none
    "smtp_user": "",
    "smtp_password": "",            # or leave it empty and set the NETMON_SMTP_PASSWORD environment variable
    "mail_from": "",                # empty = use smtp_user
    "mail_to": "",                  # one or more addresses, separated by commas
    # ---- web page (security tasks NM-SEC-01 and NM-SEC-02). Changes apply after a restart.
    "web_port": 1717,               # one fixed port; if it is busy the web page stays off (no other port is tried)
    "web_https": True,              # HTTPS with a self-signed certificate; off = viewer-only from other PCs
    "web_bind": "all",              # "all" = every network of this PC, "local" = this PC only
}


def load():
    data = dict(DEFAULTS)
    try:
        with open(SETTINGS_FILE, encoding="utf-8") as f:
            saved = json.load(f)
        if isinstance(saved, dict):
            for key, value in saved.items():
                if key in DEFAULTS and type(value) is type(DEFAULTS[key]):
                    data[key] = value
    except (OSError, ValueError):
        pass
    if not 1 <= data["smtp_port"] <= 65535:
        data["smtp_port"] = DEFAULTS["smtp_port"]
    if data["smtp_security"] not in ("starttls", "ssl", "none"):
        data["smtp_security"] = "starttls"
    if data["theme"] not in ("dark", "light"):
        data["theme"] = "dark"
    if not 1024 <= data["web_port"] <= 65535:
        data["web_port"] = DEFAULTS["web_port"]
    if data["web_bind"] not in ("all", "local"):
        data["web_bind"] = "all"
    return data


def save(data):
    """Writes settings.json in one go. On Linux only its owner can read it (it can hold the mail password)."""
    clean = {k: data.get(k, v) for k, v in DEFAULTS.items()}
    with LOCK:
        tmp = SETTINGS_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(clean, f, indent=2)
        if os.name == "posix":
            os.chmod(tmp, 0o600)
        os.replace(tmp, SETTINGS_FILE)
