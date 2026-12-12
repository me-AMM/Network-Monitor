"""Settings remembered between runs, saved in settings.json next to the program.

The desktop window changes them in Settings. Without a window (--headless), edit settings.json by hand
(see docs/USER_GUIDE.txt) and test the mail settings with:  python app.py --test-email
"""
import json, os, threading

import monitor

SETTINGS_FILE = os.path.join(monitor.BASE_DIR, "settings.json")
LOCK = threading.Lock()

DEFAULTS = {
    "theme": "dark",                # dark or light
    # ---- running in the background
    "close_to_tray": True,          # the close button hides the window, monitoring keeps running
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
    # ---- the built-in mail server and local mailbox (local_mail.py). Changes apply after a restart.
    "local_mailbox": True,          # start it with the app; every alert email is also kept in mailbox\
    "local_mail_port": 2525,        # listens on 127.0.0.1 only (this PC); if the port is busy the mailbox stays off
    "mailbox_page": True,           # the mailbox page (mail_web.py): other devices read the mailbox in a browser,
    "mailbox_page_port": 1725,      # with its own password, on its own port, separate from the website
    "mailbox_page_bind": "all",     # "all" = every network of this PC, "local" = this PC only
    # ---- web page (security tasks NM-SEC-01 and NM-SEC-02). Changes apply after a restart.
    "web_port": 1717,               # one fixed port; if it is busy the web page stays off (no other port is tried)
    "web_https": True,              # HTTPS with a self-signed certificate; off = viewer-only from other PCs
    "web_bind": "all",              # "all" = every network of this PC, "local" = this PC only
    "admin_login_code": True,       # admins also type a one-time code sent to the local mailbox (applied at once)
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
    if not 1024 <= data["local_mail_port"] <= 65535 or data["local_mail_port"] == data["web_port"]:
        data["local_mail_port"] = DEFAULTS["local_mail_port"]
    if (not 1024 <= data["mailbox_page_port"] <= 65535
            or data["mailbox_page_port"] in (data["web_port"], data["local_mail_port"])):
        data["mailbox_page_port"] = DEFAULTS["mailbox_page_port"]
    if data["mailbox_page_bind"] not in ("all", "local"):
        data["mailbox_page_bind"] = "all"
    return data


def port_problem(cfg):
    """The three ports must be numbers from 1024 to 65535 and all different. Returns a problem as text, or None."""
    ports = {"web page": cfg["web_port"], "mail server": cfg["local_mail_port"], "mailbox page": cfg["mailbox_page_port"]}
    for name, port in ports.items():
        if not isinstance(port, int) or not 1024 <= port <= 65535:
            return f"The {name} port must be a number from 1024 to 65535."
    if len(set(ports.values())) < len(ports):
        return "The web page, mail server and mailbox page need three different ports."
    return None


def save(data):
    """Writes settings.json in one go (it can hold the mail password, so keep the program folder private)."""
    clean = {k: data.get(k, v) for k, v in DEFAULTS.items()}
    with LOCK:
        tmp = SETTINGS_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(clean, f, indent=2)
        os.replace(tmp, SETTINGS_FILE)
