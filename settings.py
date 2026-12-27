"""Settings remembered between runs, in the database (store.py)."""
import store

DEFAULTS = {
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
    # ---- Telegram alerts and the heartbeat (outside.py)
    "telegram_enabled": False,
    "telegram_resolved": False,
    "telegram_token": "",           # of the admin's own bot, from BotFather
    "telegram_chat": "",            # the ID of the chat that gets the alerts
    "heartbeat_enabled": False,
    "heartbeat_url": "",            # called every few minutes; the service behind it warns when the calls stop
    # ---- web page (security tasks NM-SEC-01 and NM-SEC-02).
    "web_port": 1717,               # one fixed port; if it is busy the web page stays off (no other port is tried)
    "web_https": True,              # HTTPS with a self-signed certificate; off = viewer-only from other PCs
    "web_bind": "all",              # "all" = every network of this PC, "local" = this PC only
}

SECRETS = ("smtp_password", "telegram_token", "heartbeat_url")      # never shown, never in the log


def _forget_old_mailbox(data):
    """Up to 4.3.0 the program had its own mail server (2525) and mailbox page (1725) on this PC. Some people entered them as their
    mail server. They are gone, so nothing can be sent there."""
    host, _, port = data["smtp_host"].strip().lower().partition(":")
    if host in ("127.0.0.1", "localhost") and (port in ("1725", "2525") or data["smtp_port"] == 1725):
        for key in ("email_enabled", "smtp_host", "smtp_port", "smtp_security", "smtp_user", "smtp_password", "mail_from"):
            data[key] = DEFAULTS[key]


def load():
    data = dict(DEFAULTS)
    try:
        saved = store.db.get("settings", {})
        if isinstance(saved, dict):
            for key, value in saved.items():
                if key in DEFAULTS and type(value) is type(DEFAULTS[key]):
                    data[key] = value
    except OSError:
        pass
    _forget_old_mailbox(data)
    if not 1 <= data["smtp_port"] <= 65535:
        data["smtp_port"] = DEFAULTS["smtp_port"]
    if data["smtp_security"] not in ("starttls", "ssl", "none"):
        data["smtp_security"] = "starttls"
    if not 1024 <= data["web_port"] <= 65535:
        data["web_port"] = DEFAULTS["web_port"]
    if data["web_bind"] not in ("all", "local"):
        data["web_bind"] = "all"
    return data


def port_problem(cfg):
    """Returns a problem as text, or None."""
    return None if 1024 <= cfg["web_port"] <= 65535 else "The web page port must be a number from 1024 to 65535."


def save(data):
    """Raises OSError when it cannot be written. It can hold the secrets; the data folder is private."""
    store.db.put("settings", {k: data.get(k, v) for k, v in DEFAULTS.items()})
