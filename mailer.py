"""Email alerts: every new incident (and a device that seems to have moved) is also sent by email.

Alerts that arrive close together (a scan can open several incidents at once) are collected for a few seconds
and sent as ONE email, so a burst does not fill the inbox. Every email goes to the built-in local mailbox
(local_mail.py) while it runs, and also to a real mail server when "Send email alerts" is on (smtplib).
The settings are in settings.json, so this also works on a server with no window.
The mail password can be kept out of settings.json with the NETMON_SMTP_PASSWORD environment variable.
"""
import os, queue, re, smtplib, socket, ssl, threading, time
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

import events, local_mail, monitor

BATCH_SECONDS = 20       # alerts within this time of the first one go into the same email
RETRY_SECONDS = 30       # one more try after a failed send
TIMEOUT = 20
MAX_LINES = 200          # a very large burst is cut short in one email


def recipients(text):
    """The addresses in 'a@x.com, b@y.com' (commas, semicolons or spaces between them)."""
    return [a for a in re.split(r"[,;\s]+", text or "") if a]


def _sender(cfg):
    return (cfg["mail_from"] or "").strip() or (cfg["smtp_user"] or "").strip()


def _password(cfg):
    return os.environ.get("NETMON_SMTP_PASSWORD") or cfg["smtp_password"]


def problem_with(cfg):
    """What is missing or wrong in the mail settings, or None when they can be used."""
    host = cfg["smtp_host"].strip()
    if not host:
        return "Enter the mail server (SMTP host)."
    if "://" in host or "/" in host or " " in host or host.count(":") == 1:
        return ("Put only the mail server's name in Mail server (for example smtp.gmail.com) "
                "and its number in the Port box (for example 587).")
    own = {cfg.get("local_mail_port"): "the built-in mailbox", cfg.get("mailbox_page_port"): "the mailbox page",
           cfg.get("web_port"): "the web page"}
    local = host.lower().strip("[]") in ("localhost", "::1", "0.0.0.0") or host.startswith("127.")
    if local and cfg["smtp_port"] in own:
        return (f"Port {cfg['smtp_port']} on this PC is {own[cfg['smtp_port']]} of Network Monitor, not an outside "
                "mail server. Alerts already go to the built-in mailbox; outside email is for a real mail server "
                "such as smtp.gmail.com. Turn it off to use only the built-in mailbox.")
    if not 1 <= cfg["smtp_port"] <= 65535:
        return "The mail server port must be from 1 to 65535."
    if cfg["smtp_security"] not in ("starttls", "ssl", "none"):
        return "Choose STARTTLS, SSL or None for the mail server."
    if "@" not in _sender(cfg):
        return "Enter the From address (or a user name that is an email address)."
    to = recipients(cfg["mail_to"])
    if not to:
        return "Enter at least one address to send the alerts to."
    bad = [a for a in to if not re.fullmatch(r"[^@\s<>,;]+@[^@\s<>,;]+", a)]
    if bad:
        return f"{bad[0]} is not a valid email address."
    return None


def _clean(value):
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    return " ".join(str(value).split())[:200]


def _friendly(e, cfg):
    host, port = cfg["smtp_host"].strip(), cfg["smtp_port"]
    if isinstance(e, smtplib.SMTPAuthenticationError):
        return "The mail server refused the user name or password. (Gmail and Outlook need an app password.)"
    if isinstance(e, smtplib.SMTPSenderRefused):
        return f"The mail server did not accept the From address: {_clean(e.smtp_error)}"
    if isinstance(e, smtplib.SMTPRecipientsRefused):
        return "The mail server refused the recipient address."
    if isinstance(e, ssl.SSLError):
        return (f"The secure connection to {host}:{port} failed. Port 587 normally uses STARTTLS and "
                f"port 465 uses SSL; check the Security setting. ({e.reason or e})")
    if isinstance(e, socket.gaierror):
        return f"Cannot find the mail server {host}. Check the name and the internet connection."
    if isinstance(e, (TimeoutError, socket.timeout)):
        return f"The mail server {host}:{port} did not answer in {TIMEOUT} seconds."
    if isinstance(e, smtplib.SMTPServerDisconnected):
        return f"The mail server {host}:{port} closed the connection. Check the Security setting and the port."
    if isinstance(e, smtplib.SMTPNotSupportedError):
        return f"The mail server does not support this: {str(e).rstrip('.')}. Try another Security setting."
    if isinstance(e, smtplib.SMTPException):
        return f"The mail server said: {_clean(getattr(e, 'smtp_error', b'') or str(e))}"
    if isinstance(e, ValueError):
        return "An address contains characters that cannot be used in an email."
    if isinstance(e, OSError):
        return f"Cannot connect to {host}:{port} ({e.strerror or e})."
    return str(e)


def send(cfg, subject, body):
    """Sends one email with the settings in cfg. Returns a problem as text, or None when it was sent."""
    problem = problem_with(cfg)
    if problem:
        return problem
    try:
        msg = EmailMessage()
        msg["Subject"] = " ".join(subject.split())
        msg["From"] = _sender(cfg)
        msg["To"] = ", ".join(recipients(cfg["mail_to"]))
        msg["Date"] = formatdate(localtime=True)
        msg["Message-ID"] = make_msgid(domain="networkmonitor.local")
        msg.set_content(body)
        host, port, security = cfg["smtp_host"].strip(), cfg["smtp_port"], cfg["smtp_security"]
        context = ssl.create_default_context()
        if security == "ssl":
            server = smtplib.SMTP_SSL(host, port, timeout=TIMEOUT, context=context)
        else:
            server = smtplib.SMTP(host, port, timeout=TIMEOUT)
        with server:
            server.ehlo()
            if security == "starttls":
                server.starttls(context=context)
                server.ehlo()
            user = (cfg["smtp_user"] or "").strip()
            if user:
                server.login(user, _password(cfg))
            server.send_message(msg)
    except (smtplib.SMTPException, OSError, ValueError) as e:
        return _friendly(e, cfg)
    return None


def send_test(cfg):
    return send(cfg, "[Network Monitor] Test email",
                f"This is a test email from the Network Monitor on {socket.gethostname()}.\n"
                f"Time: {monitor.now()}\n\nIf you can read this, incident alerts will reach this address.\n")


def incident_line(event, r):
    """One line for an email: what happened, on which device, how bad."""
    if event == "resolved":
        return f"RESOLVED  {r['device_name']} ({r['ip_address']}): {r['incident_type']}"
    return f"{r['severity'].upper():<7} {r['device_name']} ({r['ip_address']}): {r['incident_type']}. {r['details']}"


class Mailer:
    """Collects alerts and sends them from its own thread, so the monitor never waits for the mail server.
    get_cfg() returns the current settings; on_problem(text) is told when an email could not be sent."""

    def __init__(self, get_cfg, on_problem, stopping):
        self.get_cfg, self.on_problem, self.stopping = get_cfg, on_problem, stopping
        self.items = queue.Queue()

    def start(self):
        threading.Thread(target=self._loop, daemon=True).start()

    @staticmethod
    def _local(cfg):
        return cfg.get("local_mailbox", True) and local_mail.running()

    def notify(self, text):
        """Adds one alert line. Does nothing when email alerts and the local mailbox are both off."""
        cfg = self.get_cfg()
        if cfg["email_enabled"] or self._local(cfg):
            self.items.put((monitor.now(), text))

    def incident(self, event, row):
        cfg = self.get_cfg()
        if event == "opened" or (event == "resolved" and cfg["email_resolved"]):
            self.notify(incident_line(event, row))

    def _loop(self):
        while not self.stopping.is_set():
            try:
                batch = [self.items.get(timeout=1)]
            except queue.Empty:
                continue
            end = time.time() + BATCH_SECONDS
            while time.time() < end and not self.stopping.is_set():
                try:
                    batch.append(self.items.get(timeout=min(1, max(0.05, end - time.time()))))
                except queue.Empty:
                    pass
            self.send_batch(batch)

    def send_batch(self, batch):
        """Sends one email for the batch: to the local mailbox (while it runs) and to the mail server (when email
        alerts are on). Returns the mail server's problem as text, or None."""
        cfg = self.get_cfg()
        local = self._local(cfg)
        if not (cfg["email_enabled"] or local):
            return None
        subject, body = compose(batch)
        if local:
            problem = local_mail.deliver(subject, body)
            if problem:
                self.on_problem(f"An alert could not be put in the local mailbox: {problem}")
        if not cfg["email_enabled"]:
            return None
        error = send(cfg, subject, body)
        if error and not self.stopping.wait(RETRY_SECONDS):
            error = send(cfg, subject, body)
        if error:
            self.on_problem(f"Email alert could not be sent: {error}")
        return error


def compose(batch):
    """batch = [(time, text)] -> (subject, body) of one alert email."""
    seen, lines = set(), []
    for ts, text in batch:
        if text not in seen:
            seen.add(text)
            lines.append(f"{ts}  {text}")
    n = len(lines)
    if n > MAX_LINES:
        lines = lines[:MAX_LINES] + [f"... and {n - MAX_LINES} more. Open the monitor to see them all."]
    subject = f"[Network Monitor] {n} alert{'s' if n != 1 else ''}"
    if n == 1:
        subject += ": " + batch[0][1][:90]
    body = (f"The Network Monitor on {socket.gethostname()} has {n} new alert{'s' if n != 1 else ''}:\n\n"
            + "\n".join(lines)
            + "\n\nOpen the Network Monitor (window or web page) to see the details. An incident closes by itself "
              "when the problem is gone.\n")
    if events.JOURNAL is not None:      # the anchor proves later what the tamper-evident log said at this moment
        body += (f"\nLog anchor: {events.head()}  (keep this email: Settings > Tamper-evident log can check this "
                 "anchor later to show the log was not rewritten)\n")
    return subject, body
