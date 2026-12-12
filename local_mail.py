"""The built-in mail server and the local mailbox.

When the app starts, it also starts a small SMTP server (aiosmtpd) that listens on THIS PC only
(127.0.0.1, one fixed port, 2525 by default). Every alert email is delivered to it and saved in mailbox\\ as one
.eml file per message, which any mail program can open. The desktop window (Mailbox) and the web page (Mailbox
tab, admins) show the messages, so the team can read the alerts from their own PCs without any mail account.

Security:
- It listens on 127.0.0.1 only: other PCs cannot connect to it, so nobody on the network can put mail into it.
- Only the app can deliver: the server asks for a user name and password (SMTP AUTH), and the password is a random
  secret made at every start and kept in memory only. A program on this PC without the secret is refused.
- It accepts mail for one address only (ALERTS_TO) and never sends mail anywhere else (it is not a relay).
- One fixed port, bound with SO_EXCLUSIVEADDRUSE like the web page (NM-SEC-01). If the port is busy the mailbox
  stays off with a clear message; no other port is tried.
- A message may be at most MAX_SIZE bytes, and only the newest KEEP messages are kept.
"""
import email.policy
import hmac
import logging
import os
import re
import secrets
import smtplib
import socket
import threading
import warnings
from datetime import datetime
from email.message import EmailMessage
from email.parser import BytesHeaderParser, BytesParser
from email.utils import formatdate, make_msgid

import monitor

try:
    from aiosmtpd.controller import Controller
    from aiosmtpd.smtp import AuthResult, LoginPassword
except Exception:                                   # not installed: the rest of the app still works
    Controller = None

# aiosmtpd warns at every connection that AUTH without TLS is risky. Here it is not: the connection never leaves
# 127.0.0.1. Its other notes (a deprecated attribute it sets itself) are noise in server mode too.
warnings.filterwarnings("ignore", message="Requiring AUTH while not requiring TLS", module="aiosmtpd")
logging.getLogger("mail.log").setLevel(logging.ERROR)

HOST = "127.0.0.1"
DEFAULT_PORT = 2525
MAILBOX_DIR = os.path.join(monitor.BASE_DIR, "mailbox")
ALERTS_TO = "alerts@networkmonitor.local"
SENDER = "Network Monitor <monitor@networkmonitor.local>"
USER = "networkmonitor"
MAX_SIZE = 1024 * 1024                              # an alert email is a few kilobytes
KEEP = 1000                                         # the newest messages that are kept
TIMEOUT = 10
_ID = re.compile(r"^\d{8}-\d{6}-\d{6}(?:-\d+)?$")    # file names made by save(): 20261212-162201-123456.eml

STATE = {"port": None, "error": "", "controller": None, "secret": None}
_lock = threading.Lock()


def available():
    return Controller is not None


def running():
    return STATE["port"] is not None


def address():
    """'127.0.0.1:2525' while it runs, '' otherwise."""
    return f"{HOST}:{STATE['port']}" if running() else ""


# ---------------------------------------------------------------- the server

class _Handler:
    async def handle_RCPT(self, server, session, envelope, address, rcpt_options):
        if address.strip().lower() != ALERTS_TO:
            return "550 5.7.1 This mailbox only accepts Network Monitor alerts (it does not relay)"
        envelope.rcpt_tos.append(address)
        return "250 OK"

    async def handle_DATA(self, server, session, envelope):
        try:
            save(envelope.original_content or envelope.content)
        except OSError:
            return "451 4.3.0 The message could not be saved"
        return "250 OK: saved in the mailbox"


def _authenticator(server, session, envelope, mechanism, auth_data):
    secret = STATE["secret"]
    ok = (secret is not None and isinstance(auth_data, LoginPassword)
          and hmac.compare_digest(auth_data.login, USER.encode())
          and hmac.compare_digest(auth_data.password, secret.encode()))
    return AuthResult(success=ok, handled=False)      # handled=False: aiosmtpd answers 535 on a wrong password


def _bind(port):
    """Binds the port now, in this thread, so a busy port is reported at once (not after a timeout)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)   # no other program may share the port
        sock.bind((HOST, port))
    except OSError:
        sock.close()
        raise
    return sock


if Controller is not None:
    class _Controller(Controller):
        """aiosmtpd's Controller, serving on a socket that start() already bound."""

        def __init__(self, sock, *args, **kwargs):
            self._sock = sock
            super().__init__(*args, **kwargs)

        def _create_server(self):
            return self.loop.create_server(self._factory_invoker, sock=self._sock)


def start(port=DEFAULT_PORT):
    """Starts the mail server on 127.0.0.1:port. Returns a problem as text, or None when it runs."""
    stop()
    if Controller is None:
        STATE["error"] = "The local mailbox needs 'aiosmtpd'. Run build.bat again."
        return STATE["error"]
    try:
        sock = _bind(port)
    except OSError:
        STATE["error"] = (f"Local mailbox is OFF: port {port} is used by another program. "
                          "Close that program or change the port in Settings, then restart.")
        return STATE["error"]
    STATE["secret"] = secrets.token_urlsafe(32)          # new at every start, never written to a file
    ctl = _Controller(sock, _Handler(), hostname=HOST, port=port, ready_timeout=5,
                      server_hostname="localhost", ident="Network Monitor mailbox",
                      authenticator=_authenticator, auth_required=True,
                      auth_require_tls=False,            # plain AUTH is fine here: the connection never leaves this PC
                      data_size_limit=MAX_SIZE, timeout=30)
    try:
        ctl.start()
    except Exception as e:
        try:
            ctl.stop()
        except Exception:
            pass
        sock.close()
        STATE.update(secret=None, error=f"Local mailbox is OFF: the mail server could not start ({e}).")
        return STATE["error"]
    STATE.update(port=port, error="", controller=ctl)
    return None


def stop():
    ctl = STATE.get("controller")
    STATE.update(port=None, controller=None, secret=None)
    if ctl is not None:
        try:
            ctl.stop()
        except Exception:
            pass


def deliver(subject, body):
    """Sends one email to the local mailbox through its SMTP server. Returns a problem as text, or None."""
    if not running():
        return STATE["error"] or "The local mailbox is not running."
    msg = EmailMessage()
    msg["Subject"] = " ".join(subject.split())
    msg["From"] = SENDER
    msg["To"] = ALERTS_TO
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain="networkmonitor.local")
    msg.set_content(body)
    try:
        with smtplib.SMTP(HOST, STATE["port"], timeout=TIMEOUT, local_hostname="localhost") as server:
            server.login(USER, STATE["secret"])
            server.send_message(msg)
    except (smtplib.SMTPException, OSError, ValueError, TypeError) as e:
        return f"the local mail server did not take it ({e})"
    return None


def send_test():
    return deliver("[Network Monitor] Test message",
                   f"This is a test message from the Network Monitor on {socket.gethostname()}.\n"
                   f"Time: {monitor.now()}\n\nIf you can read this, alert emails reach the local mailbox.\n")


# ---------------------------------------------------------------- the mailbox folder

def save(raw):
    """Saves one message (bytes) as mailbox\\<time>.eml. Returns its id. Keeps the newest KEEP messages."""
    os.makedirs(MAILBOX_DIR, exist_ok=True)
    with _lock:
        stem = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        path, n = os.path.join(MAILBOX_DIR, stem + ".eml"), 2
        while os.path.exists(path):
            path = os.path.join(MAILBOX_DIR, f"{stem}-{n}.eml")
            n += 1
        tmp = path + ".tmp"
        with open(tmp, "wb") as f:
            f.write(raw)
        os.replace(tmp, path)
        _prune()
    return os.path.basename(path)[:-4]


def _ids():
    """Message ids, newest first."""
    try:
        names = os.listdir(MAILBOX_DIR)
    except OSError:
        return []
    return sorted((n[:-4] for n in names if n.endswith(".eml") and _ID.match(n[:-4])), key=_sort_key, reverse=True)


def _sort_key(mid):
    base, _, extra = mid[16:].partition("-")           # the part after the seconds: microseconds and a counter
    return mid[:15], int(base), int(extra or 0)


def _prune():
    for mid in _ids()[KEEP:]:
        try:
            os.remove(os.path.join(MAILBOX_DIR, mid + ".eml"))
        except OSError:
            pass


def count():
    return len(_ids())


def path_of(mid):
    """The file of a message, or None for an id that was not made by save() (no paths from outside)."""
    if not isinstance(mid, str) or not _ID.match(mid):
        return None
    path = os.path.join(MAILBOX_DIR, mid + ".eml")
    return path if os.path.isfile(path) else None


def _when(mid):
    return f"{mid[:4]}-{mid[4:6]}-{mid[6:8]} {mid[9:11]}:{mid[11:13]}:{mid[13:15]}"


def _text(value):
    return " ".join(str(value or "").split())[:300]


def list_messages(limit=200):
    """Newest first: [{id, when, subject, sender, to, size}]."""
    out = []
    parser = BytesHeaderParser(policy=email.policy.default)
    for mid in _ids()[:limit]:
        path = os.path.join(MAILBOX_DIR, mid + ".eml")
        try:
            with open(path, "rb") as f:
                head = parser.parse(f)
            size = os.path.getsize(path)
        except (OSError, ValueError):
            continue
        out.append({"id": mid, "when": _when(mid), "subject": _text(head["Subject"]) or "(no subject)",
                    "sender": _text(head["From"]), "to": _text(head["To"]), "size": size})
    return out


def read(mid):
    """One message: {id, when, subject, sender, to, date, body} (plain text), or None."""
    path = path_of(mid)
    if path is None:
        return None
    try:
        with open(path, "rb") as f:
            msg = BytesParser(policy=email.policy.default).parse(f)
    except (OSError, ValueError):
        return None
    try:
        part = msg.get_body(preferencelist=("plain",))
        body = part.get_content() if part is not None else "(This message has no plain-text part.)"
    except (KeyError, LookupError, ValueError):
        body = "(This message could not be read.)"
    return {"id": mid, "when": _when(mid), "subject": _text(msg["Subject"]) or "(no subject)",
            "sender": _text(msg["From"]), "to": _text(msg["To"]), "date": _text(msg["Date"]), "body": body}
