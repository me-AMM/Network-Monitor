"""The mailbox page: a web page of its own, on its own port (1725 by default), where the team reads the alert
emails kept by the built-in mail server (local_mail.py) from any device on the network.

It is separate from the monitoring website (web.py): its own address, its own password and its own sign-in
cookie. Signing in to one never signs you in to the other, and the website has no mailbox.

Security:
- HTTPS only, with the app's own certificate (the same one as the website, so there is one fingerprint to check).
- One mailbox password; mailbox_password.json keeps only its hash. It is set on the monitoring PC: in the desktop
  app (Settings > Local mailbox), with  python app.py --set-password mailbox, or on this page opened on the
  monitoring PC itself. Other devices can only sign in.
- 5 wrong passwords from one address lock it out for 5 minutes. A session ends after 30 minutes without a click
  (the automatic refresh does not count), after 8 hours, when the password changes, and when the app restarts
  (the session key is made at every start and never saved).
- Read-only: nothing can be changed or deleted here. Messages are shown as plain text and downloaded as .eml
  attachments, never run as HTML. Only message names made by the mailbox can be opened.
- Sign-ins, refusals, lockouts, sign-outs, time-outs and downloads go to the tamper-evident log.
"""
import hmac, io, json, os, secrets, threading, time
from functools import wraps
from urllib.parse import urlencode

from flask import Flask, Response, redirect, render_template_string, request, send_file, session
from werkzeug.security import check_password_hash, generate_password_hash

import events, https_server, local_mail, monitor, page_style, settings

DEFAULT_PORT = 1725
PASSWORD_FILE = os.path.join(monitor.BASE_DIR, "mailbox_password.json")
CERT_FILE = os.path.join(monitor.BASE_DIR, "web_cert.pem")           # the website's certificate (see web.py)
CERT_KEY_FILE = os.path.join(monitor.BASE_DIR, "web_key.pem")
MIN_PASSWORD = 8
IDLE = 30 * 60                     # a session ends after this many seconds without a click
LOCK_AFTER, LOCK_SECONDS = 5, 300
LOOPBACK = ("127.0.0.1", "::1")
FAILS = {}                         # address -> [failed attempts, locked until]
STATE = {"port": None, "error": "", "busy": False, "server": None, "bind": "all"}
_lock = threading.Lock()

app = Flask("mail_web")
app.secret_key = secrets.token_bytes(32)          # new at every start: every session ends when the app restarts
app.config.update(SESSION_COOKIE_NAME="netmon_mailbox",   # not the website's cookie: browsers share cookies between
                  SESSION_COOKIE_HTTPONLY=True,           # all ports of one address
                  SESSION_COOKIE_SAMESITE="Strict", SESSION_COOKIE_SECURE=True,
                  MAX_CONTENT_LENGTH=16 * 1024, PERMANENT_SESSION_LIFETIME=8 * 3600)


# ---------------------------------------------------------------- the mailbox password

def _load():
    try:
        with open(PASSWORD_FILE, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def has_password():
    return bool(_load().get("hash"))


def save_password(password):
    """Sets the mailbox password (only its hash is saved). Every open mailbox session ends.
    Returns a problem as text, or None. The caller writes it to the tamper-evident log."""
    if len(password) < MIN_PASSWORD:
        return f"Use at least {MIN_PASSWORD} characters."
    with _lock:
        data = {"hash": generate_password_hash(password), "ver": _load().get("ver", 0) + 1}
        tmp = PASSWORD_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.replace(tmp, PASSWORD_FILE)
    return None


# ---------------------------------------------------------------- requests

def source():
    return f"mailbox page {request.remote_addr}"


@app.after_request
def headers(resp):
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = ("default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                               "form-action 'self'; frame-ancestors 'none'")
    return resp


def csrf():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


@app.before_request
def check_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf", "")
        if not sent or not hmac.compare_digest(sent, session.get("csrf", "")):
            return "Your session expired. Go back, reload the page and try again.", 400


@app.before_request
def check_session():
    """Ends a session when the password changed or after IDLE seconds without a click."""
    if not session.get("in"):
        return None
    if session.get("ver") != _load().get("ver"):
        session.clear()
        return redirect("/login")
    if time.time() - session.get("last_action", 0) > IDLE:
        events.audit("MAILBOX_SESSION_TIMEOUT", "mailbox", source())
        session.clear()
        return redirect("/login?idle=1")
    if request.args.get("auto") != "1":                    # the automatic refresh is not activity
        session["last_action"] = time.time()
    return None


def signed_in(fn):
    @wraps(fn)
    def inner(*a, **kw):
        if not has_password():
            return redirect("/setup")
        if not session.get("in"):
            return redirect("/login")
        return fn(*a, **kw)
    return inner


PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
{% if refresh %}<meta http-equiv="refresh" content="15;url={{ refresh_url }}">{% endif %}<title>Mailbox - Network Monitor</title><link rel="icon" href="/favicon.ico"><style>
""" + page_style.CSS + """pre.mail{white-space:pre-wrap;font:13px Consolas,monospace;margin:16px 0 0}
</style></head><body><div class="wrap">
<h1 class="brand"><img src="/logo.png" alt="">Network Monitor Mailbox</h1>
{% if signed %}<nav><a href="/" class="on">Messages</a><span class="mu">Read-only: the alert emails of the monitoring PC.</span>
<form method="post" action="/logout"><input type="hidden" name="csrf" value="{{ token }}"><button>Sign out</button></form></nav>{% endif %}
{{ body|safe }}</div></body></html>"""


def page(body_template, refresh=False, **ctx):
    body = render_template_string(body_template, token=csrf(), **ctx)
    args = request.args.to_dict()
    args["auto"] = "1"                                      # marks the automatic refresh (not activity)
    return render_template_string(PAGE, body=body, refresh=refresh, signed=bool(session.get("in")), token=csrf(),
                                  refresh_url=request.path + "?" + urlencode(args))


# ---------------------------------------------------------------- the program logo (no sign-in needed)
_LOGO = {}


@app.route("/favicon.ico")
def favicon():
    path = monitor.resource("netmon.ico")
    if not os.path.exists(path):
        return "", 404
    return send_file(path, mimetype="image/x-icon", max_age=86400)


@app.route("/logo.png")
def logo():
    if "png" not in _LOGO:
        try:
            import tray
            buf = io.BytesIO()
            tray.make_icon(False, 96).save(buf, "PNG")
            _LOGO["png"] = buf.getvalue()
        except Exception:                       # no Pillow: the page works without the picture
            return "", 404
    return Response(_LOGO["png"], mimetype="image/png", headers={"Cache-Control": "max-age=86400"})


# ---------------------------------------------------------------- sign-in

@app.route("/setup", methods=["GET", "POST"])
def setup():
    if has_password():
        return redirect("/login")
    if request.remote_addr not in LOOPBACK:
        return page("<div class=\"card\"><h2>Not set up yet</h2><p>The mailbox password has not been set. Set it on the "
                    "monitoring PC: <b>Settings &gt; Local mailbox</b> in the desktop app, or type "
                    "<b>python app.py --set-password mailbox</b> in the program's folder.</p></div>")
    error = ""
    if request.method == "POST":
        pw, pw2 = request.form.get("pw", ""), request.form.get("pw2", "")
        if pw != pw2:
            error = "The two passwords do not match."
        else:
            error = save_password(pw) or ""
            if not error:
                events.audit("PASSWORD_CHANGED", "mailbox:setup", source(), target="mailbox")
                return redirect("/login")
    return page("""<div class="card"><h2>Set the mailbox password</h2><p class="mu">First run. Everyone who should read the
alert emails from another device signs in with this password. It is not the website's password.</p>
<form method="post"><input type="hidden" name="csrf" value="{{ token }}"><label>Password</label><input type="password" name="pw" autofocus>
<label>Repeat password</label><input type="password" name="pw2"><p class="err">{{ error }}</p><button class="pri">Save</button></form></div>""",
                error=error)


@app.route("/login", methods=["GET", "POST"])
def login():
    if not has_password():
        return redirect("/setup")
    error, ip = "", request.remote_addr
    if request.method == "POST":
        fails = FAILS.get(ip, [0, 0])
        if fails[1] > time.time():
            error = "Too many attempts. Try again in a few minutes."
        elif not (request.is_secure or ip in LOOPBACK):
            events.audit("MAILBOX_LOGIN_REFUSED", "mailbox", source(), result="refused", reason="not HTTPS")
            error = "The mailbox needs an encrypted connection. Open the https:// address."
        elif check_password_hash(_load()["hash"], request.form.get("pw", "")):
            FAILS.pop(ip, None)
            session.clear()
            session.permanent = True
            session.update({"in": True, "ver": _load().get("ver"), "last_action": time.time(),
                            "csrf": secrets.token_hex(16)})
            events.audit("MAILBOX_LOGIN_SUCCESS", "mailbox", source())
            return redirect("/")
        else:
            fails[0] += 1
            locked = fails[0] >= LOCK_AFTER
            if locked:
                fails = [0, time.time() + LOCK_SECONDS]
            FAILS[ip] = fails
            events.audit("MAILBOX_LOGIN_LOCKED" if locked else "MAILBOX_LOGIN_FAILED", "mailbox", source(), result="fail")
            error = "Wrong password."
    return page("""<div class="card"><h2>Sign in to the mailbox</h2><form method="post">
<input type="hidden" name="csrf" value="{{ token }}"><input type="hidden" name="username" value="mailbox" autocomplete="username">
<label>Mailbox password</label><input type="password" name="pw" autocomplete="current-password" autofocus>
<p class="err">{{ error }}</p><button class="pri">Sign in</button></form>
<p class="mu" style="font-size:12px">This is the mailbox password, not the website's. The first time, compare the certificate
fingerprint in your browser with the one in the app (Settings &gt; Web page).</p></div>""",
                error=error or ("You were signed out after 30 minutes without activity." if request.args.get("idle") else ""))


@app.route("/logout", methods=["POST"])
def logout():
    if session.get("in"):
        events.audit("MAILBOX_LOGOUT", "mailbox", source())
    session.clear()
    return redirect("/login")


# ---------------------------------------------------------------- the messages

def status():
    if local_mail.running():
        return f"{local_mail.count()} message(s). New alert emails appear here by themselves."
    return local_mail.STATE["error"] or "The mail server is not running on the monitoring PC."


@app.route("/")
@signed_in
def messages():
    msgs = local_mail.list_messages(200)
    return page("""<p class="mu">{{ status }}</p><div class="tbl"><table>
<tr><th>Received</th><th>Subject</th><th>From</th></tr>
{% for m in msgs %}<tr><td>{{ m.when }}</td><td><a class="dev" href="/m/{{ m.id }}">{{ m.subject }}</a></td>
<td>{{ m.sender }}</td></tr>{% else %}<tr><td colspan="3" class="mu">No messages yet. Every new incident is sent here.</td></tr>
{% endfor %}</table></div><p class="mu" style="font-size:12px">Showing the newest {{ msgs|length }}. The newest {{ keep }}
messages are kept.</p>""", refresh=True, status=status(), msgs=msgs, keep=local_mail.KEEP)


@app.route("/m/<mid>")
@signed_in
def message(mid):
    m = local_mail.read(mid)
    if m is None:
        return page("<h2>Message not found</h2><p class=\"mu\">It may have been removed. "
                    "<a class=\"dev\" href=\"/\">Back to the messages</a></p>"), 404
    return page("""<p><a class="btn" href="/">Back to the messages</a> <a class="btn" href="/m/{{ m.id }}/download">Download (.eml)</a></p>
<div class="card wide"><h2 style="margin-top:0">{{ m.subject }}</h2>
<div class="kv"><span class="mu">From</span><span>{{ m.sender }}</span></div>
<div class="kv"><span class="mu">To</span><span>{{ m.to }}</span></div>
<div class="kv"><span class="mu">Received</span><span>{{ m.when }}</span></div>
<pre class="mail">{{ m.body }}</pre></div>""", m=m)


@app.route("/m/<mid>/download")
@signed_in
def download(mid):
    path = local_mail.path_of(mid)
    if path is None:
        return "Message not found.", 404
    events.audit("MAILBOX_DOWNLOAD", "mailbox", source(), target=mid)
    return send_file(path, mimetype="message/rfc822", as_attachment=True, download_name=f"{mid}.eml")


# ---------------------------------------------------------------- start and stop

def start(cfg=None):
    """Starts the mailbox page on ONE port, HTTPS only. Returns a problem as text, or None when it runs."""
    cfg = cfg or settings.load()
    stop()
    port, bind = cfg["mailbox_page_port"], cfg["mailbox_page_bind"]
    host = "127.0.0.1" if bind == "local" else "0.0.0.0"
    server, problem = https_server.make(app, host, port, True, CERT_FILE, CERT_KEY_FILE, "NetworkMonitorMailbox")
    if problem and problem[0] == "cheroot":
        STATE["error"] = "The mailbox page needs 'cheroot'. Run build.bat again."
    elif problem and problem[0] == "https":
        STATE["error"] = (f"The mailbox page could not start with HTTPS ({problem[1]}). Use 'Make new certificate' in "
                          "Settings, or run build.bat again.")
    elif problem:
        STATE.update(busy=True, error=f"Mailbox page is OFF: port {port} is used by another program. "
                                      "Close that program or change the port in Settings, then restart.")
    if problem:
        return STATE["error"]
    STATE.update(port=port, server=server, bind=bind)
    https_server.serve(server, "mailbox-page")
    events.audit("MAILBOX_PAGE_STARTED", "engine", "engine", port=port, listen=bind)
    return None


def stop():
    server = STATE.get("server")
    STATE.update(port=None, error="", busy=False, server=None)
    if server is not None:
        try:
            server.stop()
        except Exception:
            pass


def url(host="localhost"):
    """The page address, for example https://192.168.1.10:1725 ("" while it is not running)."""
    return f"https://{host}:{STATE['port']}" if STATE["port"] else ""
