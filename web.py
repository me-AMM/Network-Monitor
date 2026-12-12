"""Small web page (Flask + cheroot) that runs inside the app. Same network only, one fixed port (1717 by default).

Admin sign-in has two steps: the password, then a one-time code that the app sends to its local mailbox
(local_mail.py), so a stolen admin password alone is not enough.

Security (version 4): HTTPS with a self-signed certificate (tls_cert.py). Admin pages and admin sign-in need HTTPS,
except on this PC itself (localhost); over plain HTTP other PCs get the viewer pages only. Admin sessions end after
15 minutes without a click, every session after 8 hours, and all of a user's sessions end when the password
changes. Logins and admin actions go to the tamper-evident journal (events.py).

Two roles: viewer (device up or down) and admin (edit devices, incidents, CSV export, scan details,
confirm a device that moved to a new IP address, dashboards for the week and for each device). Scans and
baselines stay desktop-only. The alert emails are NOT here: they have their own page and password (mail_web.py).
"""
import csv, hashlib, hmac, io, json, os, secrets, threading, time
from datetime import datetime
from functools import wraps
from urllib.parse import urlencode

from flask import Flask, Response, redirect, render_template_string, request, send_file, session
from werkzeug.security import check_password_hash, generate_password_hash

import csv_safe, dashboard, events, https_server, local_mail, monitor, page_style, rules, scanflow, settings, shared, tls_cert

BASE_PORT = 1717
CERT_FILE = os.path.join(monitor.BASE_DIR, "web_cert.pem")       # self-signed HTTPS certificate (made on first start)
CERT_KEY_FILE = os.path.join(monitor.BASE_DIR, "web_key.pem")    # its private key: never share or upload it
ADMIN_IDLE = 15 * 60                                             # an admin session ends after 15 min without a click
LOOPBACK = ("127.0.0.1", "::1")
USERS_FILE = os.path.join(monitor.BASE_DIR, "users.json")
KEY_FILE = os.path.join(monitor.BASE_DIR, "secret.key")
ACTION_LOG = os.path.join(monitor.BASE_DIR, "admin_actions.log")
MIN_PASSWORD = 8
FAILS = {}                                           # ip -> [failed attempts, locked until]
_users_lock = threading.Lock()


def _secret():
    try:
        with open(KEY_FILE, "rb") as f:
            return f.read()
    except OSError:
        key = secrets.token_bytes(32)
        try:
            with open(KEY_FILE, "wb") as f:
                f.write(key)
        except OSError:
            pass
        return key


def load_users():
    try:
        with open(USERS_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_user(name, password, role):
    with _users_lock:
        users = load_users()
        ver = users.get(name, {}).get("ver", 0) + 1          # a new version ends every older session of this user
        users[name] = {"hash": generate_password_hash(password), "role": role, "ver": ver}
        with open(USERS_FILE, "w", encoding="utf-8") as f:
            json.dump(users, f)


def has_admin():
    return any(u.get("role") == "admin" for u in load_users().values())


def log_admin(text):
    try:
        with open(ACTION_LOG, "a", encoding="utf-8") as f:
            f.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} | {session.get('user', '?')} | {request.remote_addr} | {text}\n")
    except OSError:
        pass


app = Flask(__name__)
app.secret_key = _secret()
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict", MAX_CONTENT_LENGTH=64 * 1024,
                  PERMANENT_SESSION_LIFETIME=8 * 3600,          # SESSION_COOKIE_SECURE is set in start() when HTTPS is on
                  LOGIN_CODE=True)          # admins need the one-time code from the local mailbox (settings: admin_login_code)


def secure_enough():
    """Admin pages need HTTPS, or a request from this PC itself (it never crosses the network)."""
    return request.is_secure or request.remote_addr in LOOPBACK


def who():
    return f"web:{session.get('user', '?')}"


def source():
    return f"web {request.remote_addr}"


@app.after_request
def headers(resp):
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"          # no HSTS on purpose: the certificate is self-signed
    resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"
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
    """Ends a session when the user's password changed, or an admin was idle for ADMIN_IDLE seconds."""
    if "user" not in session:
        return None
    u = load_users().get(session["user"])
    if u is None or u.get("ver", 0) != session.get("ver", 0) or u.get("role") != session.get("role"):
        session.clear()
        return redirect("/login")
    if session.get("role") == "admin" and time.time() - session.get("last_action", 0) > ADMIN_IDLE:
        events.audit("SESSION_TIMEOUT", who(), source())
        session.clear()
        return redirect("/login?idle=1")
    if request.args.get("auto") != "1":                    # the 10-second auto refresh is not activity
        session["last_action"] = time.time()
    return None


def need(role):
    def deco(fn):
        @wraps(fn)
        def inner(*a, **kw):
            if not has_admin():
                return redirect("/setup")
            if session.get("role") is None:
                return redirect("/login")
            if role == "admin" and session.get("role") != "admin":
                return "Admin access only.", 403
            if role == "admin" and not secure_enough():
                return ("Admin pages need HTTPS. Use the desktop app, or turn on HTTPS in Settings "
                        "(Settings > Web page) and open the https:// address."), 403
            return fn(*a, **kw)
        return inner
    return deco


PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
{% if refresh %}<meta http-equiv="refresh" content="10;url={{ refresh_url }}">{% endif %}<title>Network Monitor</title><link rel="icon" href="/favicon.ico"><style>
""" + page_style.CSS + """</style></head><body><div class="wrap">
<h1 class="brand"><img src="/logo.png" alt="">Network Monitor</h1>
{% if user %}<nav><a href="/" class="{{ 'on' if tab=='home' }}">Devices</a>
{% if role=='admin' %}<a href="/admin/dashboard" class="{{ 'on' if tab=='dash' }}">Dashboard</a><a href="/admin/scans" class="{{ 'on' if tab=='scans' }}">Scan details</a><a href="/admin/incidents" class="{{ 'on' if tab=='inc' }}">Incidents</a>
<a href="/admin/devices" class="{{ 'on' if tab=='dev' }}">Edit devices</a><a href="/admin/users" class="{{ 'on' if tab=='users' }}">Passwords</a>{% endif %}
<span class="mu">{{ user }} ({{ role }})</span><form method="post" action="/logout"><input type="hidden" name="csrf" value="{{ token }}"><button>Log out</button></form></nav>{% endif %}
{{ body|safe }}</div></body></html>"""


def page(body_template, tab="", refresh=False, **ctx):
    body = render_template_string(body_template, token=csrf(), **ctx)
    args = request.args.to_dict()
    args["auto"] = "1"                                      # marks the automatic refresh (not user activity)
    return render_template_string(PAGE, body=body, tab=tab, refresh=refresh, user=session.get("user"),
                                  role=session.get("role"), token=csrf(), refresh_url=request.path + "?" + urlencode(args))


LABELS = {"reachable": "Reachable", "no_response": "No response", "not_checked": "Not yet checked"}


def snapshot():
    with shared.LOCK:
        devices = list(shared.STATE["devices"])
        snaps = dict(shared.STATE["snaps"])
        reports = list(shared.STATE["reports"])
        scans = {n: dict(e or {}) for n, e in shared.STATE["scans"].items()}
        busy = dict(shared.STATE["busy"])
    open_inc = {}
    for r in reports:
        if r["status"] == "Open":
            open_inc.setdefault(r["device_name"], r)
    rows = []
    for name, ip in devices:
        s = snaps.get(name, {})
        sc = scanflow.shown(scans.get(name))
        if busy.get(name):
            scan = f"Scanning ({busy[name]})"
        elif sc:
            scan = f"{sc['scan_type']}, {shared.age_text(sc['scan']['scanned_at'])}"
        else:
            scan = ""
        rows.append({"name": name, "ip": ip, "status": s.get("status", "not_checked"), "time": s.get("time", "never"),
                     "type": sc["device_type"] if sc else "", "risk": sc["risk"] if sc else "", "scan": scan,
                     "incident": open_inc.get(name)})
    return rows, reports, scans


def pending_moves():
    with shared.LOCK:
        return [dict(m, name=n) for n, m in sorted(shared.STATE["moves"].items())]


# ---------------------------------------------------------------- the program logo (no login needed)
_LOGO = {}


@app.route("/favicon.ico")
def favicon():
    """The icon on the browser tab: the same netmon.ico as the window and the .exe."""
    path = monitor.resource("netmon.ico")
    if not os.path.exists(path):
        return "", 404
    return send_file(path, mimetype="image/x-icon", max_age=86400)


@app.route("/logo.png")
def logo():
    """The logo next to the page title, drawn by the same code as the tray icon."""
    if "png" not in _LOGO:
        try:
            import tray
            buf = io.BytesIO()
            tray.make_icon(False, 96).save(buf, "PNG")
            _LOGO["png"] = buf.getvalue()
        except Exception:                       # no Pillow: the page works without the picture
            return "", 404
    return Response(_LOGO["png"], mimetype="image/png", headers={"Cache-Control": "max-age=86400"})


# ---------------------------------------------------------------- login
@app.route("/setup", methods=["GET", "POST"])
def setup():
    if has_admin():
        return redirect("/login")
    if request.remote_addr not in ("127.0.0.1", "::1"):
        return page("<p>The admin password has not been set yet. Open this page <b>on the monitoring PC itself</b> "
                    "({{ url }}) to set it, or type <b>python app.py --set-password admin</b> "
                    "in the program's folder.</p>", url=shared.web_url("localhost"))
    error = ""
    if request.method == "POST":
        pw, pw2 = request.form.get("pw", ""), request.form.get("pw2", "")
        if len(pw) < MIN_PASSWORD:
            error = f"Use at least {MIN_PASSWORD} characters."
        elif pw != pw2:
            error = "The two passwords do not match."
        else:
            save_user("admin", pw, "admin")
            events.audit("USER_ADDED", "web:setup", source(), target="admin", role="admin")
            return redirect("/login")
    return page("""<div class="card"><h2>Set the admin password</h2><p class="mu">First run. Choose a password for the user <b>admin</b>.</p>
<form method="post"><input type="hidden" name="csrf" value="{{ token }}"><label>Password</label><input type="password" name="pw" autofocus>
<label>Repeat password</label><input type="password" name="pw2"><p class="err">{{ error }}</p><button class="pri">Save</button></form></div>""", error=error)


@app.route("/login", methods=["GET", "POST"])
def login():
    if not has_admin():
        return redirect("/setup")
    error, ip = "", request.remote_addr
    if request.method == "POST":
        fails = FAILS.get(ip, [0, 0])
        if fails[1] > time.time():
            error = "Too many attempts. Try again in a few minutes."
        else:
            name, pw = request.form.get("user", "").strip(), request.form.get("pw", "")
            u = load_users().get(name)
            # a password typed into the user name box must never reach the log
            logged_name = name if u else "unknown user"
            if u and check_password_hash(u["hash"], pw):
                FAILS.pop(ip, None)
                if u["role"] == "admin" and not secure_enough():
                    events.audit("LOGIN_REFUSED", f"web:{name}", source(), result="refused",
                                 reason="admin sign-in over plain HTTP")
                    error = ("Admin sign-in needs HTTPS. Use the desktop app, or turn on HTTPS in Settings. "
                             "If you typed the admin password on this page, change it.")
                elif u["role"] == "admin" and app.config["LOGIN_CODE"]:
                    cid, problem = send_login_code(name, u, ip)
                    if cid:
                        session.clear()
                        session.update(code=cid, csrf=secrets.token_hex(16))
                        events.audit("LOGIN_CODE_SENT", f"web:{name}", source(), to="local mailbox")
                        return redirect("/login/code")
                    events.audit("LOGIN_REFUSED", f"web:{name}", source(), result="refused",
                                 reason=f"sign-in code not sent: {problem}")
                    error = (f"Admin sign-in needs a one-time code, but it could not be sent: {problem}. "
                             "Use the desktop app, or switch on the local mailbox (Settings > Local mailbox).")
                else:
                    return finish_login(name, u, "none")
            else:
                fails[0] += 1
                locked = fails[0] >= 5
                if locked:
                    fails = [0, time.time() + 300]
                FAILS[ip] = fails
                events.audit("LOGIN_LOCKED" if locked else "LOGIN_FAILED", f"web:{logged_name}", source(),
                             result="fail")
                error = "Wrong user name or password."
    return page("""<div class="card"><h2>Log in</h2><form method="post"><input type="hidden" name="csrf" value="{{ token }}">
<label>User name</label><input name="user" autofocus><label>Password</label><input type="password" name="pw">
<p class="err">{{ error }}</p><button class="pri">Log in</button></form>
{% if secure %}<p class="mu" style="font-size:12px">Encrypted connection (HTTPS). The first time, compare the certificate
fingerprint in your browser with the one in the app (Settings &gt; Web page).{% if code %} Admins then type a one-time code
that is sent to the local mailbox.{% endif %}</p>
{% else %}<p class="err" style="font-size:13px"><b>Viewer sign-in only.</b> This page is not encrypted, so admin sign-in
is turned off here. Admins: use the desktop app or the https:// address.</p>{% endif %}</div>""",
                error=error or LOGIN_NOTES.get(request.args.get("idle") and "idle" or request.args.get("code"), ""),
                secure=secure_enough(), code=app.config["LOGIN_CODE"])


LOGIN_NOTES = {"idle": "You were signed out after 15 minutes without activity.",
               "expired": "The sign-in code expired or was replaced. Sign in again to get a new one.",
               "locked": "Too many wrong codes. Try again in a few minutes.",
               "changed": "The password changed while you were signing in. Sign in again."}


def finish_login(name, u, second_factor):
    """The user is who they say: start the session (a new one, so nothing from before carries over)."""
    session.clear()
    session.permanent = True
    session.update(user=name, role=u["role"], ver=u.get("ver", 0), last_action=time.time(), csrf=secrets.token_hex(16))
    if u["role"] == "admin":
        log_admin("logged in")
    events.audit("LOGIN_SUCCESS", f"web:{name}", source(), role=u["role"], https=bool(request.is_secure),
                 second_factor=second_factor)
    return redirect("/")


# ---------------------------------------------------------------- the one-time sign-in code for admins
CODE_SECONDS = 5 * 60          # a code works this long, once
CODE_GAP = 30                  # at most one new code per user every 30 seconds (nobody can flood the mailbox)
CODE_TRIES = 5                 # wrong codes for one code before it is thrown away
CODES = {}                     # challenge id -> {user, ver, hash, ip, expires, tries}: only a hash of the code
LAST_SENT = {}                 # user -> time of the newest code
_codes_lock = threading.Lock()


def _code_hash(code):
    return hmac.new(app.secret_key, code.encode(), hashlib.sha256).hexdigest()


def send_login_code(name, u, ip):
    """Makes a new 6-digit code for this admin, valid for this address only, and sends it to the local mailbox.
    Every older code of this user stops working. Returns (challenge id, None) or (None, problem as text)."""
    if not local_mail.running():
        return None, local_mail.STATE["error"] or "the local mailbox is not running"
    now = time.time()
    with _codes_lock:
        if now - LAST_SENT.get(name, 0) < CODE_GAP:
            return None, f"a code was sent less than {CODE_GAP} seconds ago, wait a moment"
        for old in [k for k, c in CODES.items() if c["user"] == name or c["expires"] < now]:
            CODES.pop(old)
        code = f"{secrets.randbelow(10 ** 6):06d}"
        cid = secrets.token_urlsafe(16)
        CODES[cid] = {"user": name, "ver": u.get("ver", 0), "hash": _code_hash(code), "ip": ip,
                      "expires": now + CODE_SECONDS, "tries": 0}
        LAST_SENT[name] = now
    problem = local_mail.deliver(
        "[Network Monitor] Sign-in code for the web page",
        f"Sign-in code: {code}\n\n"
        f"Someone typed the right password for \"{name}\" on the Network Monitor web page, from {ip}, at {monitor.now()}.\n"
        f"The code works once, for {CODE_SECONDS // 60} minutes, and only in that browser.\n\n"
        f"If this was not you, someone knows the {name} password: change it now (web page > Passwords, or "
        f"python app.py --set-password {name}).\n")
    if problem:
        with _codes_lock:
            CODES.pop(cid, None)
        return None, problem
    return cid, None


def _where_to_read():
    """Where the admin finds the code: the desktop app, and the mailbox page on the same address."""
    host = request.host
    host = host[:host.index("]") + 1] if host.startswith("[") else host.split(":")[0]
    try:
        import mail_web
        port = mail_web.STATE["port"]
    except Exception:
        port = None
    where = "the Mailbox window of the desktop app"
    return where + (f", or the mailbox page https://{host}:{port} (mailbox password)" if port else "")


@app.route("/login/code", methods=["GET", "POST"])
def login_code():
    cid, ip, error = session.get("code"), request.remote_addr, ""
    with _codes_lock:
        c = CODES.get(cid) if cid else None
    if c is None:
        session.pop("code", None)
        return redirect("/login?code=expired" if cid else "/login")
    if c["ip"] != ip or c["expires"] < time.time() or not secure_enough():
        with _codes_lock:
            CODES.pop(cid, None)
        session.pop("code", None)
        events.audit("LOGIN_CODE_EXPIRED", f"web:{c['user']}", source(), result="fail")
        return redirect("/login?code=expired")
    if request.method == "POST":
        fails = FAILS.get(ip, [0, 0])
        if fails[1] > time.time():
            error = "Too many attempts. Try again in a few minutes."
        else:
            typed = "".join(request.form.get("code", "").split())
            if hmac.compare_digest(_code_hash(typed), c["hash"]):
                with _codes_lock:
                    CODES.pop(cid, None)
                FAILS.pop(ip, None)
                u = load_users().get(c["user"])
                if u is None or u.get("ver", 0) != c["ver"] or u.get("role") != "admin":
                    session.pop("code", None)
                    return redirect("/login?code=changed")
                return finish_login(c["user"], u, "one-time code from the local mailbox")
            with _codes_lock:
                c["tries"] += 1
                fails[0] += 1                              # wrong codes count with wrong passwords (one lockout)
                locked = fails[0] >= 5 or c["tries"] >= CODE_TRIES
                if locked:
                    fails = [0, time.time() + 300]
                    CODES.pop(cid, None)
                FAILS[ip] = fails
            events.audit("LOGIN_CODE_LOCKED" if locked else "LOGIN_CODE_FAILED", f"web:{c['user']}", source(),
                         result="fail")
            if locked:
                session.pop("code", None)
                return redirect("/login?code=locked")
            error = "Wrong code."
    return page("""<div class="card"><h2>Enter the sign-in code</h2><p class="mu">The password was right. A 6-digit code was
sent to the local mailbox: read it in {{ where }}. It works once, for {{ minutes }} minutes.</p>
<form method="post"><input type="hidden" name="csrf" value="{{ token }}"><label>Sign-in code</label>
<input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="8" autofocus>
<p class="err">{{ error }}</p><button class="pri">Sign in</button></form>
<form method="post" action="/login/cancel" style="margin-top:10px"><input type="hidden" name="csrf" value="{{ token }}">
<button>Cancel</button></form></div>""", error=error, where=_where_to_read(), minutes=CODE_SECONDS // 60)


@app.route("/login/cancel", methods=["POST"])
def login_cancel():
    cid = session.pop("code", None)
    with _codes_lock:
        CODES.pop(cid, None)
    return redirect("/login")


@app.route("/logout", methods=["POST"])
def logout():
    if session.get("user"):
        events.audit("LOGOUT", who(), source())
    session.clear()
    return redirect("/login")


# ---------------------------------------------------------------- pages
@app.route("/")
@need("viewer")
def home():
    rows, _, _ = snapshot()
    counts = {k: sum(1 for r in rows if r["status"] == k) for k in LABELS}
    moves = pending_moves() if session.get("role") == "admin" else []
    return page("""{% for m in moves %}<div class="card wide"><b>{{ m.name }}</b> stopped answering at {{ m.old_ip }}, but the same
network card (MAC {{ m.mac }}) now answers at <b>{{ m.new_ip }}</b>. Use the new address? Only say yes if you expected this:
a MAC address can be copied.<form method="post" action="/admin/move" style="margin-top:10px">
<input type="hidden" name="csrf" value="{{ token }}"><input type="hidden" name="name" value="{{ m.name }}">
<input type="hidden" name="new_ip" value="{{ m.new_ip }}"><button class="pri" name="answer" value="yes">Use new address</button>
<button name="answer" value="no">Keep old address</button></form></div>{% endfor %}
<div class="chips"><span class="chip">{{ c.reachable }} reachable</span><span class="chip">{{ c.no_response }} no response</span>
<span class="chip">{{ c.not_checked }} not yet checked</span></div><div class="tbl"><table><tr><th>Device</th>
{% if role=='admin' %}<th>IP address</th>{% endif %}<th>Status</th><th>Last check</th>{% if role=='admin' %}<th>Type</th><th>Scan risk</th><th>Last scan</th><th>Open incident</th>{% endif %}</tr>
{% for r in rows %}<tr><td>{% if role=='admin' %}<a class="dev" href="/admin/device/{{ r.name|urlencode }}"><b>{{ r.name }}</b></a>{% else %}<b>{{ r.name }}</b>{% endif %}</td>{% if role=='admin' %}<td>{{ r.ip }}</td>{% endif %}
<td><span class="pill {{ r.status }}">{{ labels[r.status] }}</span></td><td>{{ r.time }}</td>
{% if role=='admin' %}<td>{{ r.type or '-' }}</td><td class="{{ r.risk }}">{{ r.risk or '-' }}</td><td>{{ r.scan or '-' }}</td>
<td>{{ ('Since ' ~ r.incident.detected_at) if r.incident else '-' }}</td>{% endif %}</tr>
{% else %}<tr><td colspan="8" class="mu">No devices yet.</td></tr>{% endfor %}</table></div>""",
                tab="home", refresh=True, rows=rows, c=counts, labels=LABELS, role=session["role"], moves=moves)


@app.route("/admin/move", methods=["POST"])
@need("admin")
def move():
    name, new_ip, yes = request.form.get("name", ""), request.form.get("new_ip", ""), request.form.get("answer") == "yes"
    with shared.LOCK:
        pending = shared.STATE["moves"].get(name)
    if pending and pending["new_ip"] == new_ip:
        shared.WEB_COMMANDS.put(("move", name, new_ip, yes, session.get("user", "?")))
        log_admin(f"{'confirmed' if yes else 'refused'} that {name} moved from {pending['old_ip']} to {new_ip}")
    return redirect("/")


@app.route("/admin/devices", methods=["GET", "POST"])
@need("admin")
def devices():
    rows, _, _ = snapshot()
    text, msg, err = "\n".join(f"{r['name']},{r['ip']}" for r in rows), "", ""
    if request.method == "POST":
        text = request.form.get("devices", "")
        pairs = []
        for line in text.splitlines():
            if line.strip():
                parts = [p.strip() for p in line.split(",")]
                pairs.append((parts[0], parts[1] if len(parts) > 1 else ""))
        clean, err = shared.validate_devices(pairs)
        if clean:
            shared.WEB_COMMANDS.put(("devices", clean, session.get("user", "?")))
            log_admin(f"saved {len(clean)} devices")
            msg = f"Saved {len(clean)} devices. The monitor applies them within a second."
    return page("""<h2>Edit devices</h2><p class="mu">One device per line: <b>name,ip</b>. Up to {{ max }} devices.</p>
<form method="post"><input type="hidden" name="csrf" value="{{ token }}"><textarea name="devices">{{ text }}</textarea>
<p class="err">{{ err }}</p><p class="okmsg">{{ msg }}</p><button class="pri">Save devices</button></form>""",
                tab="dev", text=text, err=err, msg=msg, max=shared.MAX_DEVICES)


DASH_MACROS = """{% macro chart(d, title) %}<div class="panel"><h3>{{ title }}</h3><div class="plot">{% for c in d.chart %}<div class="col" title="{{ c.full }}: {{ c.count }}">\
{% if c.count %}<span class="num">{{ c.count }}</span>{% endif %}<div class="bar" style="height:{{ c.pct * 0.85 }}%"></div></div>{% endfor %}</div>
<div class="axis">{% for c in d.chart %}<span>{{ c.label }}</span>{% endfor %}</div></div>{% endmacro %}
{% macro counts(title, items, link=False, sev=False) %}<div class="panel"><h3>{{ title }}</h3>{% for k, v in items %}<div class="kv">\
<span>{% if link %}<a href="/admin/device/{{ k|urlencode }}">{{ k }}</a>{% elif sev %}<span class="{{ k }}">{{ k }}</span>{% else %}{{ k }}{% endif %}</span><b>{{ v }}</b></div>\
{% else %}<span class="mu">None</span>{% endfor %}</div>{% endmacro %}
{% macro table(rows, show_device) %}<div class="tbl"><table><tr>{% if show_device %}<th>Device</th>{% endif %}<th>Type</th><th>Severity</th><th>Status</th><th>Started</th><th>Recovered</th><th>Details</th></tr>
{% for r in rows[:200] %}<tr>{% if show_device %}<td><a class="dev" href="/admin/device/{{ r.device_name|urlencode }}">{{ r.device_name }}</a></td>{% endif %}<td>{{ r.incident_type }}</td>\
<td class="{{ r.severity }}">{{ r.severity }}</td><td class="{{ 'High' if r.status=='Open' else '' }}">{{ r.status }}</td><td>{{ r.detected_at }}</td>\
<td>{{ r.resolved_at or 'Still open' }}</td><td>{{ r.details }}</td></tr>{% else %}<tr><td colspan="7" class="mu">No incidents in this period.</td></tr>{% endfor %}</table></div>{% endmacro %}"""


@app.route("/admin/dashboard")
@need("admin")
def dashboard_week():
    _, reports, _ = snapshot()
    d = dashboard.build(reports, 7)
    return page(DASH_MACROS + """<h2>Incidents in the last 7 days</h2><p class="mu">{{ d.window }}: today and the 6 days before. Compared with the 7 days before that.</p>
<div class="chips"><span class="chip"><b>{{ d.total }}</b> incidents</span><span class="chip">{{ d.compare }}</span><span class="chip"><b>{{ d.open }}</b> open now</span>
<span class="chip">{{ d.resolved }} resolved this week</span><span class="chip">average recovery: {{ d.average }}</span></div>
{{ chart(d, 'Incidents per day') }}
<div class="grid">{{ counts('By type', d.by_type) }}{{ counts('By severity', d.by_severity, sev=True) }}{{ counts('By device', d.by_device, link=True) }}</div>
<h2>Incidents this week</h2>{{ table(d.rows, True) }}""", tab="dash", refresh=True, d=d)


@app.route("/admin/device/<name>")
@need("admin")
def device_dashboard(name):
    rows, reports, scans_ = snapshot()
    row = next((r for r in rows if r["name"] == name), None)
    if row is None:
        return page("<h2>Device not found</h2><p class=\"mu\">There is no device with this name. <a class=\"dev\" href=\"/\">Back to Devices</a></p>", tab="home"), 404
    days = 30 if request.args.get("days") == "30" else 7
    d = dashboard.build(reports, days, device=name)
    return page(DASH_MACROS + """<h2>{{ r.name }} <span class="mu">{{ r.ip }}</span> <span class="pill {{ r.status }}">{{ labels[r.status] }}</span></h2>
<p class="mu">Last check: {{ r.time }}{% if r.type %} &middot; Type: {{ r.type }}{% endif %}{% if r.scan %} &middot; Last scan: {{ r.scan }}{% endif %}
{% if r.risk %} &middot; Scan risk: <span class="{{ r.risk }}">{{ r.risk }}</span>{% endif %}</p>
<p><b>Last {{ d.days }} days</b> <span class="seg"><a href="?days=7" class="{{ 'on' if d.days==7 }}">7 days</a><a href="?days=30" class="{{ 'on' if d.days==30 }}">30 days</a></span></p>
<p class="mu">{{ d.window }}. Compared with the {{ d.days }} days before that.</p>
<div class="chips"><span class="chip"><b>{{ d.total }}</b> incidents</span><span class="chip">{{ d.compare }}</span><span class="chip"><b>{{ d.open }}</b> open now</span>
<span class="chip">{{ d.resolved }} resolved</span><span class="chip">average recovery: {{ d.average }}</span>
<span class="chip">ping available {{ d.downtime.available }}% (no answer for {{ d.downtime.text }})</span></div>
{{ chart(d, 'Incidents per day') }}
<div class="grid">{{ counts('By type', d.by_type) }}{{ counts('By severity', d.by_severity, sev=True) }}</div>
<h2>Incidents of {{ r.name }}</h2>{{ table(d.rows, False) }}
<p><a class="btn" href="/admin/dashboard">All devices dashboard</a></p>""", tab="home", refresh=True, d=d, r=row, labels=LABELS)


@app.route("/admin/incidents")
@need("admin")
def incidents():
    _, reports, _ = snapshot()
    return page("""<h2>Incidents ({{ rows|length }})</h2><p><a class="btn" href="/admin/incidents.csv">Export CSV</a></p><div class="tbl"><table>
<tr><th>Incident</th><th>Device</th><th>IP</th><th>Problem</th><th>Status</th><th>Started</th><th>Recovered</th><th>Found by</th><th>Details</th></tr>
{% for r in rows %}<tr><td>{{ r.incident_id }}</td><td>{{ r.device_name }}</td><td>{{ r.ip_address }}</td><td>{{ r.incident_type }}</td>
<td class="{{ 'High' if r.status=='Open' else '' }}">{{ r.status }}</td><td>{{ r.detected_at }}</td><td>{{ r.resolved_at or 'Still open' }}</td>
<td>{{ r.found_by or '-' }}</td><td>{{ r.details }}</td></tr>
{% else %}<tr><td colspan="9" class="mu">No incidents yet.</td></tr>{% endfor %}</table></div>
<p class="mu" style="font-size:12px">Resolved incidents older than {{ days }} days move to the archive. Export CSV includes them.</p>""",
                tab="inc", rows=list(reversed(reports)), days=monitor.ARCHIVE_AFTER_DAYS)


@app.route("/admin/incidents.csv")
@need("admin")
def incidents_csv():
    reports = monitor.get_all_incidents()          # archived and current
    out = io.StringIO()
    w = csv.DictWriter(out, fieldnames=monitor.FIELDS)
    w.writeheader()
    for r in reports:
        w.writerow({k: csv_safe.csv_safe(v) for k, v in r.items() if k in monitor.FIELDS})   # stops spreadsheet formulas
    log_admin("exported incidents CSV")
    events.audit("EXPORT_CSV", who(), source(), rows=len(reports))
    return Response("\ufeff" + out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename=incident_history_{datetime.now():%Y%m%d_%H%M%S}.csv"})


SCAN_MACRO = """{% macro result(s, top) %}<span style="float:right" class="{{ s.risk }}">{{ s.risk }}</span>
<p>{{ s.summary }}</p>{% if s.scan.note %}<p class="mu">{{ s.scan.note }}</p>{% endif %}
{% for f in s.findings[:top] %}<p><span class="{{ f.risk }}">{{ f.risk }}</span> &nbsp;<b>Port {{ f.port }}: {{ f.title }}</b><br>
<span class="mu">{{ f.meaning }} {{ f.action }}</span></p>{% endfor %}
{% if s.findings|length > top %}<details><summary>Show all {{ s.findings|length }} findings</summary>
{% for f in s.findings[top:] %}<p><span class="{{ f.risk }}">{{ f.risk }}</span> &nbsp;<b>Port {{ f.port }}: {{ f.title }}</b><br>
<span class="mu">{{ f.meaning }} {{ f.action }}</span></p>{% endfor %}</details>{% endif %}
<p class="mu" style="font-size:12px">{{ s.scan_type }} scan finished {{ s.scan.scanned_at }} ({{ age(s.scan.scanned_at) }})</p>{% endmacro %}"""


@app.route("/admin/scans")
@need("admin")
def scans():
    rows, _, sc = snapshot()
    shown, other = {}, {}
    for r in rows:
        entry = sc.get(r["name"]) or {}
        s = scanflow.shown(entry)
        shown[r["name"]] = s
        other[r["name"]] = entry.get("Deep" if s and s["scan_type"] == "Quick" else "Quick") if s else None
    return page(SCAN_MACRO + """<h2>Scan details</h2><p class="mu">Quick scans run every 30 minutes. Deep scans are started
from the desktop app. Risks come from {{ covered }} known risky services and ports covered.</p>
{% for r in rows %}{% set s = shown[r.name] %}<div class="card wide"><b>{{ r.name }}</b> <span class="mu">{{ r.ip }}</span>
{% if r.scan.startswith('Scanning') %} <span class="mu">({{ r.scan }})</span>{% endif %}
{% if not s %}<p class="mu">Not scanned yet.</p>{% else %}{{ result(s, 8) }}
{% if other[r.name] %}<details><summary>Show the older {{ other[r.name].scan_type|lower }} scan ({{ age(other[r.name].scan.scanned_at) }})</summary>
{{ result(other[r.name], 8) }}</details>{% endif %}{% endif %}</div>{% endfor %}""",
                tab="scans", rows=rows, shown=shown, other=other, age=shared.age_text, covered=rules.count())


@app.route("/admin/users", methods=["GET", "POST"])
@need("admin")
def users():
    msg = err = ""
    if request.method == "POST":
        who, pw = request.form.get("who", ""), request.form.get("pw", "")
        if who not in ("admin", "viewer"):
            err = "Choose admin or viewer."
        elif len(pw) < MIN_PASSWORD:
            err = f"Use at least {MIN_PASSWORD} characters."
        else:
            save_user(who, pw, who)
            log_admin(f"changed the {who} password")
            events.audit("PASSWORD_CHANGED", f"web:{session.get('user', '?')}", source(), target=who)
            msg = f"The {who} password was saved."
    return page("""<div class="card"><h2>Passwords</h2><p class="mu">The <b>viewer</b> user can only see whether devices are up or down.</p>
<form method="post"><input type="hidden" name="csrf" value="{{ token }}"><label>User</label>
<select name="who"><option>viewer</option><option>admin</option></select><label>New password</label><input type="password" name="pw">
<p class="err">{{ err }}</p><p class="okmsg">{{ msg }}</p><button class="pri">Save password</button></form></div>""", tab="users", msg=msg, err=err)


# ---------------------------------------------------------------- start
def certificate_fingerprint():
    """SHA-256 fingerprint of the HTTPS certificate, shown in Settings ("" before it exists)."""
    try:
        return tls_cert.fingerprint(CERT_FILE)
    except (OSError, ValueError):
        return ""


def new_certificate():
    tls_cert.new_certificate(CERT_FILE, CERT_KEY_FILE)
    return certificate_fingerprint()


def start(cfg=None):
    """Starts the web page on ONE port (security task NM-SEC-01). If the port is busy the page stays off and
    shared.WEB says why; no other port is tried. HTTPS when cfg["web_https"] is on (NM-SEC-02)."""
    cfg = cfg or settings.load()
    port, https = cfg["web_port"], cfg["web_https"]
    host = "127.0.0.1" if cfg["web_bind"] == "local" else "0.0.0.0"
    server, problem = https_server.make(app, host, port, https, CERT_FILE, CERT_KEY_FILE, "NetworkMonitor")
    if problem and problem[0] == "cheroot":
        shared.WEB["error"] = "The web page needs 'cheroot'. Run build.bat again."
        return
    if problem and problem[0] == "https":
        shared.WEB["error"] = (f"The web page could not start with HTTPS ({problem[1]}). Use 'Make new certificate' in "
                               "Settings, or run build.bat again.")
        return
    app.config["SESSION_COOKIE_SECURE"] = https          # the cookie is then only sent over HTTPS
    app.config["LOGIN_CODE"] = cfg.get("admin_login_code", True)
    if problem:
        shared.WEB.update(busy=True, error=f"Web page is OFF: port {port} is used by another program. "
                                           "Close that program or change the port in Settings, then restart.")
        return
    shared.WEB.update(port=port, scheme="https" if https else "http", first_run=not has_admin(), server=server)
    https_server.serve(server, "web")
