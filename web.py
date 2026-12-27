"""The web page (Flask + cheroot): only the pages. One fixed port (1717 by default).

Everything it shows or changes goes through ask() to the engine (engine_api.py), which checks the user again for every request.
This file knows no password, opens no data file and must not import any part of the engine: as a Windows service it runs in its own
process, with an account that may not even read them (web_service.py).

HTTPS with a self-signed certificate (tls_cert.py). Admin pages and admin sign-in need HTTPS, except on this PC itself.
Two roles: viewer (device up or down) and admin."""
import hmac, os, secrets, sys
from datetime import datetime
from functools import wraps
from urllib.parse import urlencode, urlsplit

from flask import Flask, Response, g, redirect, render_template_string, request, send_file, session

import dashboard, data_dir, https_server, page_style, shared, tls_cert

CERT_FILE = os.path.join(data_dir.WEB_DIR, "web_cert.pem")       # self-signed HTTPS certificate (made on first start)
CERT_KEY_FILE = os.path.join(data_dir.WEB_DIR, "web_key.pem")    # its private key: never share or upload it
LOOPBACK = ("127.0.0.1", "::1")
ASSETS = ("web_css", "logo", "favicon")

app = Flask(__name__)
app.secret_key = secrets.token_bytes(32)                         # new at every start: then everybody signs in again
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict", MAX_CONTENT_LENGTH=2 * 1024 * 1024,
                  PERMANENT_SESSION_LIFETIME=8 * 3600)          # SESSION_COOKIE_SECURE is set in start() when HTTPS is on


# ---------------------------------------------------------------- the engine
_engine = None


def connect(engine):
    """engine(request) -> answer. engine_api.local in the same process, or pipe.ask in the web page service."""
    global _engine
    _engine = engine


class Problem(Exception):
    """The engine said no, with a text for the user."""


class Refused(Exception):
    """The engine wants the user to sign in, or to be an admin."""


def ask(what, **args):
    answer = _engine({"do": what, "args": args, "token": session.get("token", ""), "ip": request.remote_addr,
                      "secure": request.is_secure, "auto": request.args.get("auto") == "1"})
    if "refused" in answer:
        raise Refused(answer["refused"])
    if "error" in answer:
        raise Problem(answer["error"])
    return answer["ok"]


@app.errorhandler(Refused)
def refused(e):
    why = str(e)
    if why == "setup":
        return redirect("/setup")
    if why == "admin":
        return "Admin access only.", 403
    if why == "https":
        return ("Admin pages need HTTPS. Open the https:// address, or use the web page on the monitoring PC itself "
                "(there you can turn HTTPS on in Settings)."), 403
    if session.pop("token", None):                       # without a token, a sign-in that waits for its code goes on
        session.clear()
    return redirect("/login?idle=1" if why == "idle" else "/login")


@app.errorhandler(Problem)
def problem(e):
    if "user" not in g:                                  # not even the first question worked: no page without knowing the user
        return str(e), 503
    return page("""<h2>That did not work</h2><p style="white-space:pre-line">{{ text }}</p>
<p><a class="btn" href="{{ back }}">Back</a></p>""", text=str(e), back=_page_before()), 409


def _page_before():
    """The page that sent the form, when it is one of ours."""
    before = urlsplit(request.referrer or "")
    return before.path if before.netloc == request.host and before.path.startswith("/") and not before.path.startswith("//") else "/"


@app.errorhandler(OSError)
def engine_off(e):
    return ("The web page works, but the monitoring engine does not answer. It may still be starting: wait a minute and reload. "
            "If this stays, look at the service \"Network Monitor\" in services.msc on the monitoring PC."), 503


def secure_enough():
    """Admin pages need HTTPS, or a request from this PC itself (it never crosses the network). The engine checks it too."""
    return request.is_secure or request.remote_addr in LOOPBACK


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
def who_is_it():
    """g.user = {"user", "role", "has_admin"}, from the engine."""
    if request.endpoint in ASSETS:
        return None  # static assets must not extend an authenticated session
    g.user = ask("hello")
    if session.get("token") and not g.user["user"]:          # ended by the engine: too old, or the password changed
        session.clear()
        return redirect("/login")
    return None


def need(role):
    """The friendly part of the check: the right page instead of an error. The engine decides (engine_api.allow)."""
    def deco(fn):
        @wraps(fn)
        def inner(*a, **kw):
            if not g.user["has_admin"]:
                raise Refused("setup")
            if g.user["role"] is None:
                raise Refused("login")
            if role == "admin" and g.user["role"] != "admin":
                raise Refused("admin")
            if role == "admin" and not secure_enough():
                raise Refused("https")
            return fn(*a, **kw)
        return inner
    return deco


def web_asset(name):
    return os.path.join(getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__))), "web_assets", name)


def read_asset(name):
    with open(web_asset(name), encoding="utf-8") as f:
        return f.read()


@app.route("/web.css")
def web_css():
    return Response(page_style.CSS + "\n" + read_asset("style.css"), mimetype="text/css")


def page(body_template, tab="", refresh=False, **ctx):
    body = render_template_string(body_template, token=csrf(), **ctx)
    args = request.args.to_dict()
    args["auto"] = "1"                                      # marks the automatic refresh (not user activity)
    return render_template_string(read_asset("layout.html"), body=body, note=session.pop("note", ""), tab=tab, refresh=refresh, user=g.user["user"],
                                  role=g.user["role"], token=csrf(), refresh_url=request.path + "?" + urlencode(args))


LABELS = {"reachable": "Reachable", "no_response": "No response", "not_checked": "Not yet checked"}


# ---------------------------------------------------------------- the program logo (no login needed)
_LOGO = {}


@app.route("/favicon.ico")
def favicon():
    """The web-specific branded icon."""
    return send_file(web_asset("favicon.ico"), mimetype="image/x-icon", max_age=0)


@app.route("/logo.png")
def logo():
    return send_file(web_asset("logo.png"), mimetype="image/png", max_age=0)


# ---------------------------------------------------------------- login
@app.route("/setup", methods=["GET", "POST"])
def setup():
    if g.user["has_admin"]:
        return redirect("/login")
    if request.remote_addr not in LOOPBACK:
        return page("<p>The admin password has not been set yet. Open this page <b>on the monitoring PC itself</b> "
                    "({{ url }}) to set it, or type <b>python app.py --set-password admin</b> "
                    "in the program's folder.</p>", url=shared.web_url("localhost"))
    error = ""
    if request.method == "POST":
        pw = request.form.get("pw", "")
        try:
            if pw != request.form.get("pw2", ""):
                raise Problem("The two passwords do not match.")
            ask("setup", pw=pw)
            return redirect("/login")
        except Problem as e:
            error = str(e)
    return page("""<div class="card"><h2>Set the admin password</h2><p class="mu">First run. Choose a password for the user <b>admin</b>.</p>
<form method="post"><input type="hidden" name="csrf" value="{{ token }}"><label>Password</label><input type="password" name="pw" autofocus>
<label>Repeat password</label><input type="password" name="pw2"><p class="err">{{ error }}</p><button class="pri">Save</button></form></div>""", error=error)


def signed_in(token):
    """A new session, so nothing from before carries over."""
    session.clear()
    session.permanent = True
    session.update(token=token, csrf=secrets.token_hex(16))
    return redirect("/")


@app.route("/login", methods=["GET", "POST"])
def login():
    if not g.user["has_admin"]:
        return redirect("/setup")
    error = ""
    if request.method == "POST":
        try:
            answer = ask("login", user=request.form.get("user", "").strip(), pw=request.form.get("pw", ""))
            if "token" in answer:
                return signed_in(answer["token"])
            session.clear()
            session.update(step=answer, csrf=secrets.token_hex(16))
            return redirect("/login/connect" if answer["kind"] == "connect" else "/login/code")
        except Problem as e:
            error = str(e)
    return page("""<div class="card"><h2>Log in</h2><form method="post"><input type="hidden" name="csrf" value="{{ token }}">
<label>User name</label><input name="user" autofocus><label>Password</label><input type="password" name="pw">
<p class="err">{{ error }}</p><button class="pri">Log in</button></form>
{% if secure %}<p class="mu" style="font-size:12px">{% if https %}Encrypted connection (HTTPS). The first time, compare the certificate
fingerprint in your browser with the one in the Network Monitor window on the monitoring PC.{% else %}You are on the monitoring PC itself, so nothing
crosses the network.{% endif %} Admins then type a code from their authenticator app.</p>
{% else %}<p class="err" style="font-size:13px"><b>Viewer sign-in only.</b> This page is not encrypted, so admin sign-in
is turned off here. Admins: use the https:// address, or the monitoring PC itself.</p>{% endif %}</div>""",
                error=error or LOGIN_NOTES.get(request.args.get("idle") and "idle" or request.args.get("code"), ""),
                secure=secure_enough(), https=request.is_secure)


LOGIN_NOTES = {"idle": "You were signed out after 15 minutes without activity.",
               "expired": "That took too long. Sign in again.",
               "locked": "Too many wrong codes. Try again in a few minutes.",
               "changed": "The password changed while you were signing in. Sign in again."}


def _second_step(kind):
    """Sends the typed code to the engine. Returns (a page to show or None, error text)."""
    step = session.get("step")
    if not step or step["kind"] != kind:
        return redirect("/login"), ""
    if request.method != "POST":
        return None, ""
    try:
        answer = ask("login_code_step", sid=step["step"], code=request.form.get("code", ""))
    except Problem as e:
        return None, str(e)
    if "token" in answer:
        done = signed_in(answer["token"])
        return (recovery_page(answer["recovery"]) if "recovery" in answer else done), ""
    if "over" in answer:
        session.pop("step")
        return redirect("/login?code=" + answer["over"]), ""
    return None, answer["again"]


CODE_FORM = """<form method="post"><input type="hidden" name="csrf" value="{{ token }}"><label for="code">Code</label>
<input id="code" name="code" autocomplete="one-time-code" maxlength="20" autofocus>
<p class="err">{{ error }}</p><button class="pri">Sign in</button></form>
<form method="post" action="/login/cancel" style="margin-top:10px"><input type="hidden" name="csrf" value="{{ token }}"><button>Cancel</button></form></div>"""


@app.route("/login/code", methods=["GET", "POST"])
def login_code():
    answer, error = _second_step("code")
    return answer or page("""<div class="card"><h2>Enter the code</h2><p class="mu">Open the authenticator app on your phone and type the
6 digits for <b>Network Monitor</b>. Phone lost? Type one of your recovery codes.</p>""" + CODE_FORM, error=error)


@app.route("/login/connect", methods=["GET", "POST"])
def login_connect():
    answer, error = _second_step("connect")
    if answer:
        return answer
    key = ask("key_to_connect", sid=session["step"]["step"])
    if not key:
        return redirect("/login?code=expired")
    return page("""<div class="card"><h2>Connect your authenticator app</h2><p class="mu">From now on, admins need their password and a code
from an app on their phone, for example Google Authenticator, Microsoft Authenticator or Aegis.</p>
<ol><li>In the app choose <b>Add account</b>, then <b>Enter a setup key</b>.</li><li>Account name: <b>Network Monitor</b></li>
<li>Key: <b class="key">{{ groups }}</b></li><li>Type of key: <b>Time based</b></li></ol>
<p class="mu">Then type the 6 digits that the app shows. Do not send this key to anybody.</p>""" + CODE_FORM,
                error=error, groups=" ".join(key["key"][i:i + 4] for i in range(0, len(key["key"]), 4)))


def recovery_page(codes):
    """Shown once: the engine keeps only hashes of these codes."""
    return page("""<div class="card"><h2>Save your recovery codes</h2><p>Each code works once, in place of the app, when your phone is lost.
<b>They are shown only now.</b> Print them or put them in your password manager, not on the phone.</p>
<pre class="key">{{ codes|join('\n') }}</pre><a class="btn primary" href="/">I saved them</a></div>""", codes=codes)


@app.route("/login/cancel", methods=["POST"])
def login_cancel():
    step = session.pop("step", None)
    if step:
        ask("login_cancel", sid=step["step"])
    return redirect("/login")


@app.route("/logout", methods=["POST"])
def logout():
    ask("logout")
    session.clear()
    return redirect("/")


# ---------------------------------------------------------------- pages
@app.route("/")
def landing():
    if not g.user["user"]:
        return page(read_asset("landing.html"), tab="landing")
    return home()


@app.route("/features")
def features():
    return page(read_asset("features.html"), tab="features")


@app.route("/about")
def about():
    return page(read_asset("about.html"), tab="about")


@app.route("/devices")
@need("viewer")
def home():
    seen = ask("overview")
    rows, moves = seen["rows"], seen["moves"]
    admin = g.user["role"] == "admin" and secure_enough()
    now = ask("status") if admin else None
    counts = {k: sum(1 for r in rows if r["status"] == k) for k in LABELS}
    return page("""{% for m in moves %}<div class="card wide"><b>{{ m.name }}</b> stopped answering at {{ m.old_ip }}, but the same
network card (MAC {{ m.mac }}) now answers at <b>{{ m.new_ip }}</b>. Use the new address? Only say yes if you expected this:
a MAC address can be copied.<form method="post" action="/admin/move" style="margin-top:10px">
<input type="hidden" name="csrf" value="{{ token }}"><input type="hidden" name="name" value="{{ m.name }}">
<input type="hidden" name="new_ip" value="{{ m.new_ip }}"><button class="pri" name="answer" value="yes">Use new address</button>
<button name="answer" value="no">Keep old address</button></form></div>{% endfor %}
{% if now and not now.consent %}<div class="card wide"><h3>Scanning is off</h3><p style="white-space:pre-line">{{ now.consent_text }}</p>
<form method="post" action="/admin/allow-scans"><input type="hidden" name="csrf" value="{{ token }}">
<label class="row"><input type="checkbox" class="tick" name="agree" value="yes"> I own these devices or have written permission to test them.</label>
<button class="pri">Allow scanning</button></form></div>{% endif %}
{% if now and not now.nmap %}<p class="err">nmap was not found on the monitoring PC, so nothing can be scanned. Get it from nmap.org.</p>{% endif %}
{% if now and now.log_ok == false %}<p class="err">The tamper-evident log has a problem. <a href="/admin/log">Look at it</a>.</p>{% endif %}
{% for m in (now.messages if now else []) %}<p class="{{ 'err' if m.error else 'mu' }}">{{ m.text }}</p>{% endfor %}
<h2>Network devices</h2>{% if now %}<div class="bar-row"><form method="post" action="/admin/check"><input type="hidden" name="csrf" value="{{ token }}">
<button {{ 'disabled' if now.paused }}>Check now</button></form><form method="post" action="/admin/pause"><input type="hidden" name="csrf" value="{{ token }}">
<button name="paused" value="{{ 'no' if now.paused else 'yes' }}">{{ 'Resume' if now.paused else 'Pause' }}</button></form>
<span class="mu">{% if now.paused %}<b class="High">Paused. Nothing is checked.</b>{% else %}Checked every {{ now.every }} seconds. Last: {{ now.last_round or 'not yet' }}{% endif %}</span></div>{% endif %}
<div class="summary"><div class="metric"><span>Total devices</span><strong>{{ rows|length }}</strong></div><div class="metric online"><span>Reachable</span><strong>{{ c.reachable }}</strong></div><div class="metric offline"><span>No response</span><strong>{{ c.no_response }}</strong></div><div class="metric"><span>Not yet checked</span><strong>{{ c.not_checked }}</strong></div></div><div class="tbl"><table><tr><th>Device</th>
{% if role=='admin' %}<th>IP address</th>{% endif %}<th>Status</th><th>Last check</th>{% if role=='admin' %}<th>Type</th><th>Scan risk</th><th>Last scan</th><th>Open incident</th>{% endif %}</tr>
{% for r in rows %}<tr><td>{% if role=='admin' %}<a class="dev" href="/admin/device/{{ r.name|urlencode }}"><b>{{ r.name }}</b></a>{% else %}<b>{{ r.name }}</b>{% endif %}</td>{% if role=='admin' %}<td>{{ r.ip }}</td>{% endif %}
<td><span class="pill {{ r.status }}">{{ labels[r.status] }}</span></td><td>{{ r.time }}</td>
{% if role=='admin' %}<td>{{ r.type or '-' }}</td><td class="{{ r.risk }}">{{ r.risk or '-' }}</td><td>{{ r.scan or '-' }}</td>
<td>{{ ('Since ' ~ r.since) if r.since else '-' }}</td>{% endif %}</tr>
{% else %}<tr><td colspan="8" class="mu">No devices yet.</td></tr>{% endfor %}</table></div>""",
                tab="home", refresh=True, rows=rows, c=counts, labels=LABELS, role="admin" if admin else "viewer", moves=moves, now=now)


@app.route("/admin/move", methods=["POST"])
@need("admin")
def move():
    ask("answer_move", name=request.form.get("name", ""), new_ip=request.form.get("new_ip", ""), yes=request.form.get("answer") == "yes")
    return redirect("/")


@app.route("/admin/devices", methods=["GET", "POST"])
@need("admin")
def devices():
    text, msg, err = "\n".join(f"{r['name']},{r['ip']}" for r in ask("overview")["rows"]), "", ""
    if request.method == "POST":
        text = request.form.get("devices", "")
        pairs = []
        for line in text.splitlines():
            if line.strip():
                parts = [p.strip() for p in line.split(",")]
                pairs.append((parts[0], parts[1] if len(parts) > 1 else ""))
        try:
            msg = f"Saved {ask('save_devices', devices=pairs)} devices. They are being checked now."
        except Problem as e:
            err = str(e)
    return page("""<h2>Edit devices</h2><p class="mu">One device per line: <b>name,ip</b>. Up to {{ max }} devices.</p>
<form method="post"><input type="hidden" name="csrf" value="{{ token }}"><textarea name="devices">{{ text }}</textarea>
<p class="err">{{ err }}</p><p class="okmsg">{{ msg }}</p><button class="pri">Save devices</button> <a class="btn" href="/admin/find">Find devices</a></form>
<h2>Replace the whole list</h2><p class="mu">A copy of the list is saved before each of these.</p>
<div class="card wide"><form method="post" action="/admin/devices/upload" enctype="multipart/form-data"><input type="hidden" name="csrf" value="{{ token }}">
<label for="file">A CSV file. Its first line must be: device_name,ip_address</label><input id="file" type="file" name="file" accept=".csv"><button>Upload and replace</button></form></div>
{% if saved %}<div class="card wide"><form method="post" action="/admin/devices/restore"><input type="hidden" name="csrf" value="{{ token }}">
<label for="name">A saved copy</label><select id="name" name="name">{% for s in saved %}<option>{{ s }}</option>{% endfor %}</select> <button>Put back</button></form></div>{% endif %}
<div class="card wide"><form method="post" action="/admin/devices/empty"><input type="hidden" name="csrf" value="{{ token }}">
<label class="row"><input type="checkbox" class="tick" name="agree" value="yes"> Remove all devices. Nothing is monitored then.</label><button>Empty the list</button></form></div>""",
                tab="dev", saved=ask("saved_device_lists"), text=text, err=err, msg=msg, max=shared.MAX_DEVICES)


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
    d = dashboard.build(ask("incidents")["rows"], 7)
    return page(DASH_MACROS + """<h2>Incidents in the last 7 days</h2><p class="mu">{{ d.window }}: today and the 6 days before. Compared with the 7 days before that.</p>
<div class="chips"><span class="chip"><b>{{ d.total }}</b> incidents</span><span class="chip">{{ d.compare }}</span><span class="chip"><b>{{ d.open }}</b> open now</span>
<span class="chip">{{ d.resolved }} resolved this week</span><span class="chip">average recovery: {{ d.average }}</span></div>
{{ chart(d, 'Incidents per day') }}
<div class="grid">{{ counts('By type', d.by_type) }}{{ counts('By severity', d.by_severity, sev=True) }}{{ counts('By device', d.by_device, link=True) }}</div>
<h2>Incidents this week</h2>{{ table(d.rows, True) }}""", tab="dash", refresh=True, d=d)


@app.route("/admin/device/<name>")
@need("admin")
def device_dashboard(name):
    row = next((r for r in ask("overview")["rows"] if r["name"] == name), None)
    if row is None:
        return page("<h2>Device not found</h2><p class=\"mu\">There is no device with this name. <a class=\"dev\" href=\"/\">Back to Devices</a></p>", tab="home"), 404
    days = 30 if request.args.get("days") == "30" else 7
    d = dashboard.build(ask("incidents")["rows"], days, device=name)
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
    seen = ask("incidents")
    return page("""<h2>Incidents ({{ rows|length }})</h2><p><a class="btn" href="/admin/incidents.csv">Export CSV</a></p><div class="tbl"><table>
<tr><th>Incident</th><th>Device</th><th>IP</th><th>Problem</th><th>Status</th><th>Started</th><th>Recovered</th><th>Found by</th><th>Details</th></tr>
{% for r in rows %}<tr><td>{{ r.incident_id }}</td><td>{{ r.device_name }}</td><td>{{ r.ip_address }}</td><td>{{ r.incident_type }}</td>
<td class="{{ 'High' if r.status=='Open' else '' }}">{{ r.status }}</td><td>{{ r.detected_at }}</td><td>{{ r.resolved_at or 'Still open' }}</td>
<td>{{ r.found_by or '-' }}</td><td>{{ r.details }}</td></tr>
{% else %}<tr><td colspan="9" class="mu">No incidents yet.</td></tr>{% endfor %}</table></div>
<p class="mu" style="font-size:12px">Resolved incidents older than {{ days }} days move to the archive. Export CSV includes them.</p>""",
                tab="inc", rows=list(reversed(seen["rows"])), days=seen["days"])


@app.route("/admin/incidents.csv")
@need("admin")
def incidents_csv():
    return Response("\ufeff" + ask("export_incidents"), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename=incident_history_{datetime.now():%Y%m%d_%H%M%S}.csv"})


SCAN_MACRO = """{% macro finding(f) %}<p><span class="{{ f.risk }}">{{ f.risk }}</span> &nbsp;<b>{{ f.where or 'Port ' ~ f.port }}: {{ f.title }}</b><br>
<span class="mu"><b>Why it matters:</b> {{ f.meaning }}<br><b>How to fix it:</b> {{ f.action }}{% if f.sure %}<br><b>How sure:</b> {{ f.sure }}{% endif %}
{% for r in f.references or [] %}<br><b>Reference:</b> <a href="{{ r.url }}" target="_blank" rel="noopener noreferrer">{{ r.text }}</a>{% endfor %}</span></p>{% endmacro %}
{% macro result(s, top) %}<span style="float:right" class="{{ s.risk }}">{{ s.risk }}</span>
<p>{{ s.summary }}</p>{% if s.problem %}<p><b>{{ s.problem }}</b></p>{% endif %}{% if s.scan.note %}<p class="mu">{{ s.scan.note }}</p>{% endif %}
{% for f in s.findings[:top] %}{{ finding(f) }}{% endfor %}
{% if s.findings|length > top %}<details><summary>Show all {{ s.findings|length }} findings</summary>
{% for f in s.findings[top:] %}{{ finding(f) }}{% endfor %}</details>{% endif %}
<p class="mu" style="font-size:12px">{{ s.scan_type }} scan finished {{ s.scan.scanned_at }} ({{ age(s.scan.scanned_at) }})</p>{% endmacro %}"""


@app.route("/admin/scans")
@need("admin")
def scans():
    rows, found = ask("overview")["rows"], ask("scan_results")
    results = {r["name"]: found["scans"].get(r["name"]) or {} for r in rows}
    return page(SCAN_MACRO + """<h2>Scan details</h2><p class="mu">Quick scans run every 30 minutes, UDP scans once a day. A deep scan looks at more ports
and at the operating system. {{ covered }} known risky services and ports are covered.</p>
<form method="post" action="/admin/deep-scan"><input type="hidden" name="csrf" value="{{ token }}"><button>Deep scan all devices</button></form><br>
{% for r in rows %}{% set s = results[r.name].shown %}<div class="card wide"><b>{{ r.name }}</b> <span class="mu">{{ r.ip }}</span>
{% if r.scan.startswith('Scanning') %} <span class="mu">({{ r.scan }})</span>{% endif %}
{% if not s %}<p class="mu">Not scanned yet.</p>{% else %}{{ result(s, 8) }}
{% set o = results[r.name].other %}{% if o %}<details><summary>Show the older {{ o.scan_type|lower }} scan ({{ age(o.scan.scanned_at) }})</summary>
{{ result(o, 8) }}</details>{% endif %}{% endif %}
{% if results[r.name].udp %}<hr><b>UDP</b>{{ result(results[r.name].udp, 8) }}{% endif %}
<div class="bar-row"><form method="post" action="/admin/deep-scan"><input type="hidden" name="csrf" value="{{ token }}">
<input type="hidden" name="name" value="{{ r.name }}"><button>Deep scan</button></form>
{% for x in [s, results[r.name].udp] if x and x.scan.status == 'ok' %}<form method="post" action="/admin/accept"><input type="hidden" name="csrf" value="{{ token }}">
<input type="hidden" name="name" value="{{ r.name }}"><input type="hidden" name="kind" value="{{ x.scan_type }}">
<button title="Closes the incidents about changes. Risky services stay open.">Accept the {{ x.scan_type }} scan as normal</button></form>{% endfor %}</div></div>{% endfor %}""",
                tab="scans", rows=rows, results=results, age=shared.age_text, covered=found["covered"])


@app.route("/admin/users", methods=["GET", "POST"])
@need("admin")
def users():
    msg = err = ""
    if request.method == "POST" and request.form.get("what") == "recovery":
        try:
            return recovery_page(ask("new_recovery_codes", code=request.form.get("code", "")))
        except Problem as e:
            err = str(e)
    elif request.method == "POST":
        who = request.form.get("who", "")
        try:
            ask("set_password", who=who, pw=request.form.get("pw", ""))
            msg = f"The {who} password was saved."
        except Problem as e:
            err = str(e)
    return page("""<div class="card"><h2>Passwords</h2><p class="mu">The <b>viewer</b> user can only see whether devices are up or down.</p>
<form method="post"><input type="hidden" name="csrf" value="{{ token }}"><label>User</label>
<select name="who"><option>viewer</option><option>admin</option></select><label>New password</label><input type="password" name="pw">
<p class="err">{{ err }}</p><p class="okmsg">{{ msg }}</p><button class="pri">Save password</button></form></div>
<div class="card" style="margin-top:14px"><h3>Recovery codes</h3><p class="mu">{{ left }} left. New codes replace the old ones.</p>
<form method="post"><input type="hidden" name="csrf" value="{{ token }}"><label for="code">A new code from the authenticator app</label>
<input id="code" name="code" autocomplete="one-time-code" maxlength="20"><button name="what" value="recovery">Make new recovery codes</button></form>
<p class="mu">New phone, or password forgotten? Use "Reset the admin sign-in" in the Network Monitor window on the monitoring PC
(when it runs as a Windows service, stop the service first).</p></div>""",
                tab="users", msg=msg, err=err, left=ask("recovery_left"))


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


def start(cfg):
    """Starts the web page on ONE port (security task NM-SEC-01). If the port is busy the page stays off and
    shared.WEB says why; no other port is tried. HTTPS when cfg["web_https"] is on (NM-SEC-02)."""
    port, https = cfg["web_port"], cfg["web_https"]
    host = "127.0.0.1" if cfg["web_bind"] == "local" else "0.0.0.0"
    shared.WEB.update(port=None, busy=False, error="")
    os.makedirs(data_dir.WEB_DIR, exist_ok=True)
    server, problem = https_server.make(app, host, port, https, CERT_FILE, CERT_KEY_FILE, "NetworkMonitor")
    if problem and problem[0] == "cheroot":
        shared.WEB["error"] = "The web page needs 'cheroot'. Run build.bat again."
        return
    if problem and problem[0] == "https":
        shared.WEB["error"] = (f"The web page could not start with HTTPS ({problem[1]}). Use 'Make new certificate' in "
                               "Settings, or run build.bat again.")
        return
    app.config["SESSION_COOKIE_SECURE"] = https          # the cookie is then only sent over HTTPS
    if problem:
        shared.WEB.update(busy=True, error=f"Web page is OFF: port {port} is used by another program. "
                                           "Close that program or change the port in Settings, then restart.")
        return
    shared.WEB.update(port=port, scheme="https" if https else "http", server=server)
    https_server.serve(server, "web")


def stop():
    """Stops the web page. The addresses and pages stay ready for the next start()."""
    server = shared.WEB.pop("server", None)              # cheroot's worker threads would keep the program alive
    if server is not None:
        try:
            server.stop()
        except Exception:
            pass
    shared.WEB["port"] = None


import web_admin      # noqa: E402,F401  (last: it adds its pages to the app above)
