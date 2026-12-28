"""The web page (Flask + cheroot): only the pages. One fixed port (1717 by default).

Everything it shows or changes goes through ask() to the engine (engine_api.py), which checks the user again for every request.
This file knows no password, opens no data file and must not import any part of the engine: as a Windows service it runs in its own
process, with an account that may not even read them (web_service.py).

HTTPS with a self-signed certificate (tls_cert.py). Admin pages and admin sign-in need HTTPS, except on this PC itself.
Two roles: viewer (device up or down) and admin."""
import hmac, os, secrets, sys
from datetime import datetime
from functools import wraps

from flask import Flask, Response, g, redirect, render_template_string, request, send_file, session

import dashboard, data_dir, https_server, page_style, shared, tls_cert

CERT_FILE = os.path.join(data_dir.WEB_DIR, "web_cert.pem")       # self-signed HTTPS certificate (made on first start)
CERT_KEY_FILE = os.path.join(data_dir.WEB_DIR, "web_key.pem")    # its private key: never share or upload it
LOOPBACK = ("127.0.0.1", "::1")
ASSETS = ("web_css", "script", "logo", "favicon")                # these need no sign-in: they are the same for everybody
SCRIPTS = ("look.js", "art.js", "app.js", "net.js", "device.js", "history.js", "settings.js")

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


def for_app():
    """Does the app ask (JSON), or does the browser open a page?"""
    return request.path.startswith("/api/") or request.method == "POST" and request.path.startswith("/admin/")


@app.errorhandler(Refused)
def refused(e):
    why = str(e)
    if for_app() and why in ("admin", "https"):
        return {"error": "Only an admin on a protected connection may do this."}, 403
    if why == "setup":
        return redirect("/setup")
    if why == "admin":
        return "Admin access only.", 403
    if why == "https":
        return ("Admin pages need HTTPS. Open the https:// address, or use the web page on the monitoring PC itself "
                "(there you can turn HTTPS on in Settings)."), 403
    if session.pop("token", None):                       # without a token, a sign-in that waits for its code goes on
        session.clear()
    where = "/login?idle=1" if why == "idle" else "/login"
    return ({"login": where}, 401) if for_app() else redirect(where)


@app.errorhandler(Problem)
def problem(e):
    if for_app():
        return {"error": str(e)}, 409
    if "user" not in g:                                  # not even the first question worked: no page without knowing the user
        return str(e), 503
    return page("""<div class="card"><h1 class="s">That did not work</h1><p style="white-space:pre-line">{{ text }}</p>
<a class="main" href="/">Back to the start</a></div>""", text=str(e)), 409


@app.errorhandler(OSError)
def engine_off(e):
    if for_app():
        return {"error": "The monitoring engine does not answer."}, 503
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
            text = "Your session expired. Reload the page and try again."
            return ({"error": text} if for_app() else text), 400


@app.before_request
def who_is_it():
    """g.user = {"user", "role", "has_admin"}, from the engine."""
    if request.endpoint in ASSETS:
        return None  # static assets must not extend an authenticated session
    g.user = ask("hello")
    if session.get("token") and not g.user["user"]:          # ended by the engine: too old, or the password changed
        session.clear()
        return ({"login": "/login"}, 401) if for_app() else redirect("/login")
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


@app.route("/js/<name>")
def script(name):
    """The app is only files of our own: the browser refuses every script inside a page (see headers)."""
    return Response(read_asset(name), mimetype="text/javascript") if name in SCRIPTS else ("Not found", 404)


def page(body_template, tab="", **ctx):
    """The pages around the app: start page, sign-in, and errors."""
    body = render_template_string(body_template, token=csrf(), **ctx)
    return render_template_string(read_asset("layout.html"), body=body, tab=tab, user=g.user["user"])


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
        return page("<div class=\"card\"><h1 class=\"s\">Not ready yet</h1><p>The admin password has not been set yet. Open this page <b>on the monitoring PC itself</b> "
                    "({{ url }}) to set it, or type <b>python app.py --set-password admin</b> "
                    "in the program's folder.</p></div>", url=shared.web_url("localhost"))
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
    return page("""<div class="card"><i data-eye="bigeye"></i><h1 class="s">Choose the admin password</h1><p>This is the first start. You sign in with the user name <b>admin</b> and this password.</p>
<form method="post"><input type="hidden" name="csrf" value="{{ token }}"><label class="f">Password<input type="password" name="pw" autocomplete="new-password" autofocus></label>
<label class="f">The same password again<input type="password" name="pw2" autocomplete="new-password"></label><p class="err" role="alert">{{ error }}</p><button class="main">Save password</button></form></div>""", error=error)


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
    return page("""<div class="card"><i data-eye="bigeye"></i><h1 class="s">Log in</h1><form method="post"><input type="hidden" name="csrf" value="{{ token }}">
<label class="f">User name<input name="user" autocomplete="username" autofocus></label><label class="f">Password<input type="password" name="pw" autocomplete="current-password"></label>
<p class="err" role="alert">{{ error }}</p><button class="main">Log in</button></form>
{% if secure %}<p class="q" style="font-size:14px;margin:20px 0 0">{% if https %}The connection is protected. The first time, compare the certificate
fingerprint in your browser with the one in Settings, opened on the monitoring PC.{% else %}You are on the monitoring PC itself, so nothing
crosses the network.{% endif %} Admins then type a code from their authenticator app.</p>
{% else %}<p class="bad" style="font-size:14px;margin:20px 0 0"><b>Viewer sign-in only.</b> This page is not encrypted, so admin sign-in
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


CODE_FORM = """<form method="post"><input type="hidden" name="csrf" value="{{ token }}"><label class="f">Code<input name="code" autocomplete="one-time-code" maxlength="20" autofocus></label>
<p class="err" role="alert">{{ error }}</p><button class="main">Sign in</button></form>
<form method="post" action="/login/cancel"><input type="hidden" name="csrf" value="{{ token }}"><button class="link">Cancel</button></form></div>"""


@app.route("/login/code", methods=["GET", "POST"])
def login_code():
    answer, error = _second_step("code")
    return answer or page("""<div class="card"><h1 class="s">Enter the code</h1><p>Open the authenticator app on your phone and type the
6 digits for <b>Network Monitor</b>. Phone lost? Type one of your recovery codes.</p>""" + CODE_FORM, error=error)


@app.route("/login/connect", methods=["GET", "POST"])
def login_connect():
    answer, error = _second_step("connect")
    if answer:
        return answer
    key = ask("key_to_connect", sid=session["step"]["step"])
    if not key:
        return redirect("/login?code=expired")
    return page("""<div class="card"><h1 class="s">Connect your authenticator app</h1><p>From now on, admins need their password and a code
from an app on their phone, for example Google Authenticator, Microsoft Authenticator or Aegis.</p>
<ol><li>In the app choose <b>Add account</b>, then <b>Enter a setup key</b>.</li><li>Account name: <b>Network Monitor</b></li>
<li>Key: <b class="key">{{ groups }}</b></li><li>Type of key: <b>Time based</b></li></ol>
<p>Then type the 6 digits that the app shows. Do not send this key to anybody.</p>""" + CODE_FORM,
                error=error, groups=" ".join(key["key"][i:i + 4] for i in range(0, len(key["key"]), 4)))


def recovery_page(codes):
    """Shown once: the engine keeps only hashes of these codes."""
    return page("""<div class="card"><h1 class="s">Save your recovery codes</h1><p>Each code works once, in place of the app, when your phone is lost.
<b>They are shown only now.</b> Print them or put them in your password manager, not on the phone.</p>
<pre class="key">{{ codes|join('\n') }}</pre><a class="main" href="/">I saved them</a></div>""", codes=codes)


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
    """The start page, or the app itself (web_assets/app.html and its scripts) for somebody who is signed in."""
    if not g.user["user"]:
        return page(read_asset("landing.html"), tab="landing")
    admin = g.user["role"] == "admin" and secure_enough()
    return render_template_string(read_asset("app.html"), user=g.user["user"], role="admin" if admin else "viewer", token=csrf(),
                                  max=shared.MAX_DEVICES)


@app.route("/features")
def features():
    return page(read_asset("features.html"), tab="features")


@app.route("/about")
def about():
    return page(read_asset("about.html"), tab="about")


OLD_PAGES = {"dashboard": "history", "incidents": "history", "devices": "settings/list", "find": "settings/find", "rules": "settings/rules",
             "log": "settings/log", "settings": "settings", "users": "settings/pass"}


@app.route("/devices")
@app.route("/admin/<path:old>")
def old_page(old=""):
    """Bookmarks from before version 5."""
    return redirect("/#/" + OLD_PAGES.get(old, ""))


# ---------------------------------------------------------------- what the app asks for (JSON). Every address starts with /api/
@app.route("/api/net")
@need("viewer")
def api_net():
    """The devices. For an admin also the state of the monitoring."""
    admin = g.user["role"] == "admin" and secure_enough()
    return dict(ask("overview"), now=f"{datetime.now():%Y-%m-%d %H:%M:%S}", status=ask("status") if admin else None)


@app.route("/api/device")
@need("admin")
def api_device():
    name = request.args.get("name", "")
    found, rows = ask("device_details", name=name), ask("incidents")["rows"]
    return dict(found, week=dashboard.build(rows, 7, device=name), month=dashboard.build(rows, 30, device=name))


@app.route("/api/history")
@need("admin")
def api_history():
    return dict(ask("history"), now=f"{datetime.now():%Y-%m-%d %H:%M:%S}", week=dashboard.build(ask("incidents")["rows"], 7))


@app.route("/admin/incidents.csv")
@need("admin")
def incidents_csv():
    return Response("\ufeff" + ask("export_incidents"), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename=incident_history_{datetime.now():%Y%m%d_%H%M%S}.csv"})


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
