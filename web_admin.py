"""The admin pages that change something: monitoring, scans, finding devices, rules, settings and the log. Like web.py, this file
only draws pages; the work happens in the engine (engine_actions.py)."""
from flask import redirect, request, session

import web
from web import Problem, app, ask, need, page

TOKEN = '<input type="hidden" name="csrf" value="{{ token }}">'
NUMBERS, SWITCHES = ("smtp_port", "web_port"), ("tray_popups", "email_enabled", "email_resolved", "telegram_enabled",
                                                   "telegram_resolved", "heartbeat_enabled", "web_https")
SECRETS = ("smtp_password", "telegram_token", "heartbeat_url")


def done(text, where):
    """After a change: back to a page, which then shows the text once."""
    session["note"] = text
    return redirect(where)


def uploaded():
    """(name, text) of the file that was sent with the form."""
    f = request.files.get("file")
    if f is None or not f.filename:
        raise Problem("Choose a file first.")
    try:
        return f.filename, f.read().decode("utf-8-sig")
    except UnicodeDecodeError:
        raise Problem("The file is not saved as UTF-8 text. In Excel use Save As > CSV UTF-8.")


def action(path, where):
    """A button: an admin sends a form, fn() does it and returns the text to show on the page `where`."""
    def deco(fn):
        def view():
            return done(fn(), where)
        app.add_url_rule(path, fn.__name__, need("admin")(view), methods=["POST"])
        return fn
    return deco


# ---------------------------------------------------------------- monitoring and scans
@action("/admin/pause", "/devices")
def pause():
    paused = request.form.get("paused") == "yes"
    ask("pause", paused=paused)
    return "Paused. Nothing is checked until you choose Resume." if paused else "Monitoring runs again."


@action("/admin/check", "/devices")
def check_now():
    ask("check_now")
    return "All devices are being checked now."


@action("/admin/allow-scans", "/devices")
def allow_scans():
    if request.form.get("agree") != "yes":
        raise Problem("Tick the box first: only scan devices that you own or may test.")
    ask("allow_scans")
    return "Scanning is allowed. Quick scans run by themselves now."


@action("/admin/deep-scan", "/admin/scans")
def deep_scan():
    name = request.form.get("name")
    n = ask("deep_scan", names=[name] if name else None)
    return f"Deep scan started for {n} device(s). It can take a few minutes per device." if n else "This is already being deep scanned."


@action("/admin/accept", "/admin/scans")
def accept_as_normal():
    name, kind = request.form.get("name", ""), request.form.get("kind", "")
    ask("accept_as_normal", name=name, kind=kind)
    return f"{name}: the latest {kind} scan is now treated as normal."


# ---------------------------------------------------------------- the device list
def _list_saved(r):
    return f"{r['devices']} devices are monitored now." + (f" The list before was saved as {r['saved']}." if r["saved"] else "")


@action("/admin/devices/upload", "/admin/devices")
def upload_devices():
    name, text = uploaded()
    return _list_saved(ask("upload_devices", filename=name, text=text))


@action("/admin/devices/restore", "/admin/devices")
def restore_device_list():
    return _list_saved(ask("restore_device_list", name=request.form.get("name", "")))


@action("/admin/devices/empty", "/admin/devices")
def empty_devices():
    if request.form.get("agree") != "yes":
        raise Problem("Tick the box first. Nothing was changed.")
    return _list_saved(ask("empty_devices"))


@app.route("/admin/find", methods=["GET", "POST"])
@need("admin")
def find():
    if request.method == "POST" and request.form.get("what") == "start":
        ask("find_devices")
        return redirect("/admin/find")
    if request.method == "POST":
        ticked = [i for i in request.form.getlist("tick") if i.isdigit()]
        new = [(request.form.get(f"name{i}", ""), request.form.get(f"ip{i}", "")) for i in ticked]
        if not new:
            raise Problem("Tick at least one device.")
        old = [(r["name"], r["ip"]) for r in ask("overview")["rows"]]
        n = ask("save_devices", devices=old + new)
        return done(f"Added {len(new)}. {n} devices are monitored now.", "/devices")
    r = ask("find_result")
    return page("""<h2>Find devices</h2><p class="mu">Looks for devices on the monitoring PC's own network. This can take a minute.</p>
<form method="post">""" + TOKEN + """<button class="pri" name="what" value="start" {{ 'disabled' if r.state=='running' }}>
{{ 'Searching...' if r.state=='running' else 'Search now' }}</button></form>
{% if r.problem %}<p class="err">{{ r.problem }}</p>{% endif %}
{% if r.found is defined %}<h2>{{ r.found|length }} new on {{ r.network }}</h2>
<p class="mu">Tick only devices that you own or may test. {{ r.free }} places are free.</p>
{% if r.found %}<form method="post">""" + TOKEN + """<div class="tbl"><table><tr><th></th><th>Name</th><th>IP address</th><th>Looks like</th><th>Maker</th></tr>
{% for d in r.found %}<tr><td><input type="checkbox" class="tick" name="tick" value="{{ loop.index0 }}" aria-label="Add {{ d.ip }}"></td>
<td><input name="name{{ loop.index0 }}" value="{{ d.name }}" maxlength="20" aria-label="Name for {{ d.ip }}"></td>
<td>{{ d.ip }}<input type="hidden" name="ip{{ loop.index0 }}" value="{{ d.ip }}"></td><td>{{ d.type }}</td><td>{{ d.vendor }}</td></tr>{% endfor %}</table></div>
<p><button class="pri">Add the ticked devices</button></p></form>{% endif %}{% endif %}""", tab="find", refresh=r["state"] == "running", r=r)


# ---------------------------------------------------------------- rules
@app.route("/admin/rules")
@need("admin")
def rules():
    return page("""<h2>Rules</h2><p class="mu">{{ r.count }} known risky services and ports are covered. Your own rules are added to the
built-in ones, and an upgrade keeps them.</p>
<div class="card wide"><h3>Upload rules</h3><p class="mu">A CSV file. The first row must be: <b>{{ r.columns|join(',') }}</b>. A copy of your rules is
saved first.</p><form method="post" action="/admin/rules/upload" enctype="multipart/form-data">""" + TOKEN + """
<input type="file" name="file" accept=".csv" aria-label="Rules file"><button class="pri">Upload</button></form></div>
<h2>Saved copies</h2><div class="tbl"><table><tr><th>Saved at</th><th>Rules in the file</th><th></th></tr>
{% for b in r.backups %}<tr><td>{{ b.when }}</td><td>{{ b.rules }}</td><td><form method="post" action="/admin/rules/restore">""" + TOKEN + """
<input type="hidden" name="name" value="{{ b.name }}"><button>Put back</button></form></td></tr>
{% else %}<tr><td colspan="3" class="mu">None yet. A copy is made before every upload.</td></tr>{% endfor %}</table></div>""",
                tab="rules", r=ask("rules_page"))


@action("/admin/rules/upload", "/admin/rules")
def upload_rules():
    name, text = uploaded()
    r = ask("upload_rules", filename=name, text=text)
    return f"{r['replaced']} rules replaced, {r['added']} added. They are used from the next scan."


@action("/admin/rules/restore", "/admin/rules")
def restore_rules():
    return f"Done. {ask('restore_rules', name=request.form.get('name', ''))['total']} services and ports are covered now."


# ---------------------------------------------------------------- settings
def _form_values():
    values = {}
    for key in ("smtp_host", "smtp_security", "smtp_user", "mail_from", "mail_to", "telegram_chat", "web_bind"):
        values[key] = request.form.get(key, "")
    for key in NUMBERS:
        text = request.form.get(key, "").strip()
        values[key] = int(text) if text.isascii() and text.isdigit() and len(text) < 6 else 0
    for key in SWITCHES:
        values[key] = key in request.form
    return values


@app.route("/admin/settings", methods=["GET", "POST"])
@need("admin")
def settings():
    s, error, note = ask("settings_page"), "", ""
    if request.method == "POST":
        what, values = request.form.get("what"), _form_values()
        form = {"values": values, "secrets": {k: request.form.get(k, "") for k in SECRETS}}
        try:
            if what == "test":
                note = f"Sent to {ask('test_email', **form)}. Look in the inbox and the spam folder. Nothing was saved."
            elif what == "telegram":
                ask("test_telegram", **form)
                note = "Sent. Look in Telegram. Nothing was saved."
            elif what == "heartbeat":
                ask("test_heartbeat", **form)
                note = "The service took the call. Nothing was saved."
            elif what == "chat":
                chats = ask("find_chat", **form)
                names = ", ".join(f"{name} = {number}" for number, name in chats)
                return done(f"Saved. The alerts go to this chat: {names}. If that is not you, change the chat ID." if len(chats) == 1 else
                            f"Several people wrote to the bot. Type the chat ID that is yours and save: {names}", "/admin/settings")
            else:
                again = ask("save_settings", **form)
                return done("Saved. The web page starts again with the new address in a few seconds." if again else "Saved.", "/admin/settings")
        except Problem as e:
            error = str(e)
        s = dict(s, **values)
    return page("""{% macro text(key, label, kind='text') %}<label for="{{ key }}">{{ label }}</label>
<input id="{{ key }}" name="{{ key }}" type="{{ kind }}" value="{{ s[key] }}">{% endmacro %}
{% macro tick(key, label) %}<label class="row"><input type="checkbox" class="tick" name="{{ key }}" {{ 'checked' if s[key] }}> {{ label }}</label>{% endmacro %}
{% macro secret(key, label) %}<label for="{{ key }}">{{ label }}</label><input id="{{ key }}" name="{{ key }}" type="password"
autocomplete="new-password" placeholder="{{ 'Saved. Leave empty to keep it.' if s.saved[key] }}">{% endmacro %}
{% macro choice(key, label, options) %}<label for="{{ key }}">{{ label }}</label><select id="{{ key }}" name="{{ key }}">
{% for value, name in options %}<option value="{{ value }}" {{ 'selected' if s[key]==value }}>{{ name }}</option>{% endfor %}</select>{% endmacro %}
<h2>Settings</h2><p class="err">{{ error }}</p><p class="okmsg">{{ note }}</p>
<form method="post" autocomplete="off">""" + TOKEN + """
<div class="card wide"><h3>Email alerts</h3><p class="mu">One email for every new incident, and for a device that seems to have moved. They are sent
through your own email account (Gmail, Outlook or another); this program has no mail server of its own. Not needed if you use Telegram.
Gmail and Outlook need an app password, not your normal password.</p>
{{ tick('email_enabled', 'Send email alerts') }}{{ tick('email_resolved', 'Also when an incident is resolved') }}
{{ text('smtp_host', 'Mail server of your email provider, for example smtp.gmail.com') }}{{ text('smtp_port', 'Port', 'number') }}
{{ choice('smtp_security', 'Security', [('starttls', 'STARTTLS (port 587)'), ('ssl', 'SSL (port 465)'), ('none', 'None')]) }}
{{ text('smtp_user', 'User name') }}{{ secret('smtp_password', 'Password') }}
{{ text('mail_from', 'From (can stay empty)') }}{{ text('mail_to', 'Send to (several with commas)') }}
<button name="what" value="test">Send a test email</button></div>
<div class="card wide"><h3>Telegram alerts</h3><p class="mu">The same alerts on your phone. The messages go through Telegram's servers, so
they hold no IP or MAC addresses, but they do hold device names. In Telegram, write /newbot to @BotFather and copy the token. Then send
any message to your new bot and press "Save and find my chat".</p>
{{ tick('telegram_enabled', 'Send Telegram alerts') }}{{ tick('telegram_resolved', 'Also when an incident is resolved') }}
{{ secret('telegram_token', 'Bot token') }}{{ text('telegram_chat', 'Chat ID') }}
<button name="what" value="chat">Save and find my chat</button> <button name="what" value="telegram">Send a test message</button></div>
<div class="card wide"><h3>Heartbeat</h3><p class="mu">If this PC dies, it cannot send an alert. With a heartbeat, it calls a service on the
internet every 5 minutes, and that service warns you when the calls stop. Make a check there with a period of 5 minutes and a grace time
of 10 minutes, and paste its https:// address here. The call holds no data about your network.</p>
{{ tick('heartbeat_enabled', 'Send a heartbeat') }}{{ secret('heartbeat_url', 'Heartbeat address') }}
<button name="what" value="heartbeat">Call it once now</button></div>
<div class="card wide"><h3>Web page</h3>{{ tick('web_https', 'Use HTTPS (recommended). Without it, admins can only sign in on the monitoring PC') }}
{{ text('web_port', 'Port', 'number') }}{{ choice('web_bind', 'Who can open it', [('all', 'My networks'), ('local', 'Only the monitoring PC')]) }}</div>
<div class="card wide"><h3>Monitoring PC</h3>{{ tick('tray_popups', 'Show a message next to the tray icon for every new incident') }}</div>
<button class="pri" name="what" value="save">Save settings</button></form>
<div class="card wide" style="margin-top:22px"><h3>Certificate</h3><p class="mu">The browser warns once, because this program makes its own certificate.
Compare its SHA-256 fingerprint with this one, on the monitoring PC:</p><p style="overflow-wrap:anywhere">{{ fingerprint or 'None yet' }}</p>
<form method="post" action="/admin/certificate">""" + TOKEN + """<button>Make a new certificate</button></form></div>""",
                tab="settings", s=s, error=error, note=note, fingerprint=web.certificate_fingerprint())


@action("/admin/certificate", "/admin/settings")
def certificate():
    ask("certificate_renewed")                         # the engine says no unless this is an admin
    web.new_certificate()
    return "New certificate made. It is used after the web page starts again, and the browser then warns once more."


# ---------------------------------------------------------------- the tamper-evident log
@app.route("/admin/log")
@need("admin")
def log():
    return page("""<h2>Tamper-evident log</h2><p class="mu">Every incident change and every admin action is written to a log that is chained with a
secret key. It is checked at the start and every hour. A change made outside this program opens a High incident.</p>
<div class="card wide">{% if not r.running %}<p class="err">The log is not running.</p>
{% elif r.ok is none %}<p>Not checked yet.</p>
{% elif r.ok %}<p class="okmsg">OK, checked {{ r.checked_at }}.</p>
{% else %}<p class="err">{{ r.problems|length }} problem(s), checked {{ r.checked_at }}:</p><ul>{% for p in r.problems %}<li>{{ p }}</li>{% endfor %}</ul>
<form method="post" action="/admin/log/accept">""" + TOKEN + """<input type="hidden" name="seen" value="{{ r.problems|length }}">
<label class="row"><input type="checkbox" class="tick" name="agree" value="yes"> I checked every difference. Treat the incident list as correct from now on.</label>
<button>Accept</button></form>{% endif %}
<p class="mu">Newest anchor: {{ r.anchor }}</p><form method="post" action="/admin/log/check">""" + TOKEN + """<button class="pri">Check now</button></form></div>
<div class="card wide"><h3>Check an anchor</h3><p class="mu">Every alert email ends with an anchor, for example #1042 9f3a1c0b. If it is still in the log,
nothing before that email was rewritten.</p><form method="post" action="/admin/log/anchor">""" + TOKEN + """
<input name="anchor" aria-label="Anchor" maxlength="60"><button>Check anchor</button></form></div>""", tab="log", r=ask("log_page"))


@action("/admin/log/check", "/admin/log")
def check_log():
    n = ask("check_log")
    return f"{n} problem(s) found." if n else "The log and the incident list are fine."


@action("/admin/log/accept", "/admin/log")
def accept_log():
    if request.form.get("agree") != "yes":
        raise Problem("Tick the box first. Nothing was accepted.")
    seen = request.form.get("seen", "")
    ask("accept_log", seen=int(seen) if seen.isdigit() else 0)
    return "Accepted. The decision is in the log."


@action("/admin/log/anchor", "/admin/log")
def check_anchor():
    return ("The anchor is in the log: nothing up to that email was changed." if ask("check_anchor", anchor=request.form.get("anchor", ""))
            else "Anchor not found. The log was cut or rewritten after that email, or the anchor was copied wrong.")
