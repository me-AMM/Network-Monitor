"""python test_mailbox.py  - checks the built-in mail server and the local mailbox: it starts with the app, keeps
every alert email, only the app can deliver to it, and other devices read it on the mailbox page, which is
separate from the website (own port, own password, own sign-in).
No network (only this PC, 127.0.0.1), no mail account and no window needed."""
import json, os, shutil, smtplib, socket, tempfile, threading, time

import monitor, settings, scanflow, scan_incidents

tmp = tempfile.mkdtemp()
monitor.INCIDENT_FILE = os.path.join(tmp, "incident_reports.csv")
monitor.ARCHIVE_FILE = os.path.join(tmp, "incident_archive.csv")
monitor.LOG_FILE = os.path.join(tmp, "monitor_log.txt")
monitor.CSV_LOG = os.path.join(tmp, "monitor_log.csv")
monitor.LOG_DIR = os.path.join(tmp, "logs")
monitor.CSV_FILE = os.path.join(tmp, "devices.csv")
settings.SETTINGS_FILE = os.path.join(tmp, "settings.json")
scan_incidents.SCAN_DIR = scanflow.SCAN_DIR = os.path.join(tmp, "scans")

import events, local_mail, mail_web, mailer                         # noqa: E402

local_mail.MAILBOX_DIR = os.path.join(tmp, "mailbox")
mail_web.PASSWORD_FILE = os.path.join(tmp, "mailbox_password.json")
mail_web.CERT_FILE, mail_web.CERT_KEY_FILE = os.path.join(tmp, "web_cert.pem"), os.path.join(tmp, "web_key.pem")
events.init(tmp, monitor.get_all_incidents)                         # the tamper-evident log, in the test folder
ok = True


def check(label, cond):
    global ok
    ok = ok and bool(cond)
    print(("PASS  " if cond else "FAIL  ") + label)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def smtp_code(fn):
    """Runs fn(connection) against the local mail server; returns the SMTP error code (None = accepted)."""
    try:
        with smtplib.SMTP("127.0.0.1", local_mail.STATE["port"], timeout=5, local_hostname="localhost") as c:
            fn(c)
        return None
    except smtplib.SMTPRecipientsRefused as e:
        return list(e.recipients.values())[0][0]
    except smtplib.SMTPResponseException as e:
        return e.smtp_code


def audited(action):
    with open(events.JOURNAL.path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if f'"{action}"' in line]


# ---------------------------------------------------------------- settings
print("-- settings")
d = settings.DEFAULTS
check("the local mailbox is on by default, on port 2525", d["local_mailbox"] is True and d["local_mail_port"] == 2525)
with open(settings.SETTINGS_FILE, "w") as f:
    json.dump({"local_mail_port": 1717, "web_port": 1717}, f)
same = settings.load()["local_mail_port"]
with open(settings.SETTINGS_FILE, "w") as f:
    json.dump({"local_mail_port": 25}, f)
check("a port below 1024 or the web page's own port goes back to 2525", same == 2525 and settings.load()["local_mail_port"] == 2525)
check("the mailbox page is on by default, on its own port 1725, for all networks",
      d["mailbox_page"] is True and d["mailbox_page_port"] == 1725 and d["mailbox_page_bind"] == "all")
with open(settings.SETTINGS_FILE, "w") as f:
    json.dump({"mailbox_page_port": 2525, "mailbox_page_bind": "everywhere"}, f)
loaded = settings.load()
check("the mailbox page cannot share a port with the mail server; a bad 'listen on' becomes all",
      loaded["mailbox_page_port"] == 1725 and loaded["mailbox_page_bind"] == "all")
check("Settings refuses ports that clash or are out of range",
      "three different ports" in settings.port_problem(dict(d, mailbox_page_port=d["web_port"]))
      and "1024 to 65535" in settings.port_problem(dict(d, mailbox_page_port=80)) and settings.port_problem(d) is None)

# ---------------------------------------------------------------- the mail server
print("-- the mail server")
port = free_port()
started = local_mail.start(port)
check("it starts on 127.0.0.1 only (not reachable from the network)", started is None and local_mail.running()
      and local_mail.address() == f"127.0.0.1:{port}" and local_mail.STATE["controller"]._sock.getsockname()[0] == "127.0.0.1")
problem = local_mail.deliver("[Network Monitor] 1 alert: HIGH cam1 (10.0.0.5): Risky service open (port 23)",
                             "HIGH    cam1 (10.0.0.5): Risky service open (port 23). Telnet is open.")
files = os.listdir(local_mail.MAILBOX_DIR)
check("an alert goes through SMTP and is saved as one .eml file", problem is None and len(files) == 1 and files[0].endswith(".eml"))
msgs = local_mail.list_messages()
m = local_mail.read(msgs[0]["id"])
check("the mailbox lists and reads it (subject, sender, body)", msgs[0]["subject"].startswith("[Network Monitor] 1 alert")
      and m["sender"] == local_mail.SENDER and "Telnet is open." in m["body"])

check("a program on this PC without the secret cannot put mail in (530 login required)",
      smtp_code(lambda c: c.sendmail("x@example.com", [local_mail.ALERTS_TO], "Subject: fake\r\n\r\nfake")) == 530)
check("a wrong password is refused at once (535)", smtp_code(lambda c: c.login(local_mail.USER, "guess")) == 535)


def relay(c):
    c.login(local_mail.USER, local_mail.STATE["secret"])
    c.sendmail("x@example.com", ["someone@example.com"], "Subject: relay\r\n\r\nrelay")


check("it never relays: any other address is refused (550)", smtp_code(relay) == 550)


def too_big(c):
    c.login(local_mail.USER, local_mail.STATE["secret"])
    c.sendmail("x@example.com", [local_mail.ALERTS_TO], "Subject: big\r\n\r\n" + "x" * (local_mail.MAX_SIZE + 10))


check("a message larger than 1 MB is refused (552)", smtp_code(too_big) == 552)
check("nothing refused ended up in the mailbox", local_mail.count() == 1)
old_secret = local_mail.STATE["secret"]
stored = b"".join(open(os.path.join(dp, f), "rb").read() for dp, _, fs in os.walk(tmp) for f in fs)
check("the secret is never written to a file", old_secret.encode() not in stored)

busy = socket.socket()
busy.bind(("127.0.0.1", 0))
busy.listen()
busy_port = busy.getsockname()[1]
t = time.time()
problem = local_mail.start(busy_port)
check("a busy port leaves the mailbox off with a clear message at once; no other port is tried",
      problem and f"port {busy_port}" in problem and not local_mail.running() and time.time() - t < 2)
busy.close()
check("a new start makes a new secret", local_mail.start(port) is None and local_mail.STATE["secret"] != old_secret)
check("only names made by the mailbox can be opened (no paths from outside)",
      local_mail.path_of("../../settings.json") is None and local_mail.path_of("..\\users.json") is None
      and local_mail.read("20990101-000000-000000") is None)
keep = local_mail.KEEP
local_mail.KEEP = 3
ids = [local_mail.save(f"Subject: n{i}\r\n\r\nbody {i}\r\n".encode()) for i in range(4)]
check("only the newest messages are kept", local_mail.count() == 3 and local_mail.list_messages(1)[0]["id"] == ids[-1]
      and local_mail.path_of(ids[0]) is None and local_mail.list_messages()[-1]["id"] == ids[1])
local_mail.KEEP = keep

# ---------------------------------------------------------------- alert emails go to the mailbox
print("-- alert emails")
problems, stop = [], threading.Event()
cfg = dict(settings.DEFAULTS)                                     # no mail account: "Send email alerts" is off
m = mailer.Mailer(lambda: cfg, problems.append, stop)
row = {"device_name": "cam1", "ip_address": "10.0.0.5", "incident_type": "Risky service open (port 23)",
       "severity": "High", "details": "Telnet is open."}
m.incident("opened", row)
m.incident("opened", dict(row, incident_type="No ping response", details="No answer."))
batch = []
while not m.items.empty():
    batch.append(m.items.get())
check("without a mail account, alerts are still collected for the mailbox", len(batch) == 2)
before = local_mail.count()
m.send_batch(batch)
newest = local_mail.read(local_mail.list_messages(1)[0]["id"])
check("two incidents become ONE message in the mailbox, with device, problem and severity",
      local_mail.count() == before + 1 and "2 alerts" in newest["subject"]
      and "cam1 (10.0.0.5): Risky service open (port 23)" in newest["body"] and "HIGH" in newest["body"] and not problems)
check("the message carries the tamper-evident log anchor", "Log anchor: #" in newest["body"])
outside = []
real_send = mailer.send
mailer.send = lambda c, subject, body: (outside.append(subject), None)[1]
m2 = mailer.Mailer(lambda: dict(cfg, email_enabled=True), problems.append, stop)
m2.send_batch([(monitor.now(), "HIGH    pc1 (10.0.0.6): No ping response. No answer.")])
mailer.send = real_send
check("with email alerts on as well, the same alert goes to the mailbox AND the mail server",
      len(outside) == 1 and local_mail.count() == before + 2)
m3 = mailer.Mailer(lambda: dict(cfg, local_mailbox=False), problems.append, stop)
m3.incident("opened", row)
check("with the local mailbox and email alerts both off, nothing is collected", m3.items.empty())

# ---------------------------------------------------------------- started with the app
print("-- started with the app")
import service                                                     # noqa: E402
service.CONSENT_FILE = os.path.join(tmp, "scan_consent.txt")
local_mail.stop()
page_port = free_port()
svc = service.Service(dict(settings.DEFAULTS, local_mail_port=free_port(), mailbox_page_port=page_port,
                           mailbox_page_bind="local"))
svc.start_mailbox()
check("the service starts the mail server and the mailbox page, and writes both to the tamper-evident log",
      local_mail.running() and mail_web.STATE["port"] == page_port and svc.mailbox_url == f"https://localhost:{page_port}"
      and audited("LOCAL_MAILBOX_STARTED") and audited("MAILBOX_PAGE_STARTED"))
ctx = __import__("ssl").create_default_context()
ctx.check_hostname, ctx.verify_mode = False, __import__("ssl").CERT_NONE
with socket.create_connection(("127.0.0.1", page_port), timeout=5) as raw:
    with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
        tls_version = tls.version()                        # asked while the connection is still open
        tls.sendall(b"GET /login HTTP/1.0\r\nHost: localhost\r\n\r\n")
        data = b""
        while chunk := tls.recv(65536):
            data += chunk
reply = data.decode("utf-8", "replace")
status_line = reply.split("\r\n")[0]
check("the mailbox page answers over HTTPS (TLS 1.2 or newer) on its own port, and asks for setup first",
      tls_version in ("TLSv1.2", "TLSv1.3") and " 302 " in status_line and "Location: /setup" in reply)
busy = socket.socket()
busy.bind(("127.0.0.1", 0))
busy.listen()
problem = mail_web.start(dict(settings.DEFAULTS, mailbox_page_port=busy.getsockname()[1], mailbox_page_bind="local"))
check("a busy mailbox page port leaves the page off with a clear message; no other port is tried",
      problem and "port" in problem and mail_web.STATE["port"] is None and mail_web.STATE["busy"])
busy.close()
svc.stop()
check("quitting the app stops the mail server and the mailbox page", not local_mail.running() and mail_web.STATE["port"] is None)
off = service.Service(dict(settings.DEFAULTS, local_mail_port=free_port(), mailbox_page=False))
off.start_mailbox()
check("with the mailbox page switched off, only the mail server starts", local_mail.running() and mail_web.STATE["port"] is None)
local_mail.stop()
off = service.Service(dict(settings.DEFAULTS, local_mailbox=False))
off.start_mailbox()
check("with the local mailbox switched off, nothing starts", not local_mail.running() and mail_web.STATE["port"] is None)
local_mail.start(port)

# ---------------------------------------------------------------- the website no longer has a mailbox
print("-- website")
import web                                                          # noqa: E402
web.USERS_FILE = os.path.join(tmp, "users.json")
web.ACTION_LOG = os.path.join(tmp, "admin_actions.log")
web.save_user("admin", "correct horse", "admin")
web.app.config["SESSION_COOKIE_SECURE"] = True
LAN, HTTPS = {"REMOTE_ADDR": "192.168.1.20"}, "https://localhost"


def new_client(flask_app):
    c = flask_app.test_client()
    with c.session_transaction() as s:
        s["csrf"] = "t" * 32
    return c


def csrf_of(c):
    with c.session_transaction(base_url=HTTPS) as sess:
        return sess.get("csrf", "")


def site_post(c, path, data, env=LAN):
    return c.post(path, data=dict(data, csrf=csrf_of(c)), base_url=HTTPS, environ_overrides=env)


def site_get(c, path, env=LAN):
    return c.get(path, base_url=HTTPS, environ_overrides=env)


def newest_code():
    import re
    m = local_mail.read(local_mail.list_messages(1)[0]["id"])
    found = re.search(r"Sign-in code: (\d{6})", m["body"])
    return found.group(1) if found else None, m


def password_step(c, user="admin", pw="correct horse", env=LAN):
    return site_post(c, "/login", {"user": user, "pw": pw}, env)


# ---------------------------------------------------------------- the admin's one-time sign-in code
print("-- admin sign-in code")
web.app.config["LOGIN_CODE"] = True
web.CODE_GAP = 0                                                   # the 30-second gap is checked on its own below
web.save_user("viewer", "battery staple", "viewer")
w = new_client(web.app)
before = local_mail.count()
r = password_step(w)
check("the right admin password does not sign in yet: it leads to the code page",
      r.status_code == 302 and r.headers["Location"].endswith("/login/code")
      and site_get(w, "/admin/devices").status_code == 302 and audited("LOGIN_CODE_SENT"))
code, mail = newest_code()
check("a 6-digit code arrives in the local mailbox, naming the user and the address that typed the password",
      local_mail.count() == before + 1 and code and "Sign-in code" in mail["subject"]
      and '"admin"' in mail["body"] and "192.168.1.20" in mail["body"])
check("the app keeps only a hash of the code (the code itself is only in the email)",
      code not in json.dumps(web.CODES) and len(web.CODES) == 1)
page_html = site_get(w, "/login/code").get_data(as_text=True)
check("the code page says where to read the code", "Enter the sign-in code" in page_html and "Mailbox window" in page_html)
r = site_post(w, "/login/code", {"code": "000000" if code != "000000" else "111111"})
check("a wrong code is refused and the admin is still not signed in", "Wrong code." in r.get_data(as_text=True)
      and site_get(w, "/admin/devices").status_code == 302 and audited("LOGIN_CODE_FAILED"))
with w.session_transaction(base_url=HTTPS) as sess:
    used_cid = sess["code"]
r = site_post(w, "/login/code", {"code": code[:3] + " " + code[3:]})
check("the right code signs the admin in (spaces in it are fine); the log says a second factor was used",
      r.status_code == 302 and site_get(w, "/admin/devices").status_code == 200
      and any("one-time code" in str(e["details"].get("second_factor", "")) for e in audited("LOGIN_SUCCESS")))
replay = new_client(web.app)
with replay.session_transaction(base_url=HTTPS) as sess:
    sess["code"] = used_cid
r = site_post(replay, "/login/code", {"code": code})
check("a code works only once", r.status_code == 302 and "/login" in r.headers["Location"]
      and site_get(replay, "/admin/devices").status_code == 302)
home = site_get(w, "/").get_data(as_text=True)
check("the website has no Mailbox tab and no mailbox pages any more", "Mailbox" not in home
      and site_get(w, "/admin/mailbox").status_code == 404)

other = new_client(web.app)
password_step(other)
code, _ = newest_code()
r = site_post(other, "/login/code", {"code": code}, env={"REMOTE_ADDR": "192.168.1.99"})
check("the code only works from the address that typed the password",
      r.status_code == 302 and "expired" in r.headers["Location"] and audited("LOGIN_CODE_EXPIRED"))
late = new_client(web.app)
password_step(late)
code, _ = newest_code()
with late.session_transaction(base_url=HTTPS) as sess:
    web.CODES[sess["code"]]["expires"] = time.time() - 1
r = site_post(late, "/login/code", {"code": code})
check("after 5 minutes the code no longer works", r.status_code == 302 and "expired" in r.headers["Location"])
first, second = new_client(web.app), new_client(web.app)
password_step(first)
old_code, _ = newest_code()
password_step(second)
r = site_post(first, "/login/code", {"code": old_code})
check("only the newest code works (a new sign-in replaces the older code)",
      r.status_code == 302 and "expired" in r.headers["Location"])
changed = new_client(web.app)
password_step(changed)
code, _ = newest_code()
web.save_user("admin", "correct horse", "admin")                  # the password is set again meanwhile
r = site_post(changed, "/login/code", {"code": code})
check("a password change between the two steps cancels the sign-in", r.status_code == 302 and "changed" in r.headers["Location"])
check("the code form needs its own token (CSRF)", changed.post("/login/code", data={"code": "1", "csrf": "x"},
                                                                 base_url=HTTPS, environ_overrides=LAN).status_code == 400)
guesser = new_client(web.app)
password_step(guesser, env={"REMOTE_ADDR": "192.168.1.50"})
code, _ = newest_code()
GUESS = {"REMOTE_ADDR": "192.168.1.50"}
for i in range(5):
    r = site_post(guesser, "/login/code", {"code": f"{(int(code) + 1 + i) % 10 ** 6:06d}"}, env=GUESS)
check("5 wrong codes throw the code away and lock that address out",
      r.status_code == 302 and "locked" in r.headers["Location"] and audited("LOGIN_CODE_LOCKED"))
r = password_step(new_client(web.app), env=GUESS)
check("... so even the right password waits a few minutes there", "Too many attempts" in r.get_data(as_text=True))
web.FAILS.clear()
web.CODE_GAP = 30
r = password_step(new_client(web.app))
check("at most one new code every 30 seconds (nobody can flood the mailbox)",
      "less than 30 seconds" in r.get_data(as_text=True))
web.CODE_GAP = 0
v = new_client(web.app)
r = password_step(v, user="viewer", pw="battery staple")
check("viewers sign in with their password only (no code)", r.status_code == 302 and r.headers["Location"].endswith("/"))
local_mail.stop()
r = password_step(new_client(web.app))
check("while the local mailbox is off, admin sign-in on the web page is refused with a clear reason",
      "could not be sent" in r.get_data(as_text=True) and audited("LOGIN_REFUSED"))
svc.save_settings(dict(settings.DEFAULTS, admin_login_code=False))
r = password_step(new_client(web.app))
check("switched off in Settings (applied at once), the admin password alone signs in again",
      r.status_code == 302 and r.headers["Location"].endswith("/") and web.app.config["LOGIN_CODE"] is False)
svc.save_settings(dict(settings.DEFAULTS))
check("switched back on, the code is needed again", web.app.config["LOGIN_CODE"] is True)
local_mail.start(port)

# ---------------------------------------------------------------- the mailbox page
print("-- mailbox page")
mb = mail_web.app


def get(c, path, **kw):
    return c.get(path, base_url=HTTPS, environ_overrides=kw.pop("env", LAN), **kw)


def post(c, path, data, env=LAN, https=True):
    return c.post(path, data=dict(data, csrf="t" * 32), base_url=HTTPS if https else "http://localhost",
                  environ_overrides=env)


g = new_client(mb)
check("before a password is set, every page leads to the setup page", get(g, "/").headers["Location"].endswith("/setup"))
r = post(g, "/setup", {"pw": "from-another-pc", "pw2": "from-another-pc"})
check("another device cannot set the password (only the monitoring PC can)",
      "Not set up yet" in r.get_data(as_text=True) and not mail_web.has_password())
here = {"REMOTE_ADDR": "127.0.0.1"}
check("on the monitoring PC: a short password is refused", "at least 8" in post(g, "/setup", {"pw": "short", "pw2": "short"}, env=here).get_data(as_text=True))
r = post(g, "/setup", {"pw": "judges-read-alerts", "pw2": "judges-read-alerts"}, env=here)
check("on the monitoring PC the mailbox password is set; only its hash is saved",
      r.status_code == 302 and mail_web.has_password() and "judges-read-alerts" not in open(mail_web.PASSWORD_FILE).read()
      and any(e["target"] == "mailbox" for e in audited("PASSWORD_CHANGED")))
site = new_client(web.app)
r = site.post("/login", data={"csrf": "t" * 32, "user": "mailbox", "pw": "judges-read-alerts"}, base_url=HTTPS,
              environ_overrides=LAN)
check("the mailbox password does not sign in to the website",
      "Wrong user name or password" in r.get_data(as_text=True) and "mailbox" not in web.load_users())
p = new_client(mb)
r = post(p, "/login", {"pw": "judges-read-alerts"}, https=False)
check("sign-in from another device over plain HTTP is refused", "encrypted connection" in r.get_data(as_text=True)
      and get(p, "/").status_code == 302)
t = new_client(mb)
r = post(t, "/login", {"pw": "judges-read-alerts"})
cookie = r.headers.get("Set-Cookie", "")
check("from another device over HTTPS the mailbox password signs in; its cookie is its own, Secure, HttpOnly, "
      "SameSite=Strict", r.status_code == 302 and cookie.startswith("netmon_mailbox=") and "Secure" in cookie
      and "HttpOnly" in cookie and "SameSite=Strict" in cookie and audited("MAILBOX_LOGIN_SUCCESS"))
html = get(t, "/").get_data(as_text=True)
check("the mailbox page lists the alert emails", "2 alerts" in html and "Sign out" in html and "/admin" not in html)
check("the website's admin password does not open the mailbox",
      "Wrong password" in post(new_client(mb), "/login", {"pw": "correct horse"}).get_data(as_text=True))
site_cookie = w.get_cookie("session")
forged = new_client(mb)
forged.set_cookie("netmon_mailbox", site_cookie.value)
forged.set_cookie("session", site_cookie.value)
check("a website sign-in (its cookie) does not open the mailbox", get(forged, "/").status_code == 302)
local_mail.deliver("<script>alert(1)</script>", "<b>bold?</b>")
mid = local_mail.list_messages(1)[0]["id"]
html = get(t, f"/m/{mid}").get_data(as_text=True)
check("a message is shown as plain text (HTML inside it never runs)", "<script>alert(1)</script>" not in html
      and "&lt;script&gt;" in html and "&lt;b&gt;bold?&lt;/b&gt;" in html)
r = get(t, f"/m/{mid}/download")
check("a message downloads as an .eml file and the download is logged", r.status_code == 200
      and r.mimetype == "message/rfc822" and "attachment" in r.headers.get("Content-Disposition", "")
      and any(e["target"] == mid for e in audited("MAILBOX_DOWNLOAD")))
check("made-up message names give 404", get(t, "/m/users.json").status_code == 404
      and get(t, "/m/20990101-000000-000000/download").status_code == 404)
check("signing out needs the page's own token (CSRF)", t.post("/logout", data={"csrf": "wrong"}, base_url=HTTPS,
                                                               environ_overrides=LAN).status_code == 400)
with t.session_transaction(base_url=HTTPS) as s:
    s["last_action"] = time.time() - mail_web.IDLE - 5
r = get(t, "/?auto=1")
check("after 30 minutes without a click the session ends (the automatic refresh does not count)",
      r.status_code == 302 and "idle=1" in r.headers["Location"] and audited("MAILBOX_SESSION_TIMEOUT"))
u = new_client(mb)
post(u, "/login", {"pw": "judges-read-alerts"})
mail_web.save_password("a-new-mailbox-password")
check("a new mailbox password signs out every open mailbox session", get(u, "/").status_code == 302)
x = new_client(mb)
for _ in range(mail_web.LOCK_AFTER):
    post(x, "/login", {"pw": "guess"})
r = post(x, "/login", {"pw": "a-new-mailbox-password"})
check("5 wrong passwords lock that device out (even the right password waits)", "Too many attempts" in r.get_data(as_text=True)
      and audited("MAILBOX_LOGIN_LOCKED"))
check("the website does not share the mailbox page's session key", mb.secret_key != web.app.secret_key
      and mb.config["SESSION_COOKIE_NAME"] != web.app.config.get("SESSION_COOKIE_NAME", "session"))

# --- the tray's "Open mailbox" item -------------------------------------------------------------
import types, tray                                                    # noqa: E402
class _Item:
    def __init__(self, text, action, default=False, enabled=True):
        self.text, self.action, self.enabled = text, action, enabled
_fake = types.SimpleNamespace(MenuItem=_Item, Menu=lambda *items: [i for i in items if isinstance(i, _Item)])
_fake.Menu.SEPARATOR = None
_real, tray.pystray = tray.pystray, _fake
sent, box_on = [], [True]
menu = tray.Tray(sent.append, lambda: False, lambda: True, lambda: box_on[0])._menu()
tray.pystray = _real
box_item = next((i for i in menu if i.text == "Open mailbox"), None)
order = [i.text for i in menu if isinstance(i.text, str)]
check("the tray has Open mailbox right after Open web page",
      box_item is not None and order.index("Open mailbox") == order.index("Open web page") + 1)
box_item.action()
enabled_on = box_item.enabled(None)
box_on[0] = False
check("it sends the 'mailbox' command, and is greyed out while the mail server is off",
      sent == ["mailbox"] and enabled_on is True and box_item.enabled(None) is False)

# --- Settings refuses an outside mail server that is really a part of Network Monitor ----------
mcfg = dict(settings.DEFAULTS, smtp_user="me@example.com", mail_to="team@example.com", smtp_port=587)
check("'127.0.0.1:1725' as the mail server is refused: the port goes in the Port box",
      "Port box" in (mailer.problem_with(dict(mcfg, smtp_host="127.0.0.1:1725")) or ""))
check("this PC's own mailbox, mailbox page or web page port is refused as an outside mail server",
      all("not an outside mail server" in (mailer.problem_with(dict(mcfg, smtp_host=h, smtp_port=p)) or "")
          for h, p in [("127.0.0.1", 2525), ("localhost", 1725), ("127.0.0.1", 1717)]))
check("a real mail server, a local relay on 587 and an IPv6 address are still accepted",
      all(mailer.problem_with(dict(mcfg, smtp_host=h)) is None for h in ("smtp.gmail.com", "127.0.0.1", "fe80::1")))

# --- web addresses open through Explorer, so the browser does not run as administrator ----------
import service                                                        # noqa: E402
launched = []
_popen, _startfile = service.subprocess.Popen, getattr(service.os, "startfile", None)
service.subprocess.Popen = lambda args, **kw: launched.append(("explorer", args))
service.os.startfile = lambda p: launched.append(("startfile", p))
service.open_path("https://localhost:1725/")
service.open_path(tmp)
service.subprocess.Popen = _popen
if _startfile is None:
    del service.os.startfile
else:
    service.os.startfile = _startfile
check("a web address opens through explorer.exe; a folder still opens directly",
      launched[0][0] == "explorer" and launched[0][1][0].lower().endswith("explorer.exe")
      and launched[0][1][1] == "https://localhost:1725/" and launched[1] == ("startfile", tmp))

# --- build.bat's self-check of the new exe ------------------------------------------------------
import platform                                                       # noqa: E402
_system, platform.system = platform.system, lambda: "Windows"   # app.py exits on anything else
import app                                                            # noqa: E402
platform.system = _system
out = os.path.join(tmp, "check.txt")
app.check_build(out)
report = open(out, encoding="utf-8").read()
check("the build self-check loads cryptography and makes a certificate (what broke in the 3.15 exe)",
      "ok    HTTPS certificate (cryptography)" in report and "ok    mail server (aiosmtpd)" in report
      and "ok    mailbox page" in report)

local_mail.stop()
print("\nALL GOOD" if ok else "\nSOMETHING FAILED")
shutil.rmtree(tmp, ignore_errors=True)
raise SystemExit(0 if ok else 1)
