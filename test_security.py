"""python test_security.py  - checks the version 4 security changes. No network, no nmap and no window needed.

NM-SEC-01  one running copy per folder, one fixed web port (no jumping to 1718)
NM-SEC-02  HTTPS, admin pages only over HTTPS (or on this PC), secure cookies, session end on password change / idle
NM-SEC-03  spreadsheet formulas in CSV files are turned into plain text
NM-SEC-04  tamper-evident journal: incident events, audit events, CSV check, anchors
"""
import csv, json, os, shutil, socket, ssl, subprocess, sys, tempfile, time, urllib.request

import monitor, shared

tmp = tempfile.mkdtemp()
here = os.path.dirname(os.path.abspath(__file__))
monitor.INCIDENT_FILE = os.path.join(tmp, "incident_reports.csv")
monitor.ARCHIVE_FILE = os.path.join(tmp, "incident_archive.csv")
monitor.LOG_FILE = os.path.join(tmp, "monitor_log.txt")
monitor.CSV_LOG = os.path.join(tmp, "monitor_log.csv")
monitor.LOG_DIR = os.path.join(tmp, "logs")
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


# ---------------------------------------------------------------- NM-SEC-01
print("-- NM-SEC-01 one running copy, one port")
from single_instance import AlreadyRunning, SingleInstance       # noqa: E402

holder = subprocess.Popen([sys.executable, "-c",
                           "import sys, time; sys.path.insert(0, sys.argv[1]); from single_instance import SingleInstance;"
                           "lock = SingleInstance(sys.argv[2]).acquire(); print('held', flush=True); time.sleep(20)",
                           here, tmp], stdout=subprocess.PIPE, text=True)
holder.stdout.readline()
try:
    SingleInstance(tmp).acquire()
    refused = False
except AlreadyRunning:
    refused = True
check("a second copy is refused while the first runs", refused)
holder.kill()
holder.wait()
lock = SingleInstance(tmp).acquire()
check("after a crash the lock is free again (no stale lock)", lock is not None)

import web                                                          # noqa: E402
web.USERS_FILE = os.path.join(tmp, "users.json")
web.ACTION_LOG = os.path.join(tmp, "admin_actions.log")
web.CERT_FILE = os.path.join(tmp, "web_cert.pem")
web.CERT_KEY_FILE = os.path.join(tmp, "web_key.pem")
cfg = {"web_port": free_port(), "web_https": True, "web_bind": "local"}
busy = socket.socket()
busy.bind(("127.0.0.1", cfg["web_port"]))
busy.listen()
web.start(cfg)
check("a busy port leaves the web page off with a clear message, no other port is tried",
      shared.WEB["port"] is None and shared.WEB["busy"] and f"port {cfg['web_port']}" in shared.WEB["error"])
busy.close()

# ---------------------------------------------------------------- NM-SEC-02
print("-- NM-SEC-02 HTTPS")
shared.WEB.update(port=None, busy=False, error="")
cfg["web_port"] = free_port()
web.start(cfg)
time.sleep(0.5)
check("the web page starts with HTTPS on the chosen port", shared.WEB["port"] == cfg["web_port"]
      and shared.WEB["scheme"] == "https" and shared.web_url().startswith("https://localhost:"))
ctx = ssl.create_default_context()
ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
with socket.create_connection(("127.0.0.1", cfg["web_port"]), timeout=5) as raw:
    with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
        version = tls.version()
check("TLS 1.2 or newer is used", version in ("TLSv1.2", "TLSv1.3"))
old = ssl.create_default_context()
old.check_hostname, old.verify_mode = False, ssl.CERT_NONE
try:
    old.minimum_version = old.maximum_version = ssl.TLSVersion.TLSv1_1
    with socket.create_connection(("127.0.0.1", cfg["web_port"]), timeout=5) as raw:
        old.wrap_socket(raw, server_hostname="localhost")
    tls11 = True
except (ssl.SSLError, OSError, ValueError):
    tls11 = False
check("TLS 1.1 is refused", not tls11)
resp = urllib.request.urlopen(f"https://127.0.0.1:{cfg['web_port']}/favicon.ico", context=ctx, timeout=5)
check("the page answers over HTTPS with the security headers (and no HSTS)",
      resp.status == 200 and resp.headers.get("Referrer-Policy") == "no-referrer"
      and resp.headers.get("X-Frame-Options") == "DENY" and "Strict-Transport-Security" not in resp.headers)
real_stderr, sys.stderr = sys.stderr, None                  # like the windowed .exe, which has no console
for _ in range(2):                                            # a client that drops the TLS connection...
    with socket.create_connection(("127.0.0.1", cfg["web_port"]), timeout=5) as raw:
        raw.sendall(b"GET / HTTP/1.0\r\n\r\n")            # ... or speaks plain HTTP to the HTTPS port
time.sleep(0.5)
try:
    with socket.create_connection(("127.0.0.1", cfg["web_port"]), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
            still_up = tls.version() is not None
except OSError:
    still_up = False
sys.stderr = real_stderr
check("without a console, a dropped or plain-HTTP connection does not stop the web page", still_up)
fp = web.certificate_fingerprint()
web.tls_cert.ensure_certificate(web.CERT_FILE, web.CERT_KEY_FILE)
check("the certificate is made once and reused (same fingerprint)", fp and web.certificate_fingerprint() == fp)
if os.name == "posix":
    check("only the program's user can read the private key", oct(os.stat(web.CERT_KEY_FILE).st_mode & 0o777) == "0o600")

web.save_user("admin", "correct horse", "admin")
web.save_user("viewer", "battery staple", "viewer")
LAN = {"REMOTE_ADDR": "192.168.1.20"}


def client():
    c = web.app.test_client()
    with c.session_transaction() as s:
        s["csrf"] = "t" * 32
    return c


web.app.config["SESSION_COOKIE_SECURE"] = False       # as when HTTPS is turned off in Settings
c = client()
r = c.post("/login", data={"csrf": "t" * 32, "user": "admin", "pw": "correct horse"}, environ_overrides=LAN)
check("over plain HTTP from another PC, admin sign-in is refused", r.status_code == 200
      and "Admin sign-in needs HTTPS" in r.get_data(as_text=True))
check("... and the login page says it is viewer-only", "Viewer sign-in only" in c.get("/login", environ_overrides=LAN).get_data(as_text=True))
v = client()
v.post("/login", data={"csrf": "t" * 32, "user": "viewer", "pw": "battery staple"}, environ_overrides=LAN)
check("a viewer can still sign in over HTTP", v.get("/", environ_overrides=LAN).status_code == 200)
web.app.config["SESSION_COOKIE_SECURE"] = True        # HTTPS on (the default)
a = client()
r = a.post("/login", data={"csrf": "t" * 32, "user": "admin", "pw": "correct horse"}, base_url="https://localhost",
           environ_overrides=LAN)
cookie = r.headers.get("Set-Cookie", "")
check("over HTTPS the admin signs in; the cookie is Secure, HttpOnly and SameSite=Strict",
      r.status_code == 302 and "Secure" in cookie and "HttpOnly" in cookie and "SameSite=Strict" in cookie)
check("admin pages work over HTTPS", a.get("/admin/devices", base_url="https://localhost", environ_overrides=LAN).status_code == 200)
check("the same admin pages are refused over plain HTTP from another PC",
      a.get("/admin/devices", environ_overrides=LAN).status_code in (302, 403))
web.app.config["SESSION_COOKIE_SECURE"] = False
h = client()
h.post("/login", data={"csrf": "t" * 32, "user": "admin", "pw": "correct horse"})          # on this PC (localhost)
check("an admin session cannot use admin pages over plain HTTP from another PC (403)",
      h.get("/admin/devices", environ_overrides=LAN).status_code == 403)
check("on this PC itself admin pages still work over HTTP (localhost never crosses the network)",
      h.get("/admin/devices").status_code == 200)
web.app.config["SESSION_COOKIE_SECURE"] = True
with a.session_transaction(base_url="https://localhost") as s:
    s["last_action"] = time.time() - web.ADMIN_IDLE - 5
r = a.get("/admin/devices?auto=1", base_url="https://localhost", environ_overrides=LAN)
check("an admin idle for 15 minutes is signed out (the auto refresh does not count)",
      r.status_code == 302 and "/login" in r.headers["Location"])
b = client()
b.post("/login", data={"csrf": "t" * 32, "user": "admin", "pw": "correct horse"}, base_url="https://localhost",
       environ_overrides=LAN)
web.save_user("admin", "a new long password", "admin")
r = b.get("/admin/devices", base_url="https://localhost", environ_overrides=LAN)
check("changing a password ends that user's other sessions", r.status_code == 302 and "/login" in r.headers["Location"])

# ---------------------------------------------------------------- NM-SEC-03
print("-- NM-SEC-03 CSV formulas")
import csv_safe                                                      # noqa: E402
for payload in ("=1+1", "+1+1", "-1+1", "@SUM(1+1)", "\t=1+1", "\r=1+1", '=HYPERLINK("https://example.com","x")'):
    if csv_safe.csv_safe(payload) != "'" + payload or csv_safe.csv_unsafe(csv_safe.csv_safe(payload)) != payload:
        check(f"formula {payload!r} is neutralised and comes back unchanged", False)
check("every formula payload is neutralised and reads back unchanged", True)
check("normal text, numbers and apostrophes are kept exactly",
      csv_safe.csv_safe("router") == "router" and csv_safe.csv_safe(-5) == -5
      and csv_safe.csv_unsafe(csv_safe.csv_safe("'quoted")) == "'quoted")

# ---------------------------------------------------------------- NM-SEC-04 (and NM-SEC-03 in the incident files)
print("-- NM-SEC-04 tamper-evident journal")
import events, keystore                                              # noqa: E402
keystore.keyring = None                     # this test uses the owner-only key file, not the OS keyring
monitor.create_incident("old-dev", "10.0.0.9", monitor.now())       # an incident from before the journal
problems = events.init(tmp, monitor.get_all_incidents)
check("the journal starts and imports the incidents that already existed", problems == [] and events.JOURNAL.seq == 1)
iid = monitor.create_incident("cam", "10.0.0.5", monitor.now(), details="=HYPERLINK(\"https://example.com\",\"x\")",
                              incident_type="Risky service open (port 23)", severity="High", found_by="Quick")
monitor.resolve_incident("cam", monitor.now(), None, "Risky service open (port 23)")
with open(monitor.INCIDENT_FILE, encoding="utf-8") as f:
    raw = f.read()
check("the incident file stores the formula as plain text", "'=HYPERLINK" in raw)
check("... and the app reads it back unchanged",
      any(r["details"].startswith("=HYPERLINK") for r in monitor.get_incident_reports()))
with open(events.JOURNAL.path, encoding="utf-8") as f:
    actions = [json.loads(line)["action"] for line in f]
check("opening and resolving an incident are both in the journal",
      actions[-2:] == ["INCIDENT_OPENED", "INCIDENT_RESOLVED"])
check("the check finds nothing wrong after normal work", events.run_check(monitor.get_all_incidents) == [])
anchor = events.head()

rows = list(csv.DictReader(open(monitor.INCIDENT_FILE, encoding="utf-8")))
rows[0]["resolved_at"] = "2020-01-01 00:00:00"
with open(monitor.INCIDENT_FILE, "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=monitor.FIELDS)
    w.writeheader()
    w.writerows(rows)
problems = events.run_check(monitor.get_all_incidents)
check("a row edited outside the app is found, with the incident and the field",
      any(rows[0]["incident_id"] in p and "resolved_at" in p for p in problems))
events.accept_current(monitor.get_all_incidents, "desktop:test", problems)
check("after an admin accepts the files, the check is clean again", events.run_check(monitor.get_all_incidents) == [])
check("an anchor from an earlier email is still in the chain", events.check_anchor(anchor))
check("a made-up anchor is not", not events.check_anchor("#2 deadbeef"))

events.audit("LOGIN_FAILED", "web:unknown user", "web 192.168.1.20", result="fail")
lines = open(events.JOURNAL.path, encoding="utf-8").read().splitlines()
check("audit events are in the same chain", json.loads(lines[-1])["action"] == "LOGIN_FAILED")
check("no password is ever written to the journal",
      not any(pw in "\n".join(lines) for pw in ("correct horse", "battery staple", "a new long password")))
edited = json.loads(lines[2])
edited["target"] = "someone-else"
lines[2] = json.dumps(edited, sort_keys=True)
with open(events.JOURNAL.path, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
problems, _, _ = events.journal.verify(events.JOURNAL.path, events.JOURNAL.key)
check("an edited journal line is detected", any("line 3" in p for p in problems))

shared.WEB.pop("server").stop()                     # as Service.stop() does when the app quits
print("\nALL GOOD" if ok else "\nSOMETHING FAILED")
shutil.rmtree(tmp, ignore_errors=True)
raise SystemExit(0 if ok else 1)
