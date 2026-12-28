"""Email alerts, the tray icon, settings, the monitor without a window and the Windows parts (ping, arp -a).
No network, no nmap, no mail server and no window needed."""
import testenv
import ipaddress, json, os, smtplib, subprocess, threading

from PIL import Image

import app, discovery, engine_api, mailer, monitor, service, settings, shared, store, tray, users
from testenv import TMP as tmp

good = dict(settings.DEFAULTS, email_enabled=True, smtp_host="smtp.example.com", smtp_user="me@example.com",
            smtp_password="pw", mail_to="a@example.com; b@example.com")


def test_settings(check):
    cfg = settings.load()
    check("no saved settings gives the defaults", cfg == settings.DEFAULTS)
    store.db.put("settings", {"smtp_port": 99999, "smtp_security": "magic", "email_enabled": "yes", "mail_to": "a@b.example", "junk": 1})
    cfg = settings.load()
    check("bad values are replaced, unknown keys ignored", cfg["smtp_port"] == 587 and cfg["smtp_security"] == "starttls"
          and cfg["email_enabled"] is False and cfg["mail_to"] == "a@b.example" and "junk" not in cfg)
    cfg.update(email_enabled=True, smtp_host="mail.example.com", mail_to="a@example.com")
    settings.save(cfg)
    check("settings are saved and read back", settings.load()["smtp_host"] == "mail.example.com")


def test_email_alerts(check):
    check("good settings have no problem", mailer.problem_with(good) is None)
    check("missing server is reported", "SMTP host" in mailer.problem_with(dict(good, smtp_host="")))
    check("bad address is reported", "not a valid" in mailer.problem_with(dict(good, mail_to="a@example.com, nobody")))
    check("two recipients are read", mailer.recipients(good["mail_to"]) == ["a@example.com", "b@example.com"])

    sent = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=None, context=None):
            self.host, self.port = host, port
            if host == "down.example.com":
                raise ConnectionRefusedError(10061, "refused")

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def ehlo(self):
            pass

        def starttls(self, context=None):
            sent.append("starttls")

        def login(self, user, pw):
            if pw != "pw" and pw != "from-env":
                raise smtplib.SMTPAuthenticationError(535, b"bad")
            sent.append(("login", user, pw))

        def send_message(self, msg):
            sent.append(msg)

    real_smtp = smtplib.SMTP
    smtplib.SMTP = FakeSMTP
    check("a test email is sent with STARTTLS and login", mailer.send_test(good) is None and "starttls" in sent
          and ("login", "me@example.com", "pw") in sent)
    msg = [m for m in sent if hasattr(m, "get_content")][-1]
    check("it goes to both recipients", msg["To"] == "a@example.com, b@example.com" and msg["From"] == "me@example.com")
    check("a wrong password gives a plain-English reason", "app password" in mailer.send_test(dict(good, smtp_password="x")))
    check("a server that is down gives a plain-English reason", "Cannot connect" in mailer.send_test(dict(good, smtp_host="down.example.com")))
    os.environ["NETMON_SMTP_PASSWORD"] = "from-env"
    sent.clear()
    mailer.send_test(dict(good, smtp_password=""))
    check("the password can come from NETMON_SMTP_PASSWORD", ("login", "me@example.com", "from-env") in sent)
    del os.environ["NETMON_SMTP_PASSWORD"]

    problems = []
    stop = threading.Event()
    cur = {"cfg": good}
    m = mailer.Mailer(lambda: cur["cfg"], problems.append, stop)
    sent.clear()
    row = {"device_name": "cam1", "ip_address": "10.0.0.5", "incident_type": "Risky service open (port 23)",
           "severity": "High", "details": "Telnet is open."}
    m.incident("opened", row)
    m.incident("opened", dict(row, incident_type="No ping response", details="No answer."))
    m.incident("resolved", row)                                   # email_resolved is off
    batch = []
    while not m.items.empty():
        batch.append(m.items.get())
    m.send_batch(batch)
    mails = [x for x in sent if hasattr(x, "get_content")]
    check("two incidents become ONE email", len(mails) == 1 and "2 alerts" in mails[0]["Subject"])
    body = mails[0].get_content()
    check("the email names the device, problem and severity", "cam1 (10.0.0.5): Risky service open (port 23)" in body and "HIGH" in body)
    check("resolved incidents are not emailed unless switched on", "RESOLVED" not in body)
    cur["cfg"] = dict(good, email_resolved=True)
    m.incident("resolved", row)
    check("... and are when switched on", not m.items.empty() and "RESOLVED" in m.items.get()[1])
    cur["cfg"] = dict(good, email_enabled=False)
    m.incident("opened", row)
    check("nothing is collected while email alerts are off", m.items.empty())
    mailer.RETRY_SECONDS = 0
    cur["cfg"] = dict(good, smtp_host="down.example.com")
    m.send_batch([(monitor.now(), "x")])
    check("a failed email is reported to the window", problems and "could not be sent" in problems[-1])
    smtplib.SMTP = real_smtp


def test_incident_alerts(check):
    heard = []
    monitor.LISTENERS.append(lambda event, r: heard.append((event, r["device_name"], r["incident_type"])))
    monitor.LISTENERS.append(lambda event, r: 1 / 0)               # a broken listener must not stop the monitor
    monitor.create_incident("pc1", "10.0.0.1", monitor.now())
    monitor.create_incident("pc1", "10.0.0.1", monitor.now())     # same issue: no second incident, no second alert
    monitor.resolve_incident("pc1", monitor.now())
    check("listeners hear opened and resolved, once each", heard == [("opened", "pc1", "No ping response"),
                                                                     ("resolved", "pc1", "No ping response")])
    monitor.LISTENERS.clear()


def test_service_without_a_window(check):
    service.write_devices([("cam1", "10.0.0.5"), ("pc2", "10.0.0.6")])
    svc = service.Service(dict(good))
    events = []
    svc.listeners.append(lambda kind, *d: events.append((kind,) + d))
    check("devices are read from the database", svc.devices == [("cam1", "10.0.0.5"), ("pc2", "10.0.0.6")])
    check("scans are off until allowed", not svc.has_consent() and svc.deep_scan(["cam1"]) == 0)
    svc.give_consent("test")
    check("--allow-scans / Yes writes the permission", svc.has_consent())
    svc.save_devices([("cam1", "10.0.0.5"), ("new", "10.0.0.9")])
    check("saving devices stores them and tells the window", service.load_devices()[0] == [("cam1", "10.0.0.5"), ("new", "10.0.0.9")]
          and ("devices",) in events)
    engine_api.API.svc = svc
    users.save("admin", "correct horse", "admin")
    testenv.password_is_enough()
    admin = {"ip": "127.0.0.1", "token": engine_api.local({"do": "login", "args": {"user": "admin", "pw": "correct horse"},
                                                           "ip": "127.0.0.1"})["ok"]["token"]}
    engine_api.local({"do": "save_devices", "args": {"devices": [("cam1", "10.0.0.5")]}, **admin})
    check("a device change from the web page is applied without a window", svc.devices == [("cam1", "10.0.0.5")])
    svc.events.put(("moved", "cam1", "10.0.0.5", "10.0.0.77", "AA:BB:CC:DD:EE:FF"))
    mail_items = svc.mailer.items
    svc.pump()
    check("a moved device waits for an admin and is emailed", "cam1" in svc.pending_moves()
          and any("MOVED?" in t for _, t in list(mail_items.queue)))
    engine_api.local({"do": "answer_move", "args": {"name": "cam1", "new_ip": "10.0.0.77", "yes": True}, **admin})
    check("a web admin can confirm the move without a window", svc.devices == [("cam1", "10.0.0.77")] and not svc.pending_moves())
    svc.events.put(("devices", [{"name": "cam1", "ip": "10.0.0.77", "status": "no_response", "time": monitor.now(),
                                 "prev_status": None, "prev_time": None, "incident": None}]))
    svc.pump()
    check("a status change is reported (printed in server mode)", ("status", "cam1", "10.0.0.77", "not_checked", "no_response") in events)
    monitor.LISTENERS.append(svc._on_incident)
    monitor.create_incident("cam1", "10.0.0.77", monitor.now())
    svc.pump()
    monitor.LISTENERS.clear()
    check("a new incident reaches the window (tray message) and the email queue",
          any(e[0] == "new" and e[1][0][0] == "opened" for e in events)
          and any("No ping response" in t for _, t in list(mail_items.queue)))
    answer = engine_api.local({"do": "export_incidents", **admin})
    check("export works without a window", answer["ok"].startswith("incident_id") and "cam1" in answer["ok"])


def test_tray(check):
    normal, alert = tray.make_icon(False), tray.make_icon(True)
    with Image.open(monitor.resource(os.path.join("web_assets", "logo.png"))) as source:
        expected = source.convert("RGBA").resize((64, 64), Image.Resampling.LANCZOS)
    check("tray normal icon matches the supplied brand", normal.tobytes() == expected.tobytes())
    check("tray alert preserves the logo and adds an alert badge",
          normal.getpixel((32, 32)) == alert.getpixel((32, 32)) and normal.tobytes() != alert.tobytes())
    small = tray.make_icon(False, 16)
    with Image.open(monitor.resource(os.path.join("web_assets", "logo_small.png"))) as source:
        simple = source.convert("RGBA").resize((16, 16), Image.Resampling.LANCZOS)
    check("16 px icon is the simpler drawing", small.tobytes() == simple.tobytes())
    check("the corners of the icon are transparent", normal.getpixel((0, 0))[3] == 0 and small.getpixel((0, 0))[3] == 0)
    check("program, browser tab and drawing are the same icon",
          open(monitor.resource("netmon.ico"), "rb").read() == open(monitor.resource(os.path.join("web_assets", "favicon.ico")), "rb").read()
          and Image.open(monitor.resource("netmon.ico")).convert("RGBA").tobytes() == tray.make_icon(False, 256).tobytes())
    ico_path = os.path.join(tmp, "netmon.ico")
    tray.save_ico(ico_path)
    ico = Image.open(ico_path)
    sizes = sorted(ico.info["sizes"])
    ico.size = (16, 16)
    tiny = ico.copy().convert("RGBA")
    check("icon file has every Windows size, and 16 px uses the supplied brand",
          sizes == [(z, z) for z in (16, 20, 24, 32, 40, 48, 64, 128, 256)]
          and tiny.tobytes() == tray.make_icon(False, 16).tobytes())
    if tray.pystray is not None:
        t = tray.Tray(lambda c: None, lambda: False, lambda: True)
        t.set_count(3)
        check("tray tooltip counts open incidents", t._title() == "Network Monitor: 3 open incidents")


def test_windows_parts(check):
    arp = ("\nInterface: 192.168.77.10 --- 0x7\n"
           "  Internet Address      Physical Address      Type\n"
           "  192.168.77.1          00-50-56-c0-00-02     dynamic\n"
           "  192.168.77.20         02-42-c0-a8-4d-14     dynamic\n"
           "  192.168.77.30         02-42-c0-a8-4d-1e     static\n"
           "  192.168.77.255        ff-ff-ff-ff-ff-ff     static\n"
           "  224.0.0.22            01-00-5e-00-00-16     static\n")
    real_run = discovery._run
    discovery._run = lambda cmd: arp if cmd == ["arp", "-a"] else ""
    found = discovery._arp(ipaddress.ip_network("192.168.77.0/24"))
    discovery._run = real_run
    check("MAC addresses are read from 'arp -a' (learned entries only)",
          [(d["ip"], d["mac"]) for d in found] == [("192.168.77.1", "00:50:56:C0:00:02"), ("192.168.77.20", "02:42:C0:A8:4D:14")])
    real_ips = discovery.local_ips
    discovery.local_ips = lambda: {"192.168.77.10"}
    check("a device on this PC's network counts as local, one behind a router does not",
          discovery.on_local_network("192.168.77.50") and not discovery.on_local_network("10.1.2.3"))
    discovery.local_ips = real_ips

    class FakePing:
        def __init__(self, code, out):
            self.returncode, self.stdout = code, out

    pings = []
    replies = iter([FakePing(0, "Reply from 10.0.0.5: bytes=32 time<1ms TTL=64"),
                    FakePing(0, "Reply from 10.0.0.1: Destination host unreachable."),
                    FakePing(1, "Request timed out.")])
    real_sub = subprocess.run
    subprocess.run = lambda cmd, **kw: (pings.append((cmd, kw)), next(replies))[1]
    answers = [monitor.check("10.0.0.5") for _ in range(3)]
    subprocess.run = real_sub
    check("ping uses the Windows command and hides its console window",
          pings[0][0] == ["ping", "-n", "1", "-w", "1000", "10.0.0.5"]
          and pings[0][1].get("creationflags") == subprocess.CREATE_NO_WINDOW)
    check("only a reply with TTL counts as reachable ('Destination host unreachable' does not)",
          answers == ["reachable", "no_response", "no_response"])


def test_the_web_page_is_not_a_mail_server(check):
    check("the port goes in its own box", "Port box" in (mailer.problem_with(dict(good, smtp_host="127.0.0.1:587")) or ""))
    check("the web page's own port is refused", "not a mail server" in (mailer.problem_with(dict(good, smtp_host="localhost", smtp_port=1717)) or ""))
    check("a real mail server, a local relay on 587 and an IPv6 address are accepted",
          all(mailer.problem_with(dict(good, smtp_host=h)) is None for h in ("smtp.gmail.com", "127.0.0.1", "fe80::1")))


def test_web_addresses_open_through_explorer(check):
    launched = []
    _popen, _startfile = service.subprocess.Popen, getattr(service.os, "startfile", None)
    service.subprocess.Popen = lambda args, **kw: launched.append(("explorer", args))
    service.os.startfile = lambda p: launched.append(("startfile", p))
    service.open_path("https://localhost:1717/")
    service.open_path(tmp)
    service.subprocess.Popen = _popen
    if _startfile is None:
        del service.os.startfile
    else:
        service.os.startfile = _startfile
    check("a web address opens through explorer.exe; a folder still opens directly",
          launched[0][0] == "explorer" and launched[0][1][0].lower().endswith("explorer.exe")
          and launched[0][1][1] == "https://localhost:1717/" and launched[1] == ("startfile", tmp))


def test_build_self_check(check):
    out = os.path.join(tmp, "check.txt")
    app.check_build(out)
    report = open(out, encoding="utf-8").read()
    check("the build self-check loads cryptography and makes a certificate (what broke in the 3.15 exe)",
          "ok    HTTPS certificate (cryptography)" in report and "ok    web page (Flask)" in report)
