"""python -m pytest test_web_admin.py  - everything an admin can do on the web page. No nmap, no mail server, no network."""
import testenv                                                      # first: keeps the tests away from real data
import io, json, os, re, socket, ssl, time, unittest, urllib.request
from unittest import mock

import devices_io, discovery, engine_actions, engine_api, events, mailer, monitor, rules, scanflow, service, settings, shared, store, users, web
import test_device_ids

DEVICES = [("cam", "10.0.0.1"), ("router", "10.0.0.254")]


class Admin(unittest.TestCase):
    def setUp(self):
        testenv.clean()
        rules.forget()
        with shared.LOCK:
            shared.STATE.update(snaps={}, reports=[], scans={}, moves={}, busy={})
        engine_actions.FIND.update(state="idle", result=None, problem="")
        consent = mock.patch.object(service, "CONSENT_FILE", os.path.join(testenv.TMP, "scan_consent.txt"))
        consent.start()
        self.addCleanup(consent.stop)
        events.init(testenv.TMP, monitor.get_all_incidents)
        service.write_devices(DEVICES)
        self.svc = engine_api.API.svc = service.Service(dict(settings.DEFAULTS))
        testenv.password_is_enough()
        users.save("admin", "correct horse", "admin")
        self.c = web.app.test_client()
        self.csrf = re.search(r'name="csrf" value="(\w+)"', self.c.get("/login").get_data(as_text=True))[1]
        self.c.post("/login", data={"csrf": self.csrf, "user": "admin", "pw": "correct horse"})
        self.csrf = re.search(r'data-csrf="(\w+)"', self.c.get("/").get_data(as_text=True))[1]

    def test_quitting_during_a_restart_of_the_web_page_leaves_nothing_running(self):
        """A web server that starts after stop() would keep the program alive for ever."""
        self.svc.web_page = "here"
        with mock.patch.object(web, "start") as started:
            self.svc.restart_web(after=0.05)
            self.svc.stop()
            time.sleep(0.2)
            self.assertFalse(started.called)
            in_start = mock.Mock(side_effect=lambda cfg: self.svc.stop())       # quit exactly while it starts
            self.svc.stopping.clear()
            with mock.patch.object(web, "start", in_start), mock.patch.object(web, "stop") as stopped:
                self.svc.restart_web(after=0)
                time.sleep(0.2)
            self.assertEqual(stopped.call_count, 3)                              # before, by stop(), and again after the start

    def tearDown(self):
        self.svc.stopping.set()
        events.JOURNAL = None

    def get(self, path):
        """The data behind a page."""
        r = self.c.get(path)
        self.assertEqual(r.status_code, 200, path)
        return r.get_json()

    def post(self, path, status=200, **form):
        """Presses a button. Returns the text that the admin sees."""
        r = self.c.post(path, data=dict(form, csrf=self.csrf))
        self.assertEqual(r.status_code, status, r.get_data(as_text=True)[-600:])
        return r.get_json()["note" if status == 200 else "error"]

    def file(self, text, name="list.csv"):
        return io.BytesIO(text if isinstance(text, bytes) else text.encode()), name

    def audited(self, action):
        with open(events.JOURNAL.path, encoding="utf-8") as f:
            return [e for e in map(json.loads, f) if e["action"] == action]

    def test_everything_a_page_asks_for_is_there(self):
        for path in ("/api/net", "/api/history", "/api/settings", "/api/found", "/api/device?name=cam"):
            self.assertIsInstance(self.get(path), dict)
        self.assertEqual(self.c.get("/api/device?name=nobody").status_code, 409)
        page = self.c.get("/").get_data(as_text=True)
        files = re.findall(r'(?:src|href)="(/[^"]+)"', page)
        self.assertEqual({f"/js/{name}" for name in web.SCRIPTS}, {f for f in files if f.startswith("/js/")})
        for path in files:
            self.assertEqual(self.c.get(path).status_code, 200, path)
        self.assertEqual(len(re.findall(r'<form[^>]*method="post"', page)), page.count('name="csrf"'))
        self.assertNotRegex(page, r"<script(?![^>]* src=)|\son\w+=")                             # the browser refuses scripts inside the page

    def test_only_our_own_files_can_be_read(self):
        for path in ("/js/web.py", "/js/..%2fweb.py", "/js/..%5cweb.py", "/js/app.html", "/js/%2e%2e%2fsettings.json"):
            self.assertEqual(self.c.get(path).status_code, 404, path)

    def test_every_address_the_page_uses_exists(self):
        rules_ = {r.rule for r in web.app.url_map.iter_rules()}
        text = "".join(web.read_asset(name) for name in web.SCRIPTS)
        used = set(re.findall(r'"(/(?:admin|api)/[\w/.-]+)"', text))
        self.assertGreater(len(used), 20)
        self.assertEqual(used - rules_, set())
        self.assertEqual({r for r in rules_ if r.startswith(("/admin/", "/api/")) and "<" not in r and f'"{r}"' not in text}, set())

    def test_old_addresses_lead_to_the_new_page(self):
        for path in ("/devices", "/admin/dashboard", "/admin/scans", "/admin/incidents", "/admin/find", "/admin/rules", "/admin/log", "/admin/settings", "/admin/users"):
            r = self.c.get(path)
            self.assertEqual((r.status_code, r.headers["Location"][:3]), (302, "/#/"), path)

    def test_a_viewer_sees_only_what_is_up_or_down(self):
        users.save("viewer", "battery staple", "viewer")
        c = web.app.test_client()
        token = re.search(r'name="csrf" value="(\w+)"', c.get("/login").get_data(as_text=True))[1]
        c.post("/login", data={"csrf": token, "user": "viewer", "pw": "battery staple"})
        self.assertEqual(set(c.get("/api/net").get_json()["rows"][0]), {"name", "status", "time"})
        self.assertNotIn("10.0.0", c.get("/api/net").get_data(as_text=True))
        for path in ("/api/history", "/api/settings", "/api/found", "/api/device?name=cam", "/admin/incidents.csv"):
            self.assertEqual(c.get(path).status_code, 403, path)
        token = re.search(r'data-csrf="(\w+)"', c.get("/").get_data(as_text=True))[1]
        for path in (r.rule for r in web.app.url_map.iter_rules() if "POST" in r.methods and r.rule.startswith("/admin/")):
            self.assertEqual(c.post(path, data={"csrf": token}).status_code, 403, path)

    def test_every_change_needs_the_token(self):
        paths = [r.rule for r in web.app.url_map.iter_rules() if "POST" in r.methods]
        self.assertGreater(len(paths), 18)
        for path in paths:
            self.assertEqual(self.c.post(path, data={"csrf": "wrong"}).status_code, 400, path)

    def test_pause_and_resume(self):
        self.assertIn("Nothing is checked", self.post("/admin/pause", paused="yes"))
        self.assertTrue(self.svc.paused)
        self.post("/admin/pause", paused="no")
        self.assertFalse(self.svc.paused)
        self.assertEqual(self.audited("MONITORING_PAUSED")[0]["actor"], "web:admin")

    def test_scanning_needs_a_clear_yes(self):
        self.assertFalse(self.get("/api/net")["status"]["consent"])
        self.post("/admin/allow-scans", status=409)
        self.assertFalse(self.svc.has_consent())
        self.post("/admin/deep-scan", status=409)
        self.post("/admin/find", status=409, what="start")
        self.assertIn("Scanning is allowed", self.post("/admin/allow-scans", agree="yes"))
        self.assertTrue(self.svc.has_consent())
        self.assertEqual(self.audited("SCAN_CONSENT_ACCEPTED")[0]["actor"], "web:admin")

    def test_deep_scan_only_for_devices_in_the_list(self):
        self.svc.give_consent("test")
        self.svc.scans = mock.Mock()
        self.svc.scans.deep.side_effect = len
        self.post("/admin/deep-scan", name="cam")
        self.post("/admin/deep-scan")
        self.post("/admin/deep-scan", name="8.8.8.8")
        self.assertEqual([c[0][0] for c in self.svc.scans.deep.call_args_list], [["cam"], ["cam", "router"]])

    def test_accept_as_normal(self):
        for ports in ((80,), (80, 8000)):
            result = test_device_ids.run("cam", "10.0.0.1", ports=ports)
        with shared.LOCK:
            shared.STATE["scans"] = {"cam": {"Quick": result, "Deep": None, "UDP": None}}
            shared.STATE["reports"] = monitor.get_incident_reports()
        self.assertEqual(test_device_ids.types("cam"), ["New open port (port 8000)"])
        self.assertEqual(self.get("/api/device?name=cam")["shown"]["scan_type"], "Quick")
        self.assertEqual([p["sort"] for p in self.get("/api/net")["rows"][0]["problems"]], ["change"])
        self.assertIn("treated as normal", self.post("/admin/accept", name="cam", kind="Quick"))
        self.assertEqual(test_device_ids.types("cam"), [])
        self.post("/admin/accept", status=409, name="router", kind="Quick")

    def test_device_list_files(self):
        self.assertIn("1 device in the list now", self.post("/admin/devices/upload", file=self.file("device_name,ip_address\nnew,10.0.0.7\n")))
        self.assertEqual(self.svc.devices, [("new", "10.0.0.7")])
        text = self.post("/admin/devices/upload", status=409, file=self.file("device_name,ip_address\nx,not-an-ip\n"))
        self.assertIn("Line 2", text)
        self.post("/admin/devices/upload", status=409, file=self.file(b"\xff\xfe\x00"))
        self.post("/admin/devices/upload", status=409)
        self.post("/admin/devices/empty", status=409)
        self.assertEqual(self.svc.devices, [("new", "10.0.0.7")])
        self.post("/admin/devices/empty", agree="yes")
        self.assertEqual(self.svc.devices, [])
        first = devices_io.list_backups()[-1]
        self.post("/admin/devices/restore", name=first)
        self.assertEqual(self.svc.devices, DEVICES)
        for name in ("../../settings.json", "..\\netmon.db", "C:\\Windows\\win.ini", ""):
            self.post("/admin/devices/restore", status=409, name=name)
            self.post("/admin/rules/restore", status=409, name=name)
        self.assertEqual([n for n in os.listdir(testenv.TMP) if n.endswith(".upload")], [])

    def test_find_devices(self):
        self.svc.give_consent("test")
        found = {"network": "10.0.0.0/24", "devices": [
            {"ip": "10.0.0.1", "hostname": "", "vendor": "", "type": "x"},                         # already in the list
            {"ip": "10.0.0.9", "hostname": "tv", "vendor": "<script>alert(1)</script>", "type": "TV"}]}
        with mock.patch.object(discovery, "discover", return_value=found):
            self.post("/admin/find", what="start")
            for _ in range(50):
                if engine_actions.FIND["state"] == "done":
                    break
                time.sleep(0.02)
        result = self.get("/api/found")
        self.assertEqual((result["network"], [d["ip"] for d in result["found"]]), ("10.0.0.0/24", ["10.0.0.9"]))
        self.post("/admin/find/add", status=409)
        self.post("/admin/find/add", tick="0", name0="tv", ip0="10.0.0.9")
        self.assertEqual(self.svc.devices, DEVICES + [("tv", "10.0.0.9")])

    def test_rules(self):
        head = ",".join(rules.COLUMNS)
        row = {c: "text" for c in rules.COLUMNS} | {"port": "50123", "risk": "High", "opens_incident": "yes"}
        before = rules.count()
        self.assertIn("1 added", self.post("/admin/rules/upload", file=self.file(head + "\n" + ",".join(row[c] for c in rules.COLUMNS) + "\n")))
        self.assertEqual(rules.count(), before + 1)
        self.assertIn("Row 1", self.post("/admin/rules/upload", status=409, file=self.file("wrong,header\n1,2\n")))
        self.post("/admin/rules/restore", name=rules.list_backups()[-1]["name"])
        self.assertEqual(rules.count(), before)
        self.assertEqual(self.audited("RULES_UPLOADED")[0]["actor"], "web:admin")

    MAIL = {"smtp_host": "smtp.example.com", "smtp_port": "587", "smtp_security": "starttls", "smtp_user": "me@example.com",
            "mail_from": "", "mail_to": "you@example.com", "web_port": "1717", "web_bind": "all", "web_https": "on", "tray_popups": "on"}

    def test_settings(self):
        self.post("/admin/settings", what="save", smtp_password="mail-pw-123", email_enabled="on", **self.MAIL)
        self.assertEqual((settings.load()["smtp_host"], settings.load()["smtp_password"], settings.load()["email_enabled"]),
                         ("smtp.example.com", "mail-pw-123", True))
        self.assertNotIn("mail-pw-123", json.dumps(self.get("/api/settings")))
        self.assertTrue(self.get("/api/settings")["settings"]["saved"]["smtp_password"])
        self.assertNotIn("mail-pw-123", json.dumps(self.audited("SETTINGS_CHANGED")))
        self.post("/admin/settings", what="save", **dict(self.MAIL, mail_to="other@example.com"))
        self.assertEqual(settings.load()["smtp_password"], "mail-pw-123")                          # empty = keep it
        for bad in ({"web_port": "80"}, {"web_port": "x"}, {"web_bind": "everywhere"}, {"smtp_port": "0", "email_enabled": "on"}):
            self.post("/admin/settings", status=409, what="save", **dict(self.MAIL, **bad))
            self.assertEqual((settings.load()["web_port"], settings.load()["web_bind"]), (1717, "all"), bad)
        self.assertEqual(settings.load()["mail_to"], "other@example.com")

    def test_the_mail_password_is_not_sent_to_another_server(self):
        self.post("/admin/settings", what="save", smtp_password="mail-pw-123", **self.MAIL)
        sent = []
        with mock.patch.object(mailer, "send_test", side_effect=lambda cfg: sent.append(cfg)):
            for changed in ({"smtp_host": "evil.example.net"}, {"smtp_port": "2500"}, {"smtp_security": "none"}):
                for form in ({"what": "test"}, {"what": "save", "email_enabled": "on"}):
                    self.assertIn("type the mail password again", self.post("/admin/settings", status=409, **form, **dict(self.MAIL, **changed)))
            self.assertEqual(sent, [])
            self.assertIn("Sent to you@example.com", self.post("/admin/settings", what="test", **self.MAIL))
        self.assertEqual(settings.load()["smtp_host"], "smtp.example.com")

    def test_old_mail_settings_do_not_block_the_page_while_email_is_off(self):
        """The saved password is forgotten instead, so nobody else's server can get it later."""
        self.post("/admin/settings", what="save", smtp_password="mail-pw-123", **self.MAIL)
        self.assertIn("Saved.", self.post("/admin/settings", what="save", **dict(self.MAIL, smtp_user="", smtp_host="evil.example.net")))
        self.assertEqual((settings.load()["smtp_host"], settings.load()["smtp_password"]), ("evil.example.net", ""))

    def test_the_address_of_the_removed_mailbox_is_forgotten(self):
        mine = {"email_enabled": True, "smtp_user": "admin", "smtp_password": "old", "mail_from": "admin@noreply", "mail_to": "me@example.com"}
        for host, port in (("127.0.0.1:1725", 587), ("localhost", 1725), ("127.0.0.1:2525", 587)):
            store.db.put("settings", dict(mine, smtp_host=host, smtp_port=port))
            cfg = settings.load()
            self.assertEqual([cfg[k] for k in ("email_enabled", "smtp_host", "smtp_port", "smtp_user", "smtp_password", "mail_from", "mail_to")],
                             [False, "", 587, "", "", "", "me@example.com"], host)
        for host, port in (("smtp.gmail.com", 587), ("127.0.0.1", 25), ("mail.example.com", 1725)):          # real ones stay
            store.db.put("settings", dict(mine, smtp_host=host, smtp_port=port))
            self.assertEqual((settings.load()["smtp_host"], settings.load()["smtp_password"]), (host, "old"))

    def test_only_listed_settings_can_change(self):
        token = engine_api.API.call({"do": "login", "args": {"user": "admin", "pw": "correct horse"}, "ip": "127.0.0.1"})["ok"]["token"]
        for values in ({"smtp_password": "x"}, {"batch": False}, {"web_port": True}, {"web_https": "no"}, {"made_up": 1}):
            answer = engine_api.local({"do": "save_settings", "args": {"values": values}, "token": token, "ip": "127.0.0.1"})
            self.assertIn("cannot be used", answer["error"], values)

    def test_a_new_port_and_a_new_certificate_are_used_without_a_restart(self):
        def free():
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                return s.getsockname()[1]
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        first, second = free(), free()
        self.svc.cfg.update(web_port=first, web_bind="local")
        self.svc.web_page = "here"
        self.svc.start_web()
        try:
            real = self.svc.restart_web
            with mock.patch.object(self.svc, "restart_web", lambda after=0: real(after=0.05)):
                self.post("/admin/settings", what="save", **dict(self.MAIL, web_port=str(second), web_bind="local"))
            for _ in range(60):
                try:
                    status = urllib.request.urlopen(f"https://127.0.0.1:{second}/logo.png", context=context, timeout=3).status
                    break
                except OSError:
                    time.sleep(0.1)
            self.assertEqual(status, 200)
            with self.assertRaises(OSError):
                urllib.request.urlopen(f"https://127.0.0.1:{first}/logo.png", context=context, timeout=2)
        finally:
            web.stop()
        before = web.certificate_fingerprint()
        self.post("/admin/certificate")
        self.assertNotEqual(web.certificate_fingerprint(), before)
        self.assertEqual(len(self.audited("CERTIFICATE_RENEWED")), 1)

    def test_the_log_page(self):
        monitor.create_incident("cam", "10.0.0.1", monitor.now())
        self.assertIn("are fine", self.post("/admin/log/check"))
        anchor = events.head()
        self.assertIn("nothing up to that email was changed", self.post("/admin/log/anchor", anchor=anchor))
        self.assertIn("not found", self.post("/admin/log/anchor", anchor="#9 deadbeef"))
        import sqlite3
        other = sqlite3.connect(store.db.path)
        other.execute("UPDATE incidents SET severity = 'Low'")
        other.commit()
        other.close()
        self.assertIn("1 problem found", self.post("/admin/log/check"))
        self.assertIn("'severity' was changed outside", self.get("/api/settings")["log"]["problems"][0])
        self.assertFalse(self.get("/api/net")["status"]["log_ok"])
        self.post("/admin/log/accept", status=409, seen="1")
        self.post("/admin/log/accept", status=409, seen="7", agree="yes")
        self.assertIn("Accepted", self.post("/admin/log/accept", seen="1", agree="yes"))
        self.assertIn("are fine", self.post("/admin/log/check"))
        self.assertEqual((self.audited("INTEGRITY_ACCEPTED")[0]["actor"], self.audited("INTEGRITY_ACCEPTED")[0]["source"]), ("web:admin", "web"))


if __name__ == "__main__":
    unittest.main()
