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
        self.csrf = re.search(r'name="csrf" value="(\w+)"', self.c.get("/devices").get_data(as_text=True))[1]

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
        r = self.c.get(path)
        self.assertEqual(r.status_code, 200, path)
        return r.get_data(as_text=True)

    def post(self, path, status=200, **form):
        r = self.c.post(path, data=dict(form, csrf=self.csrf), follow_redirects=True)
        text = r.get_data(as_text=True)
        self.assertEqual(r.status_code, status, text[-600:])
        return text

    def file(self, text, name="list.csv"):
        return io.BytesIO(text if isinstance(text, bytes) else text.encode()), name

    def audited(self, action):
        with open(events.JOURNAL.path, encoding="utf-8") as f:
            return [e for e in map(json.loads, f) if e["action"] == action]

    def test_every_page_opens_and_every_form_has_its_token(self):
        for path in ("/devices", "/admin/dashboard", "/admin/scans", "/admin/incidents", "/admin/devices", "/admin/find", "/admin/rules",
                     "/admin/log", "/admin/settings", "/admin/users", "/admin/device/cam"):
            text = self.get(path)
            self.assertEqual(len(re.findall(r'<form[^>]*method="post"', text)), text.count('name="csrf"'), path)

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
        self.assertIn("Scanning is off", self.get("/devices"))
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
        self.assertEqual(test_device_ids.types("cam"), ["New open port (port 8000)"])
        self.assertIn("Accept the Quick scan", self.get("/admin/scans"))
        self.assertIn("treated as normal", self.post("/admin/accept", name="cam", kind="Quick"))
        self.assertEqual(test_device_ids.types("cam"), [])
        self.post("/admin/accept", status=409, name="router", kind="Quick")

    def test_device_list_files(self):
        self.assertIn("1 devices are monitored", self.post("/admin/devices/upload", file=self.file("device_name,ip_address\nnew,10.0.0.7\n")))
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
        text = self.get("/admin/find")
        self.assertIn("1 new on 10.0.0.0/24", text)
        self.assertNotIn("<script>", text)
        self.post("/admin/find", status=409)
        self.post("/admin/find", tick="0", name0="tv", ip0="10.0.0.9")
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
        self.assertNotIn("mail-pw-123", self.get("/admin/settings"))
        self.assertNotIn("mail-pw-123", json.dumps(self.audited("SETTINGS_CHANGED")))
        self.post("/admin/settings", what="save", **dict(self.MAIL, mail_to="other@example.com"))
        self.assertEqual(settings.load()["smtp_password"], "mail-pw-123")                          # empty = keep it
        for bad in ({"web_port": "80"}, {"web_port": "x"}, {"web_bind": "everywhere"}, {"smtp_port": "0", "email_enabled": "on"}):
            self.post("/admin/settings", what="save", **dict(self.MAIL, **bad))
            self.assertEqual((settings.load()["web_port"], settings.load()["web_bind"]), (1717, "all"), bad)
        self.assertEqual(settings.load()["mail_to"], "other@example.com")

    def test_the_mail_password_is_not_sent_to_another_server(self):
        self.post("/admin/settings", what="save", smtp_password="mail-pw-123", **self.MAIL)
        sent = []
        with mock.patch.object(mailer, "send_test", side_effect=lambda cfg: sent.append(cfg)):
            for changed in ({"smtp_host": "evil.example.net"}, {"smtp_port": "2500"}, {"smtp_security": "none"}):
                for form in ({"what": "test"}, {"what": "save", "email_enabled": "on"}):
                    self.assertIn("type the mail password again", self.post("/admin/settings", **form, **dict(self.MAIL, **changed)))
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
        self.assertIn("1 problem(s) found", self.post("/admin/log/check"))
        self.assertIn("&#39;severity&#39; was changed outside", self.get("/admin/log"))
        self.assertIn("log has a problem", self.get("/devices"))
        self.post("/admin/log/accept", status=409, seen="1")
        self.post("/admin/log/accept", status=409, seen="7", agree="yes")
        self.assertIn("Accepted", self.post("/admin/log/accept", seen="1", agree="yes"))
        self.assertIn("are fine", self.post("/admin/log/check"))
        self.assertEqual((self.audited("INTEGRITY_ACCEPTED")[0]["actor"], self.audited("INTEGRITY_ACCEPTED")[0]["source"]), ("web:admin", "web"))

    def test_the_back_link_stays_on_this_site(self):
        for referrer, back in (("http://localhost/admin/rules", "/admin/rules"), ("http://evil.example/x", "/"), ("http://localhost//evil.example", "/")):
            r = self.c.post("/admin/rules/upload", data={"csrf": self.csrf}, headers={"Referer": referrer})
            self.assertIn(f'href="{back}">Back', r.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
