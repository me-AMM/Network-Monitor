"""python -m pytest test_outside.py  - Telegram alerts and the heartbeat. A small HTTPS server on this PC plays both services."""
import testenv                                                      # first: keeps the tests away from real data
import http.server, json, os, ssl, tempfile, threading, time, unittest
from unittest import mock

import engine_actions, events, mailer, monitor, outside, service, settings, shared, test_web_admin, tls_cert

TOKEN = "123456789:" + "TEST-token_" * 3                            # made up, only the shape is right
ROW = {"device_name": "cam1", "ip_address": "10.0.0.5", "incident_type": "Risky service open (port 23)", "severity": "High",
       "details": "Telnet is open on 10.0.0.5."}


class PretendServer:
    """Remembers what it was sent. answer = (status, text, extra headers)."""
    def __init__(self, folder):
        self.got, self.answer = [], (200, '{"ok": true, "result": []}', {})
        me = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def reply(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                me.got.append((self.command, self.path, body))
                status, text, more = me.answer
                self.send_response(status)
                for k, v in (more | {"Content-Length": str(len(text.encode()))}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(text.encode())
            do_GET = do_POST = reply

            def log_message(self, *_):
                pass
        cert, key = os.path.join(folder, "c.pem"), os.path.join(folder, "k.pem")
        tls_cert.ensure_certificate(cert, key)
        self.http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        self.http.socket = context.wrap_socket(self.http.socket, server_side=True)
        self.url = f"https://127.0.0.1:{self.http.server_address[1]}"
        self.trust = ssl.create_default_context(cafile=cert)
        threading.Thread(target=self.http.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def stop(self):
        self.http.shutdown()
        self.http.server_close()


class WithServer(unittest.TestCase):
    def setUp(self):
        testenv.clean()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.server = PretendServer(folder.name)
        self.addCleanup(self.server.stop)
        for name, value in (("TELEGRAM", self.server.url), ("CONTEXT", self.server.trust)):
            p = mock.patch.object(outside, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.cfg = dict(settings.DEFAULTS, telegram_enabled=True, telegram_token=TOKEN, telegram_chat="42",
                        heartbeat_enabled=True, heartbeat_url=self.server.url + "/secret-id")


class Telegram(WithServer):
    def sender(self, problems=None):
        return outside.Telegram(lambda: self.cfg, (problems if problems is not None else []).append, threading.Event())

    def drain(self, t):
        batch = []
        while not t.items.empty():
            batch.append(t.items.get())
        return batch

    def test_both_are_off_by_default(self):
        self.assertFalse(settings.DEFAULTS["telegram_enabled"] or settings.DEFAULTS["heartbeat_enabled"])

    def test_alerts_that_come_together_are_one_message(self):
        t = self.sender()
        t.incident("opened", ROW)
        t.incident("opened", dict(ROW, incident_type="No ping response"))
        t.incident("resolved", ROW)                                 # off by default
        self.assertIsNone(t.send_batch(self.drain(t)))
        (method, path, body), = self.server.got
        self.assertEqual((method, path), ("POST", f"/bot{TOKEN}/sendMessage"))
        sent = json.loads(body)
        self.assertEqual(sent["chat_id"], "42")
        self.assertIn("HIGH  cam1: Risky service open (port 23)", sent["text"])
        self.assertIn("No ping response", sent["text"])
        self.assertNotIn("RESOLVED", sent["text"])
        self.assertNotIn("parse_mode", sent)                        # a device name can never act as formatting or a link

    def test_no_addresses_leave_the_pc(self):
        t = self.sender()
        t.incident("opened", dict(ROW, device_name="cam 10.0.0.5"))
        t.notify("MOVED?  cam stopped answering at 10.0.0.5, but the same network card (MAC AA:BB:cc:00:11:22) now answers at 10.0.0.77.")
        t.notify("Signed in from fe80::1c2:3 and ::1.")
        t.send_batch(self.drain(t))
        text = json.loads(self.server.got[0][2])["text"]
        for secret in ("10.0.0", "AA:BB", "fe80", "::1"):
            self.assertNotIn(secret, text)
        for same in ("12:30:00", "version 4.3.0", "port 23: a.b", "cam-17"):
            self.assertEqual(outside.hide_addresses(same), same)
        for before, hidden in (("10.0.0.5:8080", "[address]:8080"), ("fe80::1:", "[address]:"), ("a (2001:db8::5).", "a ([address]).")):
            self.assertEqual(outside.hide_addresses(before), hidden)
        self.assertIn("MOVED?  cam stopped answering at [address]", text)

    def test_a_flood_fits_in_one_message(self):
        t = self.sender()
        for i in range(500):
            t.notify(f"{i} " + "ü" * 300)
        t.send_batch(self.drain(t))
        text = json.loads(self.server.got[0][2])["text"]
        self.assertLessEqual(len(text), 4096)
        self.assertIn("more. Open the web page", text)

    def test_nothing_is_collected_while_it_is_off(self):
        t = self.sender()
        self.cfg["telegram_enabled"] = False
        t.incident("opened", ROW)
        self.assertTrue(t.items.empty())

    def test_problems_are_explained_and_never_show_the_token(self):
        for status, said, expect in ((401, "Unauthorized", "token"), (403, "Forbidden: bot was blocked by the user", "Start"),
                                     (400, "Bad Request: chat not found", "Start"), (429, "Too Many Requests", "too many"),
                                     (500, "Oops " + TOKEN, "Telegram")):
            self.server.answer = (status, json.dumps({"ok": False, "description": said}), {})
            problem = outside.send_telegram(self.cfg, "x")
            self.assertIn(expect, problem)
            self.assertNotIn(TOKEN, problem)
        for text in ("<html>", "[]", ""):
            self.server.answer = (200, text, {})
            self.assertTrue(outside.send_telegram(self.cfg, "x"))

    def test_a_failed_message_is_tried_again_and_then_reported(self):
        problems = []
        t = self.sender(problems)
        self.server.answer = (500, "{}", {})
        with mock.patch.object(mailer, "RETRY_SECONDS", 0):
            t.send_batch([(monitor.now(), "x")])
        self.assertEqual(len(self.server.got), 2)
        self.assertIn("Telegram alert could not be sent", problems[0])

    def test_a_strange_certificate_is_refused(self):
        with mock.patch.object(outside, "CONTEXT", None):
            self.assertIn("secure connection", outside.send_telegram(self.cfg, "x"))
        self.assertEqual(self.server.got, [])

    def test_wrong_settings(self):
        self.assertIsNone(outside.telegram_problem(self.cfg))
        for bad in ({"telegram_token": ""}, {"telegram_token": "123/../x"}, {"telegram_token": TOKEN + "\n"}, {"telegram_chat": ""},
                    {"telegram_chat": "Ahmed"}):
            self.assertTrue(outside.telegram_problem(dict(self.cfg, **bad)), bad)
        for good in ("-1001234567890", "@my_channel"):
            self.assertIsNone(outside.telegram_problem(dict(self.cfg, telegram_chat=good)))

    def test_the_chats_that_wrote_to_the_bot(self):
        self.server.answer = (200, json.dumps({"ok": True, "result": [
            {"message": {"chat": {"id": 42, "first_name": "A", "last_name": "B"}}}, {"message": {"chat": {"id": 42, "first_name": "A"}}},
            {"my_chat_member": {"chat": {"id": -100, "title": "Team"}}}, {"other": 1}]}), {})
        self.assertEqual(outside.telegram_chats(TOKEN), ([("42", "A"), ("-100", "Team")], None))


class Heartbeat(WithServer):
    def beat(self, alive=lambda: True):
        self.problems = []
        return outside.Heartbeat(lambda: self.cfg, alive, self.problems.append, threading.Event())

    def test_it_calls_every_few_minutes(self):
        h = self.beat()
        h.look(1000)
        h.look(1001)
        h.look(1000 + outside.EVERY - 1)
        self.assertEqual(len(self.server.got), 1)
        h.look(1000 + outside.EVERY)
        self.assertEqual(self.server.got, [("GET", "/secret-id", "")] * 2)

    def test_it_is_silent_when_monitoring_does_not_work(self):
        """A program that hangs must look the same from outside as a PC that is off."""
        self.beat(lambda: False).look(1000)
        self.assertEqual(self.server.got, [])

    def test_off_means_off(self):
        self.cfg["heartbeat_enabled"] = False
        self.beat().look(1000)
        self.assertEqual(self.server.got, [])

    def test_a_failure_is_told_once_and_tried_sooner(self):
        h = self.beat()
        self.server.answer = (500, "", {})
        for t in (1000, 1000 + outside.RETRY, 1000 + 2 * outside.RETRY):
            h.look(t)
        self.assertEqual((len(self.server.got), len(self.problems)), (3, 1))
        self.assertNotIn("secret-id", self.problems[0])
        self.server.answer = (200, "OK", {})
        h.look(5000)
        self.server.answer = (500, "", {})
        h.look(9000)
        self.assertEqual(len(self.problems), 2)

    def test_answers_that_only_look_good(self):
        self.server.answer = (200, "OK (not found)", {})
        self.assertIn("does not know", outside.call_heartbeat(self.cfg))
        self.server.answer = (302, "", {"Location": self.server.url + "/elsewhere"})
        self.assertIn("302", outside.call_heartbeat(self.cfg))
        self.assertEqual(len(self.server.got), 2)                   # it did not follow the address

    def test_wrong_addresses(self):
        for bad in ("", "http://example.com/x", "file:///c:/windows/win.ini", "https://", "https://user:pw@example.com/", "https://a b/",
                    "https://example.com:99999/", "https://example.com/\r\nX: y"):
            self.assertTrue(outside.heartbeat_problem(dict(self.cfg, heartbeat_url=bad)), bad)
        self.assertIsNone(outside.heartbeat_problem(dict(self.cfg, heartbeat_url="https://hc-ping.com/abc")))

    def test_what_alive_means(self):
        svc = service.Service(dict(settings.DEFAULTS))
        self.assertFalse(svc.alive())                               # not started
        svc.worker = mock.Mock()
        svc.pump()
        self.assertFalse(svc.alive())                               # no round finished yet
        svc.events.put(("round", 1, monitor.now()))
        svc.pump()
        self.assertTrue(svc.alive())
        now = time.monotonic()
        with mock.patch.object(service.time, "monotonic", lambda: now + 3600):
            self.assertFalse(svc.alive())                           # everything hangs
            svc.pump()
            self.assertFalse(svc.alive())                           # only the pings hang
            svc.paused = True
            self.assertTrue(svc.alive())                            # somebody paused it: that is no failure
        svc.worker.is_alive.return_value = False
        self.assertFalse(svc.alive())


class SettingsPage(test_web_admin.Admin):
    """The parts of the Settings page for both."""
    FORM = dict(test_web_admin.Admin.MAIL, telegram_chat="42")
    URL = "https://hc-ping.com/secret-id"

    def test_the_secrets_are_saved_but_never_shown_or_logged(self):
        self.post("/admin/settings", what="save", telegram_enabled="on", heartbeat_enabled="on", telegram_token=TOKEN,
                  heartbeat_url=self.URL, **self.FORM)
        saved = settings.load()
        self.assertEqual((saved["telegram_token"], saved["heartbeat_url"], saved["telegram_enabled"]), (TOKEN, self.URL, True))
        for text in (json.dumps(self.get("/api/settings")), json.dumps(self.audited("SETTINGS_CHANGED"))):
            self.assertNotIn(TOKEN, text)
            self.assertNotIn("secret-id", text)
        self.post("/admin/settings", what="save", telegram_enabled="on", heartbeat_enabled="on", **self.FORM)
        self.assertEqual(settings.load()["telegram_token"], TOKEN)                                  # empty = keep it

    def test_it_cannot_be_switched_on_half_filled_in(self):
        self.assertIn("bot token", self.post("/admin/settings", status=409, what="save", telegram_enabled="on", **self.FORM))
        self.assertIn("https://", self.post("/admin/settings", status=409, what="save", heartbeat_enabled="on", **self.FORM))
        self.assertFalse(settings.load()["telegram_enabled"] or settings.load()["heartbeat_enabled"])

    def test_the_test_buttons_save_nothing(self):
        with mock.patch.object(outside, "send_telegram", return_value=None) as sent:
            self.assertIn("Sent", self.post("/admin/settings", what="telegram", telegram_token=TOKEN, **self.FORM))
            self.assertEqual(sent.call_args.args[0]["telegram_token"], TOKEN)
        with mock.patch.object(outside, "call_heartbeat", return_value="No answer."):
            self.assertIn("No answer.", self.post("/admin/settings", status=409, what="heartbeat", heartbeat_url=self.URL, **self.FORM))
        self.assertEqual((settings.load()["telegram_token"], settings.load()["heartbeat_url"]), ("", ""))

    def test_find_my_chat(self):
        form = dict(self.FORM, telegram_chat="", telegram_token=TOKEN, what="chat")
        with mock.patch.object(outside, "telegram_chats", return_value=([], None)):
            self.assertIn("Send any message to your bot", self.post("/admin/settings", status=409, **form))
        with mock.patch.object(outside, "telegram_chats", return_value=([("42", "Me"), ("7", "<b>Stranger")], None)):
            self.assertIn("Pick yourself", self.post("/admin/settings", **form))
        self.assertEqual(settings.load()["telegram_chat"], "")                                      # the admin must choose
        with mock.patch.object(outside, "telegram_chats", return_value=([("42", "Me")], None)):
            self.assertIn("Me", self.post("/admin/settings", **form))
        self.assertEqual((settings.load()["telegram_chat"], settings.load()["telegram_token"]), ("42", TOKEN))

    def test_both_kinds_of_alert_get_every_message(self):
        self.svc.cfg = dict(settings.DEFAULTS, email_enabled=True, telegram_enabled=True)
        self.svc._on_incident("opened", ROW)
        self.svc.notify("hello")
        self.assertEqual((self.svc.mailer.items.qsize(), self.svc.telegram.items.qsize()), (2, 2))


for _name in [n for n in dir(test_web_admin.Admin) if n.startswith("test_")]:
    setattr(SettingsPage, _name, None)                              # those run in test_web_admin.py

if __name__ == "__main__":
    unittest.main()
