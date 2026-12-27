"""python -m pytest test_totp.py  - the second step of the admin sign-in: authenticator app, recovery codes, reset."""
import testenv                                                      # first: keeps the tests away from real data
import base64, json, re, time, unittest
from unittest import mock

import engine_api, events, monitor, service, settings, store, totp, users, web

HERE, THERE, HTTPS = {"REMOTE_ADDR": "127.0.0.1"}, {"REMOTE_ADDR": "192.168.1.20"}, "https://localhost"


class Codes(unittest.TestCase):
    def test_the_official_test_values(self):
        """RFC 6238, appendix B (the SHA-1 rows)."""
        key = base64.b32encode(b"12345678901234567890").decode()
        for when, code in ((59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"), (1234567890, "89005924"),
                           (2000000000, "69279037"), (20000000000, "65353130")):
            self.assertEqual(totp.code(key, when // 30, digits=8), code)

    def test_clocks_may_differ_by_one_step_and_a_code_works_once(self):
        key, now = totp.new_key(), 1_800_000_000
        step = now // 30
        for off, good in ((-2, False), (-1, True), (0, True), (1, True), (2, False)):
            self.assertEqual(totp.find(key, totp.code(key, step + off), now=now), step + off if good else None)
        self.assertIsNone(totp.find(key, totp.code(key, step), used=step, now=now))
        self.assertEqual(totp.find(key, " 12 3", now=now), None)
        for odd in ("", "é" * 6, "١٢٣٤٥٦", None):
            self.assertIsNone(totp.find(key, odd, now=now))

    def test_keys_and_recovery_codes(self):
        self.assertEqual(len(base64.b32decode(totp.new_key())), 20)
        codes = totp.new_recovery_codes()
        self.assertEqual(len(set(codes)), 10)
        self.assertEqual(totp.digest(codes[0]), totp.digest(" " + codes[0].upper().replace("-", " ")))


class SignIn(unittest.TestCase):
    def setUp(self):
        testenv.clean()
        events.init(testenv.TMP, monitor.get_all_incidents)
        self.svc = engine_api.API.svc = service.Service(dict(settings.DEFAULTS))
        self.addCleanup(self.svc.stopping.set)
        users.save("admin", "correct horse", "admin")
        self.now = 1_800_000_000.0
        clock = mock.patch.object(totp.time, "time", lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)

    def tearDown(self):
        events.JOURNAL = None

    def client(self):
        c = web.app.test_client()
        c.get("/login", base_url=HTTPS, environ_overrides=HERE)
        return c

    def get(self, c, path, env=HERE):
        return c.get(path, base_url=HTTPS, environ_overrides=env)

    def post(self, c, path, env=HERE, **form):
        with c.session_transaction(base_url=HTTPS) as s:
            form["csrf"] = s.get("csrf", "")
        return c.post(path, data=form, base_url=HTTPS, environ_overrides=env)

    def password(self, c, env=HERE, user="admin", pw="correct horse"):
        return self.post(c, "/login", env, user=user, pw=pw)

    def connect(self):
        """Connects an app. Returns (key, recovery codes)."""
        c = self.client()
        self.assertTrue(self.password(c).headers["Location"].endswith("/login/connect"))
        key = re.search(r'Key: <b class="key">([A-Z2-7 ]+)<', self.get(c, "/login/connect").get_data(as_text=True))[1].replace(" ", "")
        r = self.post(c, "/login/connect", code=self.code(key))
        codes = re.search(r'<pre class="key">([^<]+)<', r.get_data(as_text=True))[1].split()
        self.assertEqual(self.get(c, "/admin/devices").status_code, 200)
        self.c = c
        self.now += 60
        return key, codes

    def code(self, key, step=0):
        return totp.code(key, int(self.now // 30) + step)

    def in_as_admin(self, c, env=HERE):
        return self.get(c, "/admin/devices", env).status_code == 200

    def audited(self, action):
        with open(events.JOURNAL.path, encoding="utf-8") as f:
            return [e for e in map(json.loads, f) if e["action"] == action]

    def test_connect_then_sign_in_from_another_computer(self):
        key, codes = self.connect()
        self.assertEqual(len(codes), 10)
        c = self.client()
        self.assertTrue(self.password(c, THERE).headers["Location"].endswith("/login/code"))
        self.assertFalse(self.in_as_admin(c, THERE))                                       # the password alone is not enough
        self.assertIn("Wrong code", self.post(c, "/login/code", THERE, code="000000").get_data(as_text=True))
        self.assertFalse(self.in_as_admin(c, THERE))
        code = self.code(key)
        self.post(c, "/login/code", THERE, code=code[:3] + " " + code[3:])
        self.assertTrue(self.in_as_admin(c, THERE))
        self.assertEqual(self.audited("LOGIN_SUCCESS")[-1]["details"]["second_factor"], "authenticator app")

    def test_only_the_monitoring_pc_can_connect_the_first_app(self):
        c = self.client()
        self.assertIn("on the monitoring PC itself", self.password(c, THERE).get_data(as_text=True))
        self.assertEqual(self.get(c, "/login/connect", THERE).status_code, 302)
        self.assertFalse(users.load()["admin"].get("totp"))

    def test_a_code_works_once_even_after_a_restart(self):
        key, _ = self.connect()
        first, second = self.client(), self.client()
        for c in (first, second):
            self.password(c)
        self.post(first, "/login/code", code=self.code(key))
        self.assertTrue(self.in_as_admin(first))
        engine_api.API.sessions.clear()
        store.db.close()                                                                     # read again from the disk
        self.post(second, "/login/code", code=self.code(key))
        self.assertFalse(self.in_as_admin(second))

    def test_the_key_is_shown_only_while_connecting(self):
        c = self.client()
        self.password(c)
        with c.session_transaction(base_url=HTTPS) as s:
            sid = s["step"]["step"]
        ask = lambda ip="127.0.0.1": engine_api.local({"do": "key_to_connect", "args": {"sid": sid}, "ip": ip})["ok"]
        key = ask()["key"]
        self.assertIsNone(ask("192.168.1.20"))
        self.password(c)
        with c.session_transaction(base_url=HTTPS) as s:
            sid = s["step"]["step"]
        self.post(c, "/login/connect", code=self.code(ask()["key"]))
        self.assertIsNone(ask())
        self.now += 60
        self.password(c)
        with c.session_transaction(base_url=HTTPS) as s:
            sid = s["step"]["step"]
        self.assertIsNone(ask())
        with open(events.JOURNAL.path, encoding="utf-8") as f:
            text = f.read()
        self.assertNotIn(key, text)
        self.assertNotIn(users.load()["admin"]["totp"], text)

    def test_two_people_connecting_at_once(self):
        """The second one must not replace the app of the first one."""
        a, b = self.client(), self.client()
        keys = []
        for c in (a, b):
            self.password(c)
            keys.append(re.search(r'Key: <b class="key">([A-Z2-7 ]+)<', self.get(c, "/login/connect").get_data(as_text=True))[1].replace(" ", ""))
        self.post(a, "/login/connect", code=self.code(keys[0]))
        self.assertIn("changed", self.post(b, "/login/connect", code=self.code(keys[1])).headers["Location"])
        self.assertEqual(users.load()["admin"]["totp"], keys[0])

    def test_a_recovery_code_works_once_and_is_reported(self):
        _, codes = self.connect()
        self.assertNotIn(codes[0], json.dumps(users.load()))
        for expected in (True, False):
            c = self.client()
            self.password(c)
            self.post(c, "/login/code", code=codes[0].upper())
            self.assertEqual(self.in_as_admin(c), expected)
        self.svc.pump()
        self.assertIn("9 are left", self.svc.recent_messages()[0]["text"])

    def test_new_recovery_codes_need_the_app(self):
        key, old = self.connect()
        for wrong in ("000000", old[0]):
            self.assertIn("Wrong code", self.post(self.c, "/admin/users", what="recovery", code=wrong).get_data(as_text=True))
        new = re.search(r'<pre class="key">([^<]+)<', self.post(self.c, "/admin/users", what="recovery", code=self.code(key)).get_data(as_text=True))[1].split()
        self.assertFalse(set(old) & set(new))
        self.assertIsNone(users.use_code("admin", old[1]))
        self.assertEqual(users.use_code("admin", new[1]), "recovery code")

    def test_five_wrong_codes_lock_the_address(self):
        key, _ = self.connect()
        c = self.client()
        self.password(c, THERE)
        for _ in range(5):
            r = self.post(c, "/login/code", THERE, code="000000")
        self.assertIn("locked", r.headers["Location"])
        self.assertIn("Too many attempts", self.password(self.client(), THERE).get_data(as_text=True))

    def test_many_addresses_together_cannot_guess_the_code(self):
        key, _ = self.connect()
        for n in range(10):
            env = {"REMOTE_ADDR": f"192.168.1.{100 + n}"}
            c = self.client()
            self.password(c, env)
            self.post(c, "/login/code", env, code="000000")
        c = self.client()
        self.password(c, THERE)
        self.assertIn("locked", self.post(c, "/login/code", THERE, code=self.code(key)).headers["Location"])

    def test_the_second_step_ends(self):
        key, _ = self.connect()
        late, moved, changed = self.client(), self.client(), self.client()
        for c in (late, moved, changed):
            self.password(c)
        with late.session_transaction(base_url=HTTPS) as s:
            engine_api.API.steps[s["step"]["step"]]["expires"] = 0
        self.assertIn("expired", self.post(late, "/login/code", code=self.code(key)).headers["Location"])
        self.assertIn("expired", self.post(moved, "/login/code", THERE, code=self.code(key)).headers["Location"])
        users.save("admin", "correct horse", "admin")
        self.assertIn("changed", self.post(changed, "/login/code", code=self.code(key)).headers["Location"])
        self.assertEqual(users.load()["admin"]["totp"], key)                                 # a new password keeps the app

    def test_viewers_need_only_their_password(self):
        users.save("viewer", "battery staple", "viewer")
        c = self.client()
        self.assertTrue(self.password(c, THERE, "viewer", "battery staple").headers["Location"].endswith("/"))
        self.assertIn("Network devices", self.get(c, "/devices", THERE).get_data(as_text=True))

    def test_the_reset_is_not_on_the_list_for_the_web_page(self):
        self.connect()
        self.assertNotIn("reset_admin", engine_api.FUNCTIONS)
        engine_api.API.reset_admin("another horse", None, "desktop")
        self.assertFalse(self.in_as_admin(self.c))                                           # the old session ended
        self.assertIsNone(users.check("admin", "correct horse"))
        c = self.client()
        self.assertTrue(self.password(c, pw="another horse").headers["Location"].endswith("/login/connect"))
        self.assertEqual(len(self.audited("ADMIN_SIGN_IN_RESET")), 1)

    def test_every_new_page_checks_its_token(self):
        c = self.client()
        self.password(c)
        for path in ("/login/connect", "/login/code", "/login/cancel"):
            self.assertEqual(c.post(path, data={"code": "1", "csrf": "x"}, base_url=HTTPS, environ_overrides=HERE).status_code, 400)


if __name__ == "__main__":
    unittest.main()
