"""python -m pytest test_split.py  - the engine and the web page are two programs, and the web page is not trusted."""
import testenv                                                      # first: keeps the tests away from real data
import ast, http.cookiejar, json, os, re, socket, ssl, struct, subprocess, sys, tempfile, threading, time, unittest, urllib.parse, urllib.request
from unittest import mock

import pywintypes, win32api, win32con, win32file, win32security

import data_dir, engine_api, monitor, pipe, service, settings, shared, totp, users, web

HERE = os.path.dirname(os.path.abspath(__file__))
ME = win32security.ConvertSidToStringSid(win32security.GetTokenInformation(
    win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY), win32security.TokenUser)[0])
ENGINE = {"monitor", "store", "events", "keystore", "users", "settings", "service", "scanner", "rules", "engine_api", "app", "totp", "outside", "mailer"}


def ask(what, token="", ip="127.0.0.1", secure=False, auto=False, **args):
    return engine_api.local({"do": what, "args": args, "token": token, "ip": ip, "secure": secure, "auto": auto})


class Rights(unittest.TestCase):
    """What the engine allows, also when the web page asks for something it should not."""
    def setUp(self):
        testenv.clean()
        with shared.LOCK:
            shared.STATE.update(snaps={}, reports=[], scans={}, moves={}, busy={})
        service.write_devices([("cam", "10.0.0.1")])
        svc = engine_api.API.svc = service.Service(dict(settings.DEFAULTS))
        self.addCleanup(svc.stopping.set)
        testenv.password_is_enough()
        users.save("admin", "correct horse", "admin")
        users.save("viewer", "battery staple", "viewer")
        self.admin = ask("login", user="admin", pw="correct horse")["ok"]["token"]
        self.viewer = ask("login", user="viewer", pw="battery staple")["ok"]["token"]

    def test_every_function_checks_the_role(self):
        for name, (_, role) in engine_api.FUNCTIONS.items():
            with self.subTest(name):
                if role:
                    self.assertEqual(ask(name), {"refused": "login"})
                    self.assertEqual(ask(name, token="made up"), {"refused": "login"})
                if role == "admin":
                    self.assertEqual(ask(name, token=self.viewer), {"refused": "admin"})
                    self.assertEqual(ask(name, token=self.admin, ip="192.168.1.20"), {"refused": "https"})

    def test_the_list_of_functions_without_sign_in_is_short(self):
        self.assertEqual({n for n, (_, role) in engine_api.FUNCTIONS.items() if role is None},
                         {"hello", "web_settings", "setup", "login", "login_code_step", "login_cancel", "logout", "key_to_connect"})

    def test_a_viewer_gets_no_addresses(self):
        self.assertEqual(ask("overview", token=self.viewer)["ok"]["rows"], [{"name": "cam", "status": "not_checked", "time": "never"}])
        self.assertEqual(ask("overview", token=self.admin)["ok"]["rows"][0]["ip"], "10.0.0.1")

    def test_a_second_first_setup_is_refused(self):
        self.assertEqual(ask("setup", pw="taken over now"), {"refused": "login"})
        self.assertIn("token", ask("login", user="admin", pw="correct horse")["ok"])

    def test_the_first_setup_only_from_this_pc(self):
        testenv.clean()
        self.assertEqual(ask("setup", ip="192.168.1.20", pw="long enough"), {"refused": "login"})
        self.assertFalse(users.has_admin())
        self.assertIn("ok", ask("setup", pw="long enough"))

    def test_strange_requests_do_no_harm(self):
        for request in (None, [], 5, {}, {"do": "__init__"}, {"do": "call"}, {"do": ["login"]}, {"do": "login"}, {"do": "login", "args": [1]},
                        {"do": "login", "args": {"user": ["x"], "pw": {}}}, {"do": "save_devices", "args": {"devices": 5}, "token": self.admin, "ip": "127.0.0.1"},
                        {"do": "set_password", "args": {"who": "root", "pw": "x" * 20}, "token": self.admin, "ip": "127.0.0.1"}):
            with self.subTest(str(request)[:60]):
                self.assertIn("error", engine_api.local(request))
        self.assertEqual(service.load_devices()[0], [("cam", "10.0.0.1")])

    def test_sessions_end(self):
        users.save("admin", "a new password", "admin")
        self.assertEqual(ask("incidents", token=self.admin), {"refused": "login"})
        for s in engine_api.API.sessions.values():
            s["ends"] = 0
        self.assertEqual(ask("overview", token=self.viewer), {"refused": "login"})

    def test_tokens_and_hashes_are_never_given_out(self):
        self.assertNotIn(self.admin, str(engine_api.API.sessions))
        for name, (_, role) in engine_api.FUNCTIONS.items():
            if name not in ("login", "logout", "export_incidents"):
                self.assertNotIn("scrypt:", json.dumps(ask(name, token=self.admin)))

    def test_changes_run_on_the_thread_of_the_engine(self):
        svc, seen, stop = engine_api.API.svc, [], threading.Event()
        svc.listeners.append(lambda kind, *data: seen.append(threading.get_ident()))

        def pump():
            while not stop.wait(0.01):
                svc.pump()
        engine = threading.Thread(target=pump)
        engine.start()
        try:
            time.sleep(0.1)
            self.assertEqual(ask("save_devices", token=self.admin, devices=[["a", "10.0.0.5"]]), {"ok": 1})
        finally:
            stop.set()
            engine.join()
        self.assertEqual(set(seen), {engine.ident})
        with self.assertRaises(OSError):                            # nobody pumps now: no change that happens much later
            svc.do(lambda: seen.append("late"), wait=0.1)
        svc._run_calls()
        self.assertNotIn("late", seen)


class Pipe(unittest.TestCase):
    def setUp(self):
        for name, value in (("NAME", rf"\\.\pipe\netmon_test_{os.getpid()}_{time.time_ns()}"), ("OWNER", ME), ("CLIENT", data_dir.WEB_ACCOUNT)):
            p = mock.patch.object(pipe, name, value)
            p.start()
            self.addCleanup(p.stop)

    def start(self, answer=lambda r: r):
        server = pipe.Server(answer)
        self.addCleanup(server.stop)
        return server

    def test_big_and_many_requests(self):
        self.start(lambda r: {"ok": r["n"], "text": "ü" * r["size"]})
        got, threads = [], []
        for n in range(24):
            threads.append(threading.Thread(target=lambda n=n: got.append(pipe.ask({"n": n, "size": 100000})["ok"])))
            threads[-1].start()
        for t in threads:
            t.join(20)
        self.assertEqual(sorted(got), list(range(24)))

    def test_a_request_that_keeps_losing_the_race_for_a_connection_waits(self):
        self.start(lambda r: time.sleep(0.01) or {"ok": r["n"]})
        got, lost = [], []

        def client(n):
            for i in range(5):
                try:
                    got.append(pipe.ask({"n": n})["ok"])
                except pipe.EngineOff as e:
                    lost.append(str(e))
        threads = [threading.Thread(target=client, args=(n,)) for n in range(40)]
        for x in threads:
            x.start()
        for x in threads:
            x.join(20)
        self.assertEqual((len(got), lost), (200, []))

    def test_a_busy_engine_is_reported_after_a_while(self):
        go = threading.Event()
        self.start(lambda r: go.wait(10) and {"ok": 1})
        threads = [threading.Thread(target=pipe.ask, args=({},)) for _ in range(pipe.CONNECTIONS)]
        for x in threads:
            x.start()
        time.sleep(0.3)
        with mock.patch.object(pipe, "BUSY", 0.3), self.assertRaisesRegex(pipe.EngineOff, "busy"):
            pipe.ask({})
        go.set()
        for x in threads:
            x.join(10)

    def test_only_the_engine_and_the_web_page_may_open_it(self):
        self.start()
        handle = pipe._connect()
        sd = win32security.GetSecurityInfo(handle, win32security.SE_KERNEL_OBJECT, win32security.DACL_SECURITY_INFORMATION)
        win32file.CloseHandle(handle)
        dacl = sd.GetSecurityDescriptorDacl()
        rights = {win32security.ConvertSidToStringSid(dacl.GetAce(i)[2]): dacl.GetAce(i)[1] for i in range(dacl.GetAceCount())}
        self.assertEqual(set(rights), {ME, data_dir.WEB_ACCOUNT})
        self.assertEqual(rights[data_dir.WEB_ACCOUNT] & 0x4, 0)     # it cannot offer this pipe itself
        self.assertEqual((pipe.__dict__["_PIPE_REJECT_REMOTE_CLIENTS"], pipe._FIRST_INSTANCE), (8, 0x80000))

    def test_a_name_that_is_taken_stops_the_engine(self):
        self.start()
        self.assertRaises(pywintypes.error, pipe.Server, lambda r: r)

    def test_the_web_page_tells_nothing_to_a_false_engine(self):
        heard = []
        self.start(lambda r: heard.append(r) or {"ok": 1})
        with mock.patch.object(pipe, "OWNER", "S-1-5-18"), self.assertRaises(pipe.EngineOff):
            pipe.ask({"do": "login", "args": {"pw": "secret"}})
        time.sleep(0.1)
        self.assertEqual(heard, [])

    def test_broken_requests_do_not_stop_it(self):
        self.start()
        for data in (b"", b"\x01", struct.pack("<I", 2 ** 31) + b"x", struct.pack("<I", 3) + b"{{{"):
            for _ in range(pipe.CONNECTIONS + 1):
                handle = pipe._connect()
                if data:
                    win32file.WriteFile(handle, data)
                win32file.CloseHandle(handle)
        self.assertEqual(pipe.ask({"still": "there"}), {"still": "there"})

    def test_no_engine(self):
        self.assertRaises(pipe.EngineOff, pipe.ask, {})
        web.connect(pipe.ask)
        try:
            answer = web.app.test_client().get("/")
        finally:
            web.connect(engine_api.local)
        self.assertEqual(answer.status_code, 503)
        self.assertIn("engine does not answer", answer.get_data(as_text=True))


class TwoProcesses(unittest.TestCase):
    def test_the_web_page_loads_no_part_of_the_engine(self):
        code = "import sys, web_service; print(' '.join(sys.modules))"
        loaded = set(subprocess.run([sys.executable, "-c", code], cwd=HERE, capture_output=True, text=True).stdout.split())
        self.assertIn("web_service", loaded)
        self.assertEqual(loaded & ENGINE, set())

    def test_app_leaves_before_it_loads_the_engine(self):
        with open(os.path.join(HERE, "app.py"), encoding="utf-8") as f:
            body = ast.parse(f.read()).body
        first = next(i for i, n in enumerate(body) if "--web-service" in ast.dump(n) and isinstance(n, ast.If))
        before = {a.name for n in body[:first] if isinstance(n, ast.Import) for a in n.names}
        self.assertEqual(before & ENGINE, set())

    def test_the_real_engine_and_the_real_web_page(self):
        """Two processes and the real pipe, both as this user (the setup gives them different accounts)."""
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        with tempfile.TemporaryDirectory() as data, tempfile.TemporaryDirectory() as other:
            with open(os.path.join(data, "settings.json"), "w", encoding="utf-8") as f:
                json.dump({"web_port": port, "web_bind": "local"}, f)
            start = ("import sys, threading, pipe; pipe.NAME, pipe.OWNER, pipe.CLIENT = sys.argv[1], sys.argv[2], sys.argv[2];"
                     "stop = threading.Event();"
                     "threading.Thread(target=lambda: (sys.stdin.readline(), stop.set()), daemon=True).start();")
            name = rf"\\.\pipe\netmon_test_{os.getpid()}"

            def run(code, folder):
                return subprocess.Popen([sys.executable, "-c", start + code, name, ME], cwd=HERE, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT, text=True, env=dict(os.environ, NETMON_DATA_DIR=folder))
            page = run("import web_service; web_service.run(stop, print); print('stopped')", other)       # first: it must wait
            engine = run("import app; app.run_service(stop); print('stopped')", data)
            try:
                context = ssl.create_default_context()
                context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
                jar = http.cookiejar.CookieJar()
                browser = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), urllib.request.HTTPCookieProcessor(jar))

                def get(path, **form):
                    with browser.open(f"https://127.0.0.1:{port}{path}", urllib.parse.urlencode(form).encode() if form else None, timeout=10) as r:
                        return r.read().decode()
                for _ in range(100):
                    try:
                        html = get("/setup")
                        break
                    except OSError:
                        time.sleep(0.2)
                csrf = lambda text: re.search(r'name="csrf" value="(\w+)"', text)[1]
                get("/setup", csrf=csrf(html), pw="correct horse", pw2="correct horse")
                html = get("/login", csrf=csrf(get("/login")), user="admin", pw="correct horse")
                key = re.search(r'Key: <b class="key">([A-Z2-7 ]+)<', html)[1].replace(" ", "")
                html = get("/login/connect", csrf=csrf(html), code=totp.code(key, int(time.time() // 30)))
                self.assertIn("Save your recovery codes", html)
                html = get("/admin/devices")
                self.assertIn("Edit devices", html)
                self.assertIn("Saved 1 devices", get("/admin/devices", csrf=csrf(html), devices="this pc,127.0.0.1"))
                self.assertIn("this pc", get("/devices"))
                self.assertEqual(sorted(os.listdir(other)), ["web"])            # the web page wrote only its certificate
                self.assertFalse(os.path.exists(os.path.join(data, "web")))
            finally:
                outs = []
                for p in (page, engine):
                    try:
                        outs.append(p.communicate("stop\n", timeout=20)[0])
                    except subprocess.TimeoutExpired:
                        p.kill()
                        outs.append("killed: " + p.communicate()[0])
            self.assertTrue(all("stopped" in o for o in outs), outs)


if __name__ == "__main__":
    unittest.main()
