"""python -m pytest test_service.py  - the Windows service and the journal key it needs."""
import testenv                                                      # first: keeps the tests away from real data
import json, os, socket, subprocess, sys, tempfile, threading, time, unittest
from unittest import mock

import app, events, journal, keystore, winservice
from single_instance import AlreadyRunning, SingleInstance

HERE = os.path.dirname(os.path.abspath(__file__))


class FakeKeyring:
    """Windows Credential Manager: every Windows account has its own."""
    def __init__(self, key=None):
        self.stored = keystore.base64.b64encode(key).decode() if key else None

    def get_password(self, *_):
        return self.stored

    def set_password(self, _service, _name, value):
        self.stored = value


class JournalKey(unittest.TestCase):
    """Up to 4.3.0 the key was in the Credential Manager of the person who used the app. The service runs as SYSTEM
    and cannot see it there. It must never make a new key for an existing journal: that looks like tampering."""
    def setUp(self):
        testenv.clean()
        self.folder = os.path.join(testenv.TMP, "journal")
        os.makedirs(self.folder)
        self.file = os.path.join(self.folder, "journal.key")
        self.key = os.urandom(32)

    def old_journal(self):
        journal.Journal(os.path.join(self.folder, "events.jsonl"), self.key).append("audit", "APP_STARTED", "engine", "engine")

    def init_as(self, account):
        with mock.patch.object(keystore, "keyring", account):
            return events.init(testenv.TMP, lambda: [])

    def tearDown(self):
        events.JOURNAL = None

    def test_the_service_reads_the_journal_of_the_user(self):
        self.old_journal()
        self.assertEqual(self.init_as(FakeKeyring(self.key)), [])       # the setup or the app, as the user
        self.assertEqual(self.init_as(FakeKeyring()), [])               # the service, as SYSTEM
        self.assertEqual(events.JOURNAL.key, self.key)

    def test_a_missing_key_is_an_error_and_changes_nothing(self):
        self.old_journal()
        before = sorted(os.listdir(self.folder))
        with self.assertRaises(keystore.KeyMissing):
            self.init_as(FakeKeyring())
        self.assertEqual(sorted(os.listdir(self.folder)), before)

    def test_an_old_unused_key_file_does_not_win(self):
        self.old_journal()
        with open(self.file, "wb") as f:
            f.write(os.urandom(32))
        self.assertEqual(self.init_as(FakeKeyring(self.key)), [])
        self.assertEqual(self.init_as(FakeKeyring()), [])

    def test_a_changed_journal_is_still_noticed(self):
        self.old_journal()
        path = os.path.join(self.folder, "events.jsonl")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        with open(path, "w", encoding="utf-8") as f:
            f.write(text.replace("APP_STARTED", "APP_STOPPED"))
        self.assertTrue(self.init_as(FakeKeyring(self.key)))

    def test_a_new_installation_gets_one_key(self):
        self.assertEqual(self.init_as(FakeKeyring()), [])
        first = events.JOURNAL.key
        self.assertEqual(self.init_as(FakeKeyring()), [])
        self.assertEqual(events.JOURNAL.key, first)


class Engine(unittest.TestCase):
    def test_it_runs_without_a_window_and_stops_cleanly(self):
        """The real engine in its own process, as winservice.py starts it. It watches no device."""
        with tempfile.TemporaryDirectory() as data:
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                port = s.getsockname()[1]
            with open(os.path.join(data, "settings.json"), "w", encoding="utf-8") as f:
                json.dump({"web_port": port, "web_bind": "local", "local_mailbox": False}, f)
            code = ("import app, sys, threading; stop = threading.Event();"
                    "threading.Thread(target=lambda: (sys.stdin.readline(), stop.set()), daemon=True).start();"
                    "app.run_service(stop); print('stopped')")
            run = subprocess.Popen([sys.executable, "-c", code], cwd=HERE, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True, env=dict(os.environ, NETMON_DATA_DIR=data))
            try:
                answered = False
                for _ in range(100):
                    with socket.socket() as s:
                        s.settimeout(0.3)
                        if s.connect_ex(("127.0.0.1", port)) == 0:
                            answered = True
                            break
                    if run.poll() is not None:
                        break
                    time.sleep(0.2)
                if answered:
                    with self.assertRaises(AlreadyRunning):         # the window cannot open at the same time
                        SingleInstance(data).acquire()
                out, err = run.communicate("stop\n", timeout=30)
            finally:
                run.kill()
            self.assertTrue(answered, err)
            self.assertIn("stopped", out, err)
            with open(os.path.join(data, "journal", "events.jsonl"), encoding="utf-8") as f:
                actions = [json.loads(line)["action"] for line in f]
            self.assertEqual((actions[0], actions[-1]), ("APP_STARTED", "APP_STOPPED"))


class WindowsService(unittest.TestCase):
    def run_with(self, result):
        """What the service does when the engine ends like this. Returns (exit code or None, what was written down)."""
        service = winservice.EngineService.__new__(winservice.EngineService)
        service.stopping = threading.Event()
        with mock.patch.object(app, "run_service", side_effect=result), \
             mock.patch.object(winservice, "report") as report, mock.patch.object(winservice.os, "_exit") as leave:
            service.SvcDoRun()
        return (leave.call_args[0][0] if leave.called else None), " ".join(c[0][0] for c in report.call_args_list)

    def test_a_crash_ends_the_process_so_windows_starts_it_again(self):
        code, text = self.run_with(RuntimeError("boom"))
        self.assertEqual(code, 1)
        self.assertIn("boom", text)

    def test_a_problem_that_a_restart_cannot_solve_stops_it_with_a_reason(self):
        for problem, words in ((AlreadyRunning("x"), "already open as a window"), (keystore.KeyMissing(), "key of the tamper-evident")):
            code, text = self.run_with(problem)
            self.assertIsNone(code)
            self.assertIn(words, text)

    def test_a_person_who_starts_it_gets_an_explanation(self):
        with mock.patch.object(app, "show_message") as shown, mock.patch.object(winservice.os, "_exit"):
            self.assertEqual(winservice.host(), 2)              # the tests are not started by the service manager
        self.assertIn("services.msc", shown.call_args[0][0])

    def test_stop_reaches_the_engine(self):
        service = winservice.EngineService.__new__(winservice.EngineService)
        service.stopping = threading.Event()
        with mock.patch.object(winservice.EngineService, "ReportServiceStatus", create=True):
            service.SvcStop()
        self.assertTrue(service.stopping.is_set())

    def test_the_window_says_that_the_service_runs(self):
        with mock.patch.object(winservice, "is_running", return_value=True), mock.patch.object(app, "show_message") as shown:
            app.already_running_message(headless=False)
        self.assertIn("https://localhost:", shown.call_args[0][0])


class Setup(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(HERE, "installer.iss"), encoding="utf-8") as f:
            self.iss = f.read()

    def test_it_uses_the_name_and_mode_of_the_program(self):
        self.assertIn(f'#define ServiceName "{winservice.NAME}"', self.iss)
        self.assertIn("--service", self.iss)

    def test_the_path_is_in_quotes(self):
        self.assertIn(r'''binPath= "\"' + ExpandConstant('{app}\{#ExeName}') + '\" --service"''', self.iss)

    def test_the_service_stops_before_files_are_replaced_and_goes_with_the_program(self):
        self.assertRegex(self.iss, r"function PrepareToInstall[^;]*;[^;]*\n\s*StopService;")
        uninstall = self.iss[self.iss.index("[UninstallRun]"):self.iss.index("[Code]")]
        self.assertLess(uninstall.index("stop {#ServiceName}"), uninstall.index("delete {#ServiceName}"))

    def test_no_service_without_the_journal_key(self):
        """PrepareData fails when the key is missing, and then the service is not registered."""
        self.assertRegex(self.iss, r"else if not DataReady then\s+MsgBox[^;]*;?[\s\S]*?else if not RegisterService")
        out = os.path.join(testenv.TMP, "result.txt")
        with mock.patch.object(app.data_dir, "prepare", return_value=None), mock.patch.object(app.data_dir, "is_private", return_value=True), \
             mock.patch.object(app.events, "load_key", side_effect=keystore.KeyMissing()):
            self.assertEqual(app.prepare_for_setup(out), 1)
        with open(out, encoding="ascii") as f:
            self.assertIn("Windows account that used it before", f.read())


if __name__ == "__main__":
    unittest.main()
