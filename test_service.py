"""python -m pytest test_service.py  - the Windows service and the journal key it needs."""
import testenv                                                      # first: keeps the tests away from real data
import json, os, socket, subprocess, sys, tempfile, threading, time, unittest
from unittest import mock

import app, data_dir, events, journal, keystore, pipe, test_split, winservice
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
                json.dump({"web_port": port, "web_bind": "local"}, f)
            name, me = rf"\\.\pipe\netmon_test_{os.getpid()}", test_split.ME
            code = (f"import pipe; pipe.NAME, pipe.OWNER, pipe.CLIENT = {name!r}, {me!r}, {me!r};"
                    "import app, sys, threading; stop = threading.Event();"
                    "threading.Thread(target=lambda: (sys.stdin.readline(), stop.set()), daemon=True).start();"
                    "app.run_service(stop); print('stopped')")
            run = subprocess.Popen([sys.executable, "-c", code], cwd=HERE, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True, env=dict(os.environ, NETMON_DATA_DIR=data))
            try:
                answered = False
                for _ in range(100):
                    try:
                        with mock.patch.object(pipe, "NAME", name), mock.patch.object(pipe, "OWNER", me):
                            self.assertEqual(pipe.ask({"do": "web_settings"})["ok"]["web_port"], port)
                        answered = True
                        break
                    except pipe.EngineOff:
                        pass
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

    def test_starting_the_program_while_the_service_runs_opens_the_web_page(self):
        import service
        for browser, said in ((True, False), (False, True)):
            with mock.patch.object(winservice, "is_running", return_value=True), mock.patch.object(app, "show_message") as shown, \
                    mock.patch.object(service, "open_path", return_value=browser) as opened:
                app.already_running_message(headless=False)
            self.assertIn("https://localhost:", opened.call_args[0][0])
            self.assertEqual(shown.called, said)


class AdministratorRights(unittest.TestCase):
    """The web page service has an account without these rights. Windows refused to start a program file that always demands them."""
    def start(self, *args, installed=True, admin=False, answer=42):
        import app
        shell = mock.Mock()
        shell.IsUserAnAdmin.return_value = admin
        shell.ShellExecuteW.return_value = answer
        with mock.patch.object(app.sys, "frozen", installed, create=True), mock.patch.object(app.ctypes, "windll", mock.Mock(shell32=shell)):
            return app.start_as_admin(list(args)), shell.ShellExecuteW

    def test_the_program_file_does_not_demand_them(self):
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "build.bat"), encoding="utf-8") as f:
            self.assertNotIn("--uac-admin", "".join(x for x in f if not x.startswith("rem ")))

    def test_a_person_is_asked_for_them(self):
        code, asked = self.start("--set-password", "admin")
        self.assertEqual(code, 0)
        self.assertEqual(asked.call_args.args[1:4], ("runas", sys.executable, "--set-password admin"))

    def test_no_means_that_it_does_not_start(self):
        self.assertEqual(self.start(answer=5)[0], 5)

    def test_nothing_is_asked_when_it_is_not_needed(self):
        for args, more in (((), {"admin": True}), ((), {"installed": False}), (("--check-build", "x"), {})):
            code, asked = self.start(*args, **more)
            self.assertIsNone(code)
            asked.assert_not_called()


class SetupStartsTheProgram(unittest.TestCase):
    def test_with_the_rights_it_needs(self):
        """The program needs Administrator rights. A "postinstall" line runs without them unless it says otherwise (error 740)."""
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "installer.iss"), encoding="utf-8") as f:
            lines = [x for x in f if x.startswith("Filename:") and "{#ExeName}" in x and "postinstall" in x and "--icon" not in x]
        self.assertTrue(lines)
        for line in lines:
            self.assertIn("runascurrentuser", line)


class Certificate(unittest.TestCase):
    def test_no_new_certificate_from_outside_while_the_web_page_service_runs(self):
        """SYSTEM or an administrator must not write into a folder that the web page's account can change."""
        import web
        with mock.patch.object(app, "service_is_running", return_value=True), mock.patch.object(web, "new_certificate") as made, \
                mock.patch.object(app, "say") as said:
            self.assertEqual(app.new_certificate(), 1)
        self.assertFalse(made.called)
        self.assertIn("Stop the service", said.call_args[0][0])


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

    def test_the_web_page_gets_its_own_account_with_almost_no_rights(self):
        self.assertIn(f'#define WebServiceName "{data_dir.WEB_SERVICE}"', self.iss)
        joined = " ".join(self.iss.split()).replace("' + '", "")           # the command is written over two lines
        self.assertIn(r'''\" --web-service" start= delayed-auto obj= "NT SERVICE\{#WebServiceName}"''', joined)
        self.assertIn("privs {#WebServiceName} SeChangeNotifyPrivilege", self.iss)
        for name in ("{#ServiceName}", "{#WebServiceName}"):           # both go with the program
            self.assertIn(f"delete {name}", self.iss[self.iss.index("[UninstallRun]"):self.iss.index("[Code]")])
            self.assertIn(f"'stop {name}'", self.iss)

    def test_the_folder_of_the_web_page_is_never_opened_for_everybody(self):
        """ProtectFolder resets the permissions of the program's files. The private folders must be left out."""
        loop = self.iss[self.iss.index("function ProtectFolder"):self.iss.index("function PrepareData")]
        for folder in ("data", "web"):
            self.assertIn(f"(CompareText(Item.Name, '{folder}') <> 0)", loop)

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
