"""python test_data_dir.py  - runtime data lives in the private data folder (Phase 1, bug 1).
Uses a made-up 4.2.0 installation in a temporary folder. In the class Migration the permissions are only
recorded. RealPermissions sets them for real on a temporary folder."""
import testenv                                                      # first: keeps the tests away from real data
import hashlib, importlib, os, re, shutil, subprocess, sys, tempfile, unittest
from unittest import mock

import monitor
from single_instance import AlreadyRunning, SingleInstance

try:
    import data_dir
except ImportError:                                                 # version 4.2.0
    data_dir = None

HERE = os.path.dirname(os.path.abspath(__file__))
OLD_SECRETS = ("secret.key", "web_key.pem", "web_cert.pem")
OLD_DATA = ("users.json", "settings.json", "mailbox_password.json", "devices.csv", "incident_reports.csv",
            "incident_archive.csv", "admin_actions.log", "scan_consent.txt", "monitor_log.txt", "monitor_log.csv",
            "rules.csv", "device_types.csv", r"journal\events.jsonl", r"logs\monitor_log_2026-01-01.txt",
            r"mailbox\1.eml", r"scans\baseline_cam_quick.json", r"backups\rules\rules_1.csv")


def tree(folder):
    """{relative path: content}"""
    out = {}
    for base, _, names in os.walk(folder):
        for n in names:
            with open(os.path.join(base, n), "rb") as f:
                out[os.path.relpath(os.path.join(base, n), folder)] = f.read()
    return out


class Paths(unittest.TestCase):
    def test_every_runtime_path_is_in_the_data_folder(self):
        """Looks at every path constant of every module, so a new file cannot be forgotten."""
        wrong = []
        for name in ("monitor", "settings", "web", "rules", "explain", "devices_io", "discovery",
                     "scanner", "scanflow", "scan_incidents", "service"):
            for key, value in vars(importlib.import_module(name)).items():
                if (key.isupper() and isinstance(value, str) and os.path.isabs(value) and key not in ("BASE_DIR", "BUNDLE_DIR", "BUILTIN_FILE", "V420_FILE")
                        and value.lower().startswith(HERE.lower())):
                    wrong.append(f"{name}.{key}")
        self.assertEqual(wrong, [])

    def test_setup_does_not_open_the_data_folder_to_users(self):
        with open(os.path.join(HERE, "installer.iss"), encoding="utf-8") as f:
            iss = f.read()
        self.assertTrue("--prepare-data" in iss, "the setup does not prepare the data folder")
        self.assertFalse("""App + '\\*" /reset /T""" in iss, "would make data readable again on every upgrade")
        self.assertFalse('Source: "rules.csv"' in iss or 'Source: "device_types.csv"' in iss, "belongs in data")


class Migration(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(data_dir, "there is no protected data folder")
        self.program = tempfile.mkdtemp(prefix="netmon_test_")
        self.addCleanup(shutil.rmtree, self.program, True)
        self.data = os.path.join(self.program, "data")
        for rel in OLD_SECRETS + OLD_DATA + ("NetworkMonitor.exe", "unins000.exe", r"docs\USER_GUIDE.txt"):
            self.write(rel, "old " + rel)
        self.before = tree(self.program)
        self.icacls = []
        for name, fake in (("_icacls", lambda *a: self.icacls.append(a) or True), ("is_private", lambda p: bool(self.icacls))):
            p = mock.patch.object(data_dir, name, fake)
            p.start()
            self.addCleanup(p.stop)

    def write(self, rel, text):
        path = os.path.join(self.program, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

    def prepare(self):
        return data_dir.prepare(self.program, self.data, installed=True)

    def test_everything_moves_except_the_program_and_the_old_keys(self):
        self.prepare()
        after = tree(self.program)
        self.assertEqual({r for r in after if not r.startswith("data\\")},
                         {"NetworkMonitor.exe", "unins000.exe", r"docs\USER_GUIDE.txt"})
        for rel in OLD_DATA:
            self.assertEqual(after["data\\" + rel], self.before[rel])
        for rel in OLD_SECRETS:
            self.assertNotIn("data\\" + rel, after)
        self.assertFalse(os.path.exists(os.path.join(self.program, "mailbox")))

    def web_files(self):
        folder = os.path.join(self.program, "web")
        return {n: open(os.path.join(folder, n)).read() for n in os.listdir(folder)}

    def prepare_web(self, allowed=True):
        with mock.patch.object(data_dir, "is_private", lambda p, also=(): bool(also) and allowed and len(self.icacls) > 2), \
                mock.patch.object(data_dir, "_allow_web_account", lambda p: self.icacls.append((p, "web account"))):
            data_dir.prepare_web(self.data, os.path.join(self.program, "web"), installed=True)

    def test_the_web_page_keeps_its_certificate_in_its_own_folder(self):
        for name in ("web_key.pem", "web_cert.pem"):
            self.write("data\\" + name, name)
        self.prepare_web()
        self.assertEqual(self.web_files(), {"web_key.pem": "web_key.pem", "web_cert.pem": "web_cert.pem"})
        self.write("web\\web_key.pem", "new")                       # made later by the web page itself
        self.prepare_web()
        self.assertEqual(self.web_files()["web_key.pem"], "new")

    def test_no_key_goes_into_a_folder_that_is_not_protected(self):
        self.write("data\\web_key.pem", "key")
        self.write("data\\web_cert.pem", "cert")
        self.assertRaises(OSError, self.prepare_web, allowed=False)
        self.assertEqual(self.web_files(), {})

    def test_the_number_of_a_service_account(self):
        """Compared with an account that every Windows has."""
        import win32security
        real = win32security.ConvertSidToStringSid(win32security.LookupAccountName(None, r"NT SERVICE\TrustedInstaller")[0])
        self.assertEqual(data_dir.service_sid("TrustedInstaller"), real)

    def test_folder_is_private_before_anything_is_copied(self):
        real, seen = shutil.copy2, []
        with mock.patch.object(shutil, "copy2", lambda *a: seen.append(len(self.icacls)) or real(*a)):
            self.prepare()
        self.assertTrue(seen and seen[0] > 0)
        text = " ".join(" ".join(c) for c in self.icacls)
        self.assertIn("/inheritance:r", text)
        self.assertNotIn("S-1-5-32-545", text)                      # Users

    def test_failed_copy_changes_nothing_and_can_be_repeated(self):
        real, count = shutil.copy2, []

        def full_disk(*a):
            count.append(1)
            if len(count) == 6:
                raise OSError(28, "No space left on device")
            return real(*a)
        with mock.patch.object(shutil, "copy2", full_disk), self.assertRaises(OSError):
            self.prepare()
        self.assertEqual({k: v for k, v in tree(self.program).items() if not k.endswith("networkmonitor.lock")}, self.before)
        self.prepare()
        self.assertEqual(tree(self.data)["users.json"], self.before["users.json"])

    def test_damaged_copy_is_noticed(self):
        def bad(src, dst):
            with open(dst, "wb") as f:
                f.write(b"")
        with mock.patch.object(shutil, "copy2", bad), self.assertRaises(OSError):
            self.prepare()
        self.assertTrue(os.path.exists(os.path.join(self.program, "users.json")))

    def test_newer_data_is_never_overwritten(self):
        self.prepare()
        self.write("devices.csv", "from a 4.2.0 that was installed again")
        report = self.prepare()
        after = tree(self.program)
        self.assertEqual(after[r"data\devices.csv"], self.before["devices.csv"])
        self.assertEqual(len(report["kept_separately"]), 1)
        self.assertIn(b"from a 4.2.0 that was installed again", after.values())
        self.assertNotIn("devices.csv", after)

    def test_refused_while_the_old_version_runs(self):
        lock = SingleInstance(self.program).acquire()
        self.addCleanup(lock._fh.close)
        self.assertRaises(AlreadyRunning, self.prepare)
        self.assertTrue(os.path.exists(os.path.join(self.program, "users.json")))

    def test_second_start_has_nothing_to_do(self):
        self.assertEqual(self.prepare()["files"], len(OLD_DATA))
        before = tree(self.program)
        self.assertIsNone(self.prepare())
        self.assertEqual(tree(self.program), before)

    def test_file_that_cannot_be_deleted_is_reported(self):
        real = os.remove

        def locked(path):
            if path.endswith("users.json") and "data" not in path[len(self.program):]:
                raise PermissionError(13, "in use")
            return real(path)
        with mock.patch.object(os, "remove", locked):
            self.assertEqual(self.prepare()["still_readable"], ["users.json"])

    def test_running_from_source_keeps_the_shipped_rules(self):
        data_dir.prepare(self.program, self.data, installed=False)
        self.assertTrue(os.path.exists(os.path.join(self.program, "rules.csv")))
        self.assertEqual(self.icacls, [])


class TestFolder(unittest.TestCase):
    def test_a_run_with_its_own_data_folder_takes_nothing_from_the_program_folder(self):
        """A test once moved the developer's own files into its temporary folder and deleted them with it. This runs in a
        copy of the program, so it is safe even when it fails."""
        with tempfile.TemporaryDirectory() as copy, tempfile.TemporaryDirectory() as data:
            for name in ("data_dir.py", "single_instance.py"):
                shutil.copy(os.path.join(os.path.dirname(os.path.abspath(__file__)), name), copy)
            for name in ("secret.key", "devices.csv"):
                with open(os.path.join(copy, name), "w") as f:
                    f.write("mine")
            subprocess.run([sys.executable, "-c", "import data_dir; data_dir.prepare()"], cwd=copy, check=True,
                           env=dict(os.environ, NETMON_DATA_DIR=data))
            self.assertEqual([n for n in ("secret.key", "devices.csv") if not os.path.exists(os.path.join(copy, n))], [])
            self.assertEqual(os.listdir(data), [])


class Private(unittest.TestCase):
    def test_reading_the_permissions(self):
        self.assertIsNotNone(data_dir, "there is no protected data folder")
        good = "D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)"
        self.assertTrue(data_dir._only_for(good, {"BA", "SY"}))
        for bad in (good + "(A;OICI;0x1200a9;;;BU)", "D:AI(A;OICIID;FA;;;BA)(A;OICIID;FA;;;SY)", "D:P", "", "D:NO_ACCESS_CONTROL",
                    good + "(A;OICI;0x1200a9;;;S-1-5-21-1-2-3-1001)"):
            self.assertFalse(data_dir._only_for(bad, {"BA", "SY"}), bad)

    def test_a_normal_folder_is_not_private(self):
        self.assertIsNotNone(data_dir, "there is no protected data folder")
        self.assertFalse(data_dir.is_private(testenv.TMP))          # reads the real permissions, changes nothing


class RealPermissions(unittest.TestCase):
    """Nothing is faked here, so a command that Windows refuses is noticed."""
    def setUp(self):
        self.base = tempfile.mkdtemp()
        self.web, self.data = os.path.join(self.base, "web"), os.path.join(self.base, "data")
        os.makedirs(self.data)
        self.addCleanup(shutil.rmtree, self.base)
        self.addCleanup(subprocess.run, ["icacls", self.web, "/reset", "/Q"], capture_output=True)

    def test_the_web_folder_is_locked_before_its_account_exists(self):
        """On a first installation, the setup makes the services only after this step."""
        account = data_dir.service_sid("NetmonTestNoSuchService")
        with mock.patch.object(data_dir, "WEB_ACCOUNT", account):
            data_dir.prepare_web(self.data, self.web, installed=True)
            self.assertTrue(data_dir.is_private(self.web, {account}))
            data_dir.prepare_web(self.data, self.web, installed=True)           # and again: an upgrade
        self.assertFalse(data_dir.is_private(self.web))

    def test_an_open_folder_of_a_failed_setup_is_locked_the_next_time(self):
        os.makedirs(self.web)
        subprocess.run(["icacls", self.web, "/grant", "*S-1-5-32-545:(OI)(CI)RX", "/Q"], capture_output=True, check=True)
        data_dir.prepare_web(self.data, self.web, installed=True)
        self.assertTrue(data_dir.is_private(self.web, {data_dir.WEB_ACCOUNT}))
        out = subprocess.run(["icacls", self.web], capture_output=True, text=True).stdout
        self.assertIn(data_dir.WEB_ACCOUNT if data_dir.WEB_ACCOUNT in out else "NetworkMonitorWeb", out)
        self.assertIn("(OI)(CI)(M)", out)                                       # it may not change the permissions


if __name__ == "__main__":
    unittest.main()
