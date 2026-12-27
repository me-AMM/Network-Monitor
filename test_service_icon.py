"""python -m pytest test_service_icon.py  - the icon next to the clock when Network Monitor runs as Windows services."""
import testenv                                                      # first: keeps the tests away from real data
import os, re, subprocess, sys, unittest
from unittest import mock

import app, data_dir, service, service_icon, settings, shared, winservice

HERE = os.path.dirname(os.path.abspath(__file__))
RUNNING, STOPPED = service_icon.RUNNING, service_icon.STOPPED


def text_of(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as f:
        return f.read()


class Icon(unittest.TestCase):
    def setUp(self):
        self.icon = service_icon.ServiceIcon()
        self.icon.icon = mock.Mock()

    def look(self, engine, web=RUNNING):
        with mock.patch.object(service_icon, "state", side_effect=lambda name: engine if name == service_icon.ENGINE else web):
            self.icon.look()

    def menu(self):
        return {item.text: item for item in self.icon._menu() if item.visible and item.text != "- - - -"}

    def test_it_can_open_the_page_and_stop_the_monitoring(self):
        self.look(RUNNING)
        self.assertIn("Monitoring is on", self.icon.icon.title)
        self.assertIn("Open web page", self.menu())
        self.assertIn("Stop monitoring", self.menu())
        self.assertNotIn("Start monitoring", self.menu())
        self.icon.icon.notify.assert_not_called()

    def test_it_says_when_the_monitoring_is_off(self):
        self.look(RUNNING)
        self.look(STOPPED)
        self.assertIn("NOT monitoring", self.icon.icon.title)
        self.assertIn("Start monitoring", self.menu())
        self.look(STOPPED)
        self.icon.icon.notify.assert_called_once()                  # once, not every few seconds

    def test_a_stopped_web_page_is_not_called_fine(self):
        self.look(RUNNING, web=STOPPED)
        self.assertIn("web page is off", self.icon.icon.title)
        self.assertIn("Start monitoring", self.menu())

    def test_stopping_asks_windows_for_administrator_rights(self):
        with mock.patch.object(service_icon.ctypes, "windll") as windll:
            windll.shell32.ShellExecuteW.return_value = 42
            service_icon.ask_admin("stop")
        self.assertEqual(windll.shell32.ShellExecuteW.call_args.args[1:4], ("runas", sys.executable, "--services stop"))

    def test_both_services_stop_and_start_in_the_right_order(self):
        for command, expected in (("stop", [service_icon.WEB, service_icon.ENGINE]), ("start", [service_icon.ENGINE, service_icon.WEB])):
            now = RUNNING if command == "stop" else STOPPED
            with mock.patch.object(service_icon, "state", return_value=now), mock.patch.object(service_icon, "win32serviceutil") as util:
                self.assertEqual(service_icon.control(command), 0)
            used = util.StopService if command == "stop" else util.StartService
            self.assertEqual([c.args[0] for c in used.call_args_list], expected)

    def test_it_never_loads_the_engine(self):
        """It runs as the person who is signed in, who may not open the private data."""
        code = ("import service_icon, tray, sys; tray.make_icon(True);"
                "print(sorted({'monitor', 'store', 'settings', 'service', 'users', 'engine_api', 'app'} & set(sys.modules)))")
        out = subprocess.run([sys.executable, "-c", code], cwd=HERE, capture_output=True, text=True, timeout=60)
        self.assertEqual(out.stdout.strip(), "[]", out.stderr)

    def test_a_second_icon_closes_quietly_when_the_first_has_higher_rights(self):
        refused = service_icon.pywintypes.error(5, "CreateMutex", "Access is denied.")
        with mock.patch.object(service_icon.win32event, "CreateMutex", side_effect=refused), mock.patch.object(service_icon, "ServiceIcon") as icon:
            self.assertEqual(service_icon.main(), 0)
        icon.assert_not_called()

    def test_the_names_are_those_of_the_services(self):
        self.assertEqual((service_icon.ENGINE, service_icon.WEB), (winservice.NAME, data_dir.WEB_SERVICE))


class Address(unittest.TestCase):
    """The icon cannot read the private settings, so the engine writes down where the web page is."""
    def setUp(self):
        testenv.clean()

    def test_it_follows_the_settings(self):
        self.assertEqual(service_icon.web_address(), "https://localhost:1717")      # nothing written yet
        svc = service.Service(settings.load())
        svc.web_page = "service"
        svc.save_settings(dict(svc.cfg, web_port=2020, web_https=False))
        self.assertEqual(service_icon.web_address(), "http://localhost:2020")

    def test_only_this_pc_is_ever_opened(self):
        for text in ("https://example.com", "https://localhost:1717@example.com", "file:///c:/x.exe", ""):
            with open(data_dir.ADDRESS_FILE, "w", encoding="ascii") as f:
                f.write(text)
            self.assertEqual(service_icon.web_address(), "https://localhost:1717")


class Setup(unittest.TestCase):
    def test_the_icon_starts_at_every_sign_in_and_after_the_setup(self):
        iss = text_of("installer.iss")
        self.assertRegex(iss, r'Name: "\{commonstartup\}\\[^"]+"; Filename: "\{app\}\\\{#ExeName\}"; Parameters: "--icon"; Tasks: service')
        line, = [x for x in iss.splitlines() if x.startswith("Filename:") and "Show the icon" in x]
        self.assertIn("postinstall", line)
        # Through Explorer, so it never gets the rights of a setup that build.bat started as Administrator.
        self.assertTrue(line.startswith(r'Filename: "{win}\explorer.exe"; Parameters: """{commonstartup}\Network Monitor icon.lnk"""'), line)

    def test_the_icon_closes_before_files_are_replaced_or_removed(self):
        iss = text_of("installer.iss")
        self.assertRegex(iss, r"function PrepareToInstall[^;]*;[^;]*\n\s*StopService;\s*CloseIcon;")
        self.assertIn("CloseIcon", iss[iss.index("procedure CurUninstallStepChanged"):])

    def test_the_build_is_not_blocked_by_the_services(self):
        """It told people to quit from a tray icon that did not exist."""
        build = text_of("build.bat")
        self.assertNotIn("tasklist", build)
        self.assertIn(r"-match '' --icon\s*$''", text_of("installer.iss"))
        pattern = re.search(r"-notmatch '([^']+)'", build).group(1)
        for args, blocks in (("--service", False), ("--web-service", False), ("--icon", False), ("--icon ", False), ("", True), ("--tray", True)):
            self.assertEqual(not re.search(pattern, f'"C:\\Program Files\\Network Monitor\\NetworkMonitor.exe" {args}'), blocks, args)

    def test_the_shortcut_shows_the_icon_and_the_page(self):
        with mock.patch.object(app.sys, "frozen", True, create=True), mock.patch.object(service_icon, "state", return_value=RUNNING), \
                mock.patch.object(service_icon, "show") as show:
            self.assertTrue(app.icon_instead([]))
            self.assertFalse(app.icon_instead(["--reset-admin"]))
        show.assert_called_once()
        with mock.patch.object(app.sys, "frozen", True, create=True), mock.patch.object(service_icon, "state", return_value=STOPPED):
            self.assertFalse(app.icon_instead([]))                  # the window opens: needed to reset the admin sign-in


if __name__ == "__main__":
    unittest.main()
