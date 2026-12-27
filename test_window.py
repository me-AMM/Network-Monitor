"""python -m pytest test_window.py  - the small window: first-time setup and status. It is created for real, but never shown."""
import testenv                                                      # first: keeps the tests away from real data
import os, tkinter, unittest
from unittest import mock

import engine_api, events, gui, monitor, service, settings, shared, totp, tray, users


class Window(unittest.TestCase):
    def setUp(self):
        testenv.clean()
        with shared.LOCK:
            shared.STATE.update(snaps={}, reports=[], scans={}, moves={}, busy={})
        self.opened = []
        fake_tray = mock.Mock(running=True)
        web = {"port": 1717, "scheme": "https", "error": "", "first_run": False}
        for p in (mock.patch.object(service, "CONSENT_FILE", os.path.join(testenv.TMP, "scan_consent.txt")),
                  mock.patch.object(service.Service, "start"), mock.patch.object(tray, "Tray", return_value=fake_tray),
                  mock.patch.dict(shared.WEB, web), mock.patch.object(gui, "open_path", self.opened.append)):
            p.start()
            self.addCleanup(p.stop)
        events.init(testenv.TMP, monitor.get_all_incidents)
        service.write_devices([("cam", "10.0.0.1")])
        self.tray = fake_tray

    def window(self):
        self.svc = engine_api.API.svc = service.Service(dict(settings.DEFAULTS))
        self.svc.web_url = "https://10.0.0.5:1717"
        try:
            w = gui.App(self.svc, start_hidden=True)
        except tkinter.TclError as e:
            self.skipTest(f"no screen: {e}")
        self.addCleanup(self.close, w)
        return w

    def close(self, w):
        events.JOURNAL = None
        self.svc.stopping.set()
        try:
            w.destroy()
        except tkinter.TclError:
            pass

    def test_first_time_setup(self):
        w = self.window()
        self.assertEqual(w.drawn, "setup")
        for first, second, problem in (("short", "short", "at least"), ("long enough", "different", "do not match")):
            for entry, text in ((w.pw, first), (w.pw2, second)):
                entry.delete(0, "end")
                entry.insert(0, text)
            w.finish_setup()
            self.assertIn(problem, w.error.cget("text"))
            self.assertFalse(users.has_admin())
        w.pw2.delete(0, "end")
        w.pw2.insert(0, "long enough")
        w.finish_setup()
        self.assertEqual(w.drawn, "status")
        self.assertEqual(users.check("admin", "long enough")["role"], "admin")
        self.assertFalse(self.svc.has_consent())                    # the box was not ticked
        self.assertEqual(self.opened, ["https://localhost:1717"])
        with open(events.JOURNAL.path, encoding="utf-8") as f:
            text = f.read()
        self.assertIn("USER_ADDED", text)
        self.assertNotIn("long enough", text)

    def test_scanning_is_allowed_only_with_the_tick(self):
        w = self.window()
        for entry in (w.pw, w.pw2):
            entry.insert(0, "long enough")
        w.agree.select()
        w.finish_setup()
        self.assertTrue(self.svc.has_consent())

    def test_setup_cannot_replace_a_password(self):
        w = self.window()
        users.save("admin", "set on the web page", "admin")
        for entry in (w.pw, w.pw2):
            entry.insert(0, "long enough")
        w.finish_setup()
        self.assertIsNotNone(users.check("admin", "set on the web page"))
        w.refresh()
        self.assertEqual(w.drawn, "status")

    def test_reset_after_a_lost_phone(self):
        users.save("admin", "long enough", "admin")
        users.connect_app("admin", totp.new_key(), 1)
        w = self.window()
        w.show_reset()
        self.assertEqual(w.drawn, "setup")
        w.show_reset(False)
        self.assertEqual(w.drawn, "status")
        w.show_reset()
        for entry in (w.pw, w.pw2):
            entry.insert(0, "a new password")
        w.finish_setup()
        self.assertEqual(w.drawn, "status")
        self.assertIsNotNone(users.check("admin", "a new password"))
        self.assertNotIn("totp", users.load()["admin"])

    def test_status_and_tray(self):
        users.save("admin", "long enough", "admin")
        w = self.window()
        self.assertIn("10.0.0.5:1717", w.address.cget("text"))
        self.assertIn("1 device", w.counts.cget("text"))
        w.commands.put("pause")
        w._poll()
        self.assertTrue(self.svc.paused)
        self.assertIn("Paused", w.state_label.cget("text"))
        w.commands.put("web")
        w._poll()
        self.assertEqual(self.opened, ["https://localhost:1717"])
        monitor.LISTENERS.append(self.svc._on_incident)
        monitor.create_incident("cam", "10.0.0.1", monitor.now())
        monitor.LISTENERS.clear()
        self.svc.events.put(("incidents", monitor.get_all_incidents()))
        w._poll()
        self.tray.set_count.assert_called_with(1)
        self.assertIn("cam: ", self.tray.notify.call_args[0][0])

    def test_another_port_when_the_web_page_cannot_start(self):
        users.save("admin", "long enough", "admin")
        shared.WEB.update(port=None, error="Port 1717 is busy.")
        w = self.window()
        self.assertIn("busy", w.address.cget("text"))
        self.assertTrue(w.port_row.winfo_manager())
        for text, saved in (("80", 1717), ("abc", 1717), ("1818", 1818)):
            w.port.delete(0, "end")
            w.port.insert(0, text)
            w.change_port()
            self.assertEqual(self.svc.cfg["web_port"], saved)
        self.assertEqual(settings.load()["web_port"], 1818)

    def test_closing_hides_only_when_there_is_a_tray_icon(self):
        users.save("admin", "long enough", "admin")
        w = self.window()
        with mock.patch.object(w, "quit_app") as quit_app:
            w._close_button()
            self.assertFalse(quit_app.called)
            self.assertEqual(w.state(), "withdrawn")
            self.tray.running = False
            w._close_button()
            self.assertTrue(quit_app.called)


if __name__ == "__main__":
    unittest.main()
