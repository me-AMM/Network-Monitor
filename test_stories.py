"""python -m pytest test_stories.py  - incidents as plain sentences, outages that belong together, and "check again"."""
import testenv                                                      # first: keeps the tests away from real data
import threading, unittest
from unittest import mock

import engine_api, monitor, rules, scan_incidents, scheduler, shared, stories
import test_device_ids, test_split
from test_split import ask

KINDS = {"wifi": "network"}


def row(name="cam", kind="No ping response", at="2026-12-28 14:31:00", end="", details="No reply to 3 checks in a row.", n=[0], **more):
    n[0] += 1
    return dict({"incident_id": f"I{n[0]}", "device_name": name, "ip_address": "10.0.0.1", "incident_type": kind, "severity": "High",
                 "status": "Resolved" if end else "Open", "detected_at": at, "resolved_at": end, "details": details, "found_by": "Ping"}, **more)


def kind_of(name):
    return KINDS.get(name, "other")


class Sentences(unittest.TestCase):
    def test_every_type_of_incident_has_all_three_steps(self):
        types = ["No ping response", "Risky service open (port 23)", "Risky service open (UDP port 161)", "New open port (port 80)",
                 "New open port (UDP port 53)", "Software changed (port 80)", "Software changed (OS)", "Device changed (MAC)"]
        self.assertEqual({t.split(" (")[0] for t in types}, {"No ping response", *monitor.SCAN_PREFIXES})          # none is missing
        for t in types:
            p = stories.problem(row(kind=t, details="Telnet: Not encrypted. How to fix it: Turn it off. How sure: Confirmed."))
            for step in ("short", "title", "wrong", "why", "fix"):
                self.assertTrue(p[step], (t, step))
            self.assertNotEqual(p["sort"], "other", t)
        self.assertEqual(stories.problem(row(kind="Log integrity problem"))["sort"], "other")

    def test_a_risk_says_the_same_as_the_scan(self):
        """The story of a real finding, once with the scan and once only with the saved details."""
        scan = test_device_ids.scan_of("10.0.0.1", ports=(23,))
        scan["ports"][0].update(service="telnet", method="probed", conf="10")
        found = rules.evaluate(scan)
        want = scan_incidents._wanted(scan, found, None)
        (kind, (severity, details)), = want.items()
        r = row(kind=kind, details=details, severity=severity, found_by="Quick")
        entry = {"Quick": {"scan": scan, "findings": found}, "Deep": None, "UDP": None}
        with_scan, without = stories.problem(r, stories.finding_for(r, entry)), stories.problem(r)
        for step in ("title", "why", "fix", "sure"):
            self.assertEqual(with_scan[step], without[step], step)
        self.assertEqual(with_scan["fix"], [found[0]["action"]])
        self.assertIsNone(stories.finding_for(dict(r, incident_type="Risky service open (UDP port 23)"), entry))

    def test_down_from_the_start_is_said_honestly(self):
        p = stories.problem(row(details=f"{stories.AT_START} No reply to 3 checks in a row."))
        self.assertIn("does not answer", p["title"])
        self.assertNotIn("stopped", p["title"])


class Together(unittest.TestCase):
    def at(self, second, name, **kw):
        return row(name, at=f"2026-12-28 14:3{second // 60}:{second % 60:02}", **kw)

    def test_three_at_the_same_moment_belong_together(self):
        near = [self.at(0, "a"), self.at(4, "wifi"), self.at(40, "c")]
        far = [self.at(300, "d"), self.at(301, "e")]                                    # only two
        groups = stories.together(far + near)
        self.assertEqual([[r["device_name"] for r in g] for g in groups], [["a", "wifi", "c"]])
        self.assertEqual(stories.lead_of(["a", "wifi", "c"], kind_of), "wifi")
        self.assertEqual(stories.lead_of(["a", "c"], kind_of), "")

    def test_one_device_three_times_or_down_from_the_start_is_no_group(self):
        self.assertEqual(stories.together([self.at(s, "a", end="2026-12-28 14:40:00") for s in (0, 9, 20)]), [])
        self.assertEqual(stories.together([self.at(0, n, details=stories.AT_START) for n in "abcd"]), [])

    def test_history(self):
        rows = [self.at(0, n, end="2026-12-28 14:52:00") for n in ("a", "b", "wifi")] + [
            row("tv", at="2026-12-27 08:02:00", end="2026-12-27 08:09:00"),
            row("cam", "Risky service open (port 23)", at="2026-12-26 10:00:00", details="Telnet: Bad. How to fix it: Off. How sure: Sure."),
            row("nas", "New open port (port 80)", at="2026-12-25 10:00:00", end="2026-12-25 11:00:00", details="Port 80. Accepted as normal."),
            row("old", at="2026-12-24 10:00:00", end="2026-12-25 10:00:00", details="Closed because the device was changed or removed"),
            row("bad", at="")]
        seen = stories.history(rows, kind_of)
        self.assertEqual([e["title"] for e in seen], ["3 devices went quiet together", "tv stopped answering", "cam: Telnet",
                                                       "Something new is running on nas", "old stopped answering"])
        self.assertEqual([e["ending"] for e in seen], ["all back at 14:52, after 22 min", "back at 08:09, after 7 min", "",
                                                       "accepted as normal at 11:00", "closed at 10:00 on 25 December, because the device was changed or removed"])
        self.assertEqual((seen[0]["kind"], seen[2]["open"], seen[0]["open"]), ("network", ["cam"], []))
        self.assertIn("my guess", seen[0]["text"])


class Engine(unittest.TestCase):
    setUp = test_split.Rights.setUp

    def test_the_overview_tells_the_problems(self):
        entry = {"Quick": {"scan": {"scanned_at": "2026-12-28 14:00:00", "status": "ok", "os_guess": ""}, "findings": [], "scan_type": "Quick",
                           "device_type": "Likely IP camera", "risk": "None found"}, "Deep": None, "UDP": None}
        with shared.LOCK:
            shared.STATE["scans"] = {"cam": entry}
            shared.STATE["reports"] = [row(), row(end="2026-12-28 15:00:00"), row("Network Monitor", "Log integrity problem")]
        seen = ask("overview", token=self.admin)["ok"]
        self.assertEqual([p["sort"] for p in seen["rows"][0]["problems"]], ["quiet"])
        self.assertEqual(seen["rows"][0]["scans"], {"Quick": ["2026-12-28 14:00:00", True]})
        self.assertEqual([p["type"] for p in seen["system"]], ["Log integrity problem"])
        viewer = ask("overview", token=self.viewer)["ok"]
        self.assertEqual((viewer["system"], viewer["together"], set(viewer["rows"][0])), ([], [], {"name", "status", "time"}))
        self.assertEqual(ask("device_details", token=self.admin, name="cam")["ok"]["shown"]["scan_type"], "Quick")
        self.assertIn("error", ask("device_details", token=self.admin, name="nobody"))
        self.assertEqual(len(ask("history", token=self.admin)["ok"]["events"]), 3)

    def test_check_again_starts_the_right_check(self):
        svc = engine_api.API.svc
        svc.worker, svc.scans = mock.Mock(), mock.Mock()
        self.assertIn("ok", ask("check_again", token=self.admin, name="cam", kind="Ping"))
        svc.worker.send.assert_called_with("check_now")
        self.assertIn("Allow scanning", ask("check_again", token=self.admin, name="cam", kind="Quick")["error"])
        with mock.patch.object(svc, "has_consent", lambda: True):
            for kind in ("Quick", "Deep", "UDP"):
                self.assertIn("ok", ask("check_again", token=self.admin, name="cam", kind=kind))
                svc.scans.again.assert_called_with("cam", kind)
            self.assertIn("error", ask("check_again", token=self.admin, name="8.8.8.8", kind="Quick"))
            self.assertIn("error", ask("check_again", token=self.admin, name="cam", kind="Everything"))


class ScanAgain(unittest.TestCase):
    """A scan that is asked for while another one runs must look again afterwards: the running one may have started too early."""
    def test_it_waits_and_then_runs(self):
        go, started, ran = threading.Event(), threading.Event(), []

        def scan(name, ip, kind):
            ran.append(kind)
            started.set()
            go.wait(5)
            return {"name": name, "ip": ip, "scan": {"status": "ok"}, "scan_type": kind}
        done = threading.Semaphore(0)
        with mock.patch.object(scheduler.scanflow, "run_scan", scan):
            s = scheduler.ScanScheduler(on_result=lambda n, r: done.release())
            s.set_devices([("cam", "10.0.0.1")])
            self.addCleanup(s.stop)
            s.again("cam", "Quick")
            self.assertTrue(started.wait(5))
            s.again("cam", "Quick")
            self.assertEqual(s.deep(["cam"]), 1)                    # a Deep scan looks at everything the Quick one does
            s.again("cam", "Quick")
            s.again("not there", "Quick")
            go.set()
            self.assertTrue(done.acquire(timeout=5) and done.acquire(timeout=5))
        self.assertEqual(ran, ["Quick", "Deep"])

    def test_the_page_still_says_scanning_while_the_second_one_runs(self):
        svc = test_device_ids.new_service([("cam", "10.0.0.1")])
        self.addCleanup(svc.stopping.set)
        svc.scans = mock.Mock()
        svc.scans.status.return_value = {"cam": "Deep"}
        svc._handle(("scan_start", "cam", "Quick"))
        svc._handle(("scan_start", "cam", "Deep"))                                      # the second starts before the first is handed in
        svc._handle(("scan_done", "cam", {"scan_type": "Quick"}))
        self.assertEqual((svc.busy, shared.STATE["busy"]), ({"cam": "Deep"}, {"cam": "Deep"}))
        svc.scans.status.return_value = {}
        svc._handle(("scan_done", "cam", {"scan_type": "Deep"}))
        self.assertEqual((svc.busy, shared.STATE["busy"]), ({}, {}))


if __name__ == "__main__":
    unittest.main()
