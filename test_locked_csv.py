"""python test_locked_csv.py  - incident_reports.csv is open in Excel (Phase 1, bug 3).
An outage must still be recorded and alerted, nothing may be lost or doubled, and the integrity check
must report real outside edits only. Windows only: the lock is the same kind Excel uses."""
import testenv                                                      # first: keeps the tests away from real data
import contextlib, csv, ctypes, datetime, json, os, queue, unittest
from unittest import mock

import events, monitor, worker

testenv.use_temp_files()
DEV = [("cam", "192.168.1.30")]


@contextlib.contextmanager
def excel_lock(path):
    """Other programs may read the file, but not write, replace or delete it."""
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.restype = ctypes.c_void_p
    k.CloseHandle.argtypes = [ctypes.c_void_p]
    handle = k.CreateFileW(ctypes.c_wchar_p(path), 0x80000000, 1, None, 3, 0, None)
    assert handle not in (None, ctypes.c_void_p(-1).value), "could not lock the file"
    try:
        yield
    finally:
        k.CloseHandle(handle)


def on_disk(path=None):
    with open(path or monitor.INCIDENT_FILE, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def journal_actions(prefix="INCIDENT_"):
    with open(events.JOURNAL.path, encoding="utf-8") as f:
        return [e["action"] for e in map(json.loads, f) if e["action"].startswith(prefix)]


def restart():
    """What a new start of the program does: nothing is remembered, everything is read from disk."""
    monitor._cache.update(rows=None, stamp=None, path=None)


class LockedCsv(unittest.TestCase):
    def setUp(self):
        testenv.clean()
        restart()
        monitor.initialize_incident_report()
        self.assertEqual(events.init(testenv.TMP, monitor.get_all_incidents), [])
        self.told = []
        self.listener = lambda event, row: self.told.append((event, row["incident_type"]))
        monitor.LISTENERS.append(self.listener)
        patch = mock.patch.object(monitor, "FAILS_BEFORE_INCIDENT", 1)      # these tests are about files, not about counting
        patch.start()
        self.addCleanup(patch.stop)
        self.worker = worker.MonitorWorker(DEV, queue.Queue())
        self.worker.states["cam"] = self.worker._fresh("cam")

    def tearDown(self):
        monitor.LISTENERS.remove(self.listener)
        events.JOURNAL = None

    def ping(self, result):
        with mock.patch.object(monitor, "check", lambda ip: result), mock.patch.object(self.worker, "_sweep"):
            self.worker._round()

    def problems(self):
        return events.run_check(monitor.get_all_incidents)

    def test_outage_while_locked_is_recorded_alerted_and_saved_later(self):
        self.ping("reachable")
        with excel_lock(monitor.INCIDENT_FILE):
            self.ping("no_response")
            self.assertEqual(self.told, [("opened", "No ping response")])
            self.assertEqual(len(monitor.open_incidents("cam")), 1)
            self.assertEqual(self.problems(), [])
            self.ping("no_response")
        self.ping("no_response")
        self.assertEqual([r["status"] for r in on_disk()], ["Open"])
        self.assertEqual(journal_actions(), ["INCIDENT_OPENED"])
        self.assertEqual(self.problems(), [])

    def test_recovery_while_locked(self):
        self.ping("reachable")
        self.ping("no_response")
        with excel_lock(monitor.INCIDENT_FILE):
            self.ping("reachable")
            self.ping("reachable")
            self.assertEqual(self.told[-1], ("resolved", "No ping response"))
            self.assertEqual(self.problems(), [])
        self.ping("reachable")
        self.assertEqual([r["status"] for r in on_disk()], ["Resolved"])
        self.assertEqual(journal_actions(), ["INCIDENT_OPENED", "INCIDENT_RESOLVED"])
        self.assertEqual(self.problems(), [])

    def test_unsaved_incident_survives_a_restart(self):
        self.ping("reachable")
        with excel_lock(monitor.INCIDENT_FILE):
            self.ping("no_response")
            restart()
            self.assertEqual(len(monitor.open_incidents("cam")), 1)
        restart()
        self.ping("no_response")
        self.assertEqual(len(on_disk()), 1)
        self.assertEqual(self.problems(), [])

    def test_real_outside_edits_are_still_reported(self):
        monitor.create_incident("a", "10.0.0.1", monitor.now())
        monitor.create_incident("b", "10.0.0.2", monitor.now())
        with excel_lock(monitor.INCIDENT_FILE):
            monitor.create_incident("c", "10.0.0.3", monitor.now())
        rows = on_disk()
        rows[0]["severity"] = "Low"                         # changed in Excel and saved ...
        monitor._write_all(rows[:1])                        # ... and row b was deleted
        self.ping("reachable")
        self.assertEqual([r["device_name"] for r in on_disk()], ["a", "c"])
        found = self.problems()
        self.assertEqual(len(found), 2, found)
        self.assertTrue(any("'severity' was changed outside" in p for p in found), found)
        self.assertTrue(any("missing from the CSV" in p for p in found), found)

    def test_archiving_while_locked_makes_no_duplicates(self):
        monitor.create_incident("old", "10.0.0.1", "2020-01-01 00:00:00")
        monitor.resolve_incident("old", "2020-01-02 00:00:00")
        for _ in range(2):
            with excel_lock(monitor.INCIDENT_FILE), contextlib.suppress(PermissionError):
                monitor.archive_old()
        self.assertEqual(self.problems(), [])
        self.ping("reachable")
        with contextlib.suppress(PermissionError):
            monitor.archive_old()
        self.assertEqual((len(on_disk()), len(on_disk(monitor.ARCHIVE_FILE))), (0, 1))
        self.assertEqual(self.problems(), [])

    def test_locked_archive_loses_nothing(self):
        for name, day in (("one", "2020-01-01"), ("two", "2020-02-01")):
            monitor.create_incident(name, "10.0.0.1", day + " 00:00:00")
            monitor.resolve_incident(name, day + " 01:00:00")
            if name == "one":
                monitor.archive_old()
        with excel_lock(monitor.ARCHIVE_FILE):
            with contextlib.suppress(PermissionError):
                monitor.archive_old()
            self.assertEqual(sorted(r["device_name"] for r in monitor.get_all_incidents()), ["one", "two"])
            self.assertEqual(self.problems(), [])
        self.ping("reachable")
        with contextlib.suppress(PermissionError):
            monitor.archive_old()
        self.assertEqual(sorted(r["device_name"] for r in on_disk(monitor.ARCHIVE_FILE)), ["one", "two"])
        self.assertEqual(self.problems(), [])

    def test_full_disk_does_not_stop_the_monitor_and_is_retried(self):
        self.ping("reachable")
        full = OSError(28, "No space left on device")
        with mock.patch.object(events.JOURNAL, "_write", side_effect=full):
            self.ping("no_response")                        # must not raise
            self.ping("no_response")
        self.assertEqual(self.told, [])
        self.ping("no_response")
        self.assertEqual(self.told, [("opened", "No ping response")])
        self.assertEqual(self.problems(), [])


if __name__ == "__main__":
    unittest.main()
