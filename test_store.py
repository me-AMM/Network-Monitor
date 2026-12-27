"""python -m pytest test_store.py  - the database: nothing may be lost, doubled or half-written.
An outage must be recorded and alerted also when the disk is full or the program stops halfway, and the integrity check must
report real outside changes only. (Phase 1, bug 3 was about incident_reports.csv open in Excel. That file is gone.)"""
import testenv                                                      # first: keeps the tests away from real data
import csv, glob, json, os, queue, shutil, sqlite3, unittest
from unittest import mock

import app, csv_safe, device_ids, events, monitor, old_files, scan_incidents, scanflow, service, settings, store, users, worker

DEV = [("cam", "192.168.1.30")]


def journal_actions():
    with open(events.JOURNAL.path, encoding="utf-8") as f:
        return [e["action"] for e in map(json.loads, f) if e["action"].startswith("INCIDENT_")]


def restart():
    """What a new start of the program does: nothing is remembered, everything is read from disk."""
    store.db.close()
    monitor._cache.update(rows=None, stamp=None)


class Changes(unittest.TestCase):
    def setUp(self):
        testenv.clean()
        restart()
        self.assertEqual(events.init(testenv.TMP, monitor.get_all_incidents), [])
        self.told = []
        self.listener = lambda event, row: self.told.append((event, row["incident_type"]))
        monitor.LISTENERS.append(self.listener)
        patch = mock.patch.object(monitor, "FAILS_BEFORE_INCIDENT", 1)      # these tests are about storage, not about counting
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

    def fail_at(self, step):
        """The disk refuses step 1 (remember), 2 (journal) or 3 (database) of the next change."""
        if step == 1:
            return mock.patch.object(store.db, "put", side_effect=store.StoreError("disk full"))
        if step == 2:
            return mock.patch.object(events, "incident_events", side_effect=OSError(28, "disk full"))
        return mock.patch.object(store, "add_incidents", side_effect=sqlite3.OperationalError("disk full"))

    def test_an_outage_is_recorded_once_and_alerted_once(self):
        for step in (1, 2, 3):
            for crash in (False, True):
                with self.subTest(step=step, crash=crash):
                    self.tearDown()
                    self.setUp()
                    self.ping("reachable")
                    with self.fail_at(step):
                        self.ping("no_response")
                    if crash:
                        restart()
                    self.ping("no_response")
                    self.ping("no_response")
                    self.assertEqual([r["status"] for r in store.db.incidents(False)], ["Open"])
                    self.assertEqual(journal_actions(), ["INCIDENT_OPENED"])
                    self.assertEqual(self.told, [("opened", "No ping response")])
                    self.assertEqual(self.problems(), [])

    def test_a_recovery_is_recorded_once(self):
        for step in (1, 2, 3):
            with self.subTest(step=step):
                self.tearDown()
                self.setUp()
                self.ping("no_response")
                with self.fail_at(step):
                    self.ping("reachable")
                restart()
                self.ping("reachable")
                self.assertEqual([r["status"] for r in store.db.incidents(False)], ["Resolved"])
                self.assertEqual(journal_actions(), ["INCIDENT_OPENED", "INCIDENT_RESOLVED"])
                self.assertEqual(self.told[-1], ("resolved", "No ping response"))
                self.assertEqual(self.problems(), [])

    def test_archiving_that_was_cut_off_makes_no_duplicates(self):
        monitor.create_incident("old", "10.0.0.1", "2020-01-01 00:00:00")
        monitor.resolve_incident("old", "2020-01-02 00:00:00")
        with self.fail_at(3), self.assertRaises(OSError):
            monitor.archive_old()
        restart()
        monitor.finish_change()
        self.assertEqual((len(store.db.incidents(False)), len(store.db.incidents(True))), (0, 1))
        self.assertEqual(journal_actions().count("INCIDENT_ARCHIVED"), 1)
        self.assertEqual(self.problems(), [])

    def test_changes_outside_the_app_are_reported(self):
        for n in ("a", "b", "c"):
            monitor.create_incident(n, "10.0.0.1", monitor.now())
        other = sqlite3.connect(store.db.path)
        other.execute("UPDATE incidents SET severity = 'Low' WHERE device_name = 'a'")
        other.execute("DELETE FROM incidents WHERE device_name = 'b'")
        other.commit()
        other.close()
        found = self.problems()
        self.assertEqual(len(found), 2, found)
        self.assertTrue(any("'severity' was changed outside" in p for p in found), found)
        self.assertTrue(any("missing from the incident list" in p for p in found), found)

    def test_all_or_nothing(self):
        store.db.save_devices(DEV)
        with self.assertRaises(RuntimeError), store.db.change() as con:
            con.execute("DELETE FROM devices")
            raise RuntimeError("stop")
        self.assertEqual(store.db.devices(), DEV)


class Damage(unittest.TestCase):
    def setUp(self):
        testenv.clean()
        store.db.save_devices(DEV)
        store.backup_today()

    def break_it(self):
        store.db.close()
        with open(store.db.path, "r+b") as f:
            f.write(b"this is not a database" * 50)

    def test_a_damaged_database_is_replaced_by_the_newest_good_copy(self):
        folder = store.backup_folder()
        with open(os.path.join(folder, "netmon_2099-01-01.db"), "wb") as f:
            f.write(b"a copy that is damaged too" * 99)
        self.break_it()
        text = store.repair()
        self.assertIn("was restored", text)
        self.assertEqual(store.db.devices(), DEV)
        self.assertEqual(len(glob.glob(store.db.path + ".damaged-*")), 1)
        self.assertEqual(store.repair(), "")

    def test_without_a_good_copy_nothing_is_changed(self):
        shutil.rmtree(store.backup_folder())
        self.break_it()
        with self.assertRaises(store.StoreError):
            store.repair()
        self.assertTrue(os.path.exists(store.db.path))

    def test_a_damaged_database_never_replaces_a_good_copy(self):
        for p in glob.glob(os.path.join(store.backup_folder(), "*.db")):
            os.rename(p, os.path.join(store.backup_folder(), "netmon_2020-01-01.db"))
        self.break_it()
        self.assertRaises(store.StoreError, store.backup_today)
        self.assertEqual(os.listdir(store.backup_folder()), ["netmon_2020-01-01.db"])

    def test_the_newest_seven_copies_are_kept(self):
        for p in glob.glob(os.path.join(store.backup_folder(), "*.db")):
            for d in range(1, 10):
                shutil.copy(p, os.path.join(store.backup_folder(), f"netmon_2020-01-0{d}.db"))
            os.remove(p)
        store.backup_today()
        self.assertEqual(len(os.listdir(store.backup_folder())), 7)
        self.assertNotIn("netmon_2020-01-03.db", os.listdir(store.backup_folder()))


INCIDENTS = [dict(zip(store.FIELDS, r)) for r in (
    ("INC-1", "cam 1", "10.0.0.1", "No ping response", "High", "Resolved", "2026-01-01 10:00:00", "2026-01-01 11:00:00", "Größe, \"quoted\"\nline 2", "Ping"),
    ("INC-2", "cam 1", "10.0.0.1", "Risky service open (port 23)", "High", "Open", "2026-01-02 10:00:00", "", "=1+1 is text", "Quick"))]
OLD = dict(INCIDENTS[0], incident_id="INC-0")


class Import(unittest.TestCase):
    """From the files of 4.3.0 and older."""
    def setUp(self):
        testenv.clean()
        store.db.close()
        self.write()

    def path(self, name):
        return os.path.join(testenv.TMP, name)

    def rows(self, name, rows):
        with open(self.path(name), "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=store.FIELDS)
            w.writeheader()
            w.writerows({k: csv_safe.csv_safe(v) for k, v in r.items()} for r in rows)

    def json(self, name, value):
        os.makedirs(os.path.dirname(self.path(name)), exist_ok=True)
        with open(self.path(name), "w", encoding="utf-8") as f:
            json.dump(value, f)

    def write(self):
        with open(self.path("devices.csv"), "w", encoding="utf-8") as f:
            f.write("device_name,ip_address\ncam 1,10.0.0.1\nrouter,10.0.0.254\n")
        self.rows("incident_reports.csv", INCIDENTS)
        self.rows("incident_archive.csv", [OLD])
        self.json("settings.json", {"theme": "light", "mail_to": "a@b.example", "web_port": 1800})
        self.json("users.json", {"admin": {"hash": "x", "role": "admin", "ver": 3}})
        self.json("scans/device_ids.json", {"cam 1": {"id": "aa11", "ip": "10.0.0.1"}, "router": {"id": "bb22", "ip": "10.0.0.254"}})
        self.json("scans/baseline_aa11_quick.json", {"ip": "10.0.0.1", "ports": []})

    def old_files(self):
        return {n: open(self.path(n), "rb").read() for n in
                ("devices.csv", "incident_reports.csv", "incident_archive.csv", "settings.json", "users.json",
                 "scans/device_ids.json", "scans/baseline_aa11_quick.json") if os.path.exists(self.path(n))}

    def assert_everything_is_there(self):
        self.assertEqual(store.db.devices(), [("cam 1", "10.0.0.1"), ("router", "10.0.0.254")])
        self.assertEqual(monitor.get_all_incidents(), [OLD] + INCIDENTS)
        self.assertEqual((settings.load()["mail_to"], settings.load()["web_port"]), ("a@b.example", 1800))
        self.assertEqual(users.load()["admin"]["ver"], 3)
        self.assertEqual(scan_incidents.load_baseline("cam 1", "Quick")["ip"], "10.0.0.1")

    def test_everything_moves_and_the_old_files_are_kept(self):
        before = self.old_files()
        report = old_files.import_old()
        restart()
        self.assert_everything_is_there()
        self.assertEqual((report["devices"], report["incidents"], report["left"], report["damaged"]), (2, 3, [], []))
        self.assertEqual(self.old_files(), {})
        for name, content in before.items():
            with open(os.path.join(report["folder"], name), "rb") as f:
                self.assertEqual(f.read(), content, name)
        self.assertIsNone(old_files.import_old())

    def test_cut_off_at_every_step(self):
        """The program is killed at the 1st, 2nd, 3rd ... file operation. The next start must end with everything."""
        class Killed(BaseException):
            pass

        def killer(real, after):
            count = [0]

            def run(*args, **kw):
                count[0] += 1
                if count[0] == after:
                    raise Killed()
                return real(*args, **kw)
            return run

        cuts = 0
        for target, name in ((os, "replace"), (os, "makedirs"), (store.sqlite3, "connect"), (store.Database, "change"), (store.Database, "read")):
            for after in range(1, 30):
                testenv.clean()
                store.db.close()
                self.write()
                before = self.old_files()
                try:
                    with mock.patch.object(target, name, killer(getattr(target, name), after)):
                        old_files.import_old()
                    break                                       # it does not use this so often: every step was cut once
                except Killed:
                    cuts += 1
                if not os.path.exists(self.path("netmon.db")):
                    self.assertEqual(self.old_files(), before)  # before the switch the old files are complete
                restart()
                old_files.import_old()
                self.assert_everything_is_there()
        self.assertGreater(cuts, 12)

    def test_a_difference_stops_the_import(self):
        before = self.old_files()
        real = store.add_incidents
        with mock.patch.object(store, "add_incidents", lambda con, rows, a=0: real(con, rows[:-1], a)):
            self.assertRaises(OSError, old_files.import_old)
        self.assertEqual(self.old_files(), before)
        self.assertFalse(os.path.exists(self.path("netmon.db")))

    def test_nothing_can_make_an_empty_database_before_the_import(self):
        self.assertRaises(store.StoreError, store.db.put, "users", {})
        self.assertFalse(os.path.exists(self.path("netmon.db")))
        app.open_data()
        self.assert_everything_is_there()

    def setup_step(self):
        out = self.path("result.txt")
        with mock.patch.object(app.data_dir, "prepare", return_value=None), mock.patch.object(app.data_dir, "is_private", return_value=True), \
                mock.patch.object(app.events, "load_key"), mock.patch.object(app, "_instance_lock", None), \
                mock.patch.object(app.monitor, "DATA_DIR", testenv.TMP):
            code = app.prepare_for_setup(out)
            if app._instance_lock:
                app._instance_lock.release()
        with open(out, encoding="ascii") as f:
            return code, f.read()

    def test_the_setup_moves_the_data(self):
        """Otherwise a problem would only show when the service starts, where nobody sees it."""
        self.assertEqual(self.setup_step()[0], 0)
        self.assertEqual(self.old_files(), {})
        restart()
        self.assert_everything_is_there()

    def test_the_setup_reports_an_import_that_failed(self):
        before = self.old_files()
        with mock.patch.object(old_files, "_build", side_effect=OSError("no space")):
            code, text = self.setup_step()
        self.assertEqual(code, 1)
        self.assertIn("no space", text)
        self.assertEqual(self.old_files(), before)

    def test_an_older_version_that_ran_again_changes_nothing(self):
        old_files.import_old()
        self.rows("incident_reports.csv", [])
        self.assertFalse(old_files.import_old()["imported"])
        restart()
        self.assertEqual(len(monitor.get_all_incidents()), 3)

    def test_changes_that_430_could_not_write_yet(self):
        new = dict(INCIDENTS[1], incident_id="INC-3")
        self.json("incident_pending.json", {"new": [new], "changed": {"INC-2": {"status": "Resolved", "details": "closed"}}, "archive": [INCIDENTS[0]]})
        old_files.import_old()
        restart()
        self.assertEqual([(r["incident_id"], r["status"]) for r in store.db.incidents(False)], [("INC-2", "Resolved"), ("INC-3", "Open")])
        self.assertEqual([r["incident_id"] for r in store.db.incidents(True)], ["INC-0", "INC-1"])

    def test_the_integrity_check_is_clean_after_the_import(self):
        events.init(testenv.TMP, lambda: [OLD] + INCIDENTS)     # the journal of 4.3.0
        try:
            old_files.import_old()
            restart()
            self.assertEqual(events.run_check(monitor.get_all_incidents), [])
        finally:
            events.JOURNAL = None

    def test_strange_old_files(self):
        self.rows("incident_reports.csv", [INCIDENTS[0], INCIDENTS[1], dict(INCIDENTS[1], device_name="copy")])
        with open(self.path("settings.json"), "w") as f:
            f.write("{ damaged")
        report = old_files.import_old()
        restart()
        self.assertEqual(report["damaged"], ["settings.json"])
        self.assertTrue(os.path.exists(os.path.join(report["folder"], "settings.json")))
        self.assertEqual([r["incident_id"] for r in store.db.incidents(False)], ["INC-1", "INC-2", "INC-2-2"])
        self.assertEqual(settings.load(), settings.DEFAULTS)

    def test_scan_files_named_after_the_device(self):
        """4.2.0: "cam 1" and "cam_1" shared their files. Only files with the right address may be taken over."""
        testenv.clean()
        with open(self.path("devices.csv"), "w") as f:
            f.write("device_name,ip_address\ncam 1,10.0.0.1\ncam_1,10.0.0.2\n")
        self.json("scans/baseline_cam_1_quick.json", {"ip": "10.0.0.2", "ports": []})
        self.json("scans/baseline_cam_1.json", {"ip": "10.0.0.1", "ports": []})         # version 1: no scan type
        old_files.import_old()
        restart()
        found = lambda name, kind: (scan_incidents.load_baseline(name, kind) or {}).get("ip")
        self.assertEqual([found("cam 1", "Quick"), found("cam 1", "Deep"), found("cam_1", "Quick"), found("cam_1", "Deep")],
                         [None, "10.0.0.1", "10.0.0.2", None])


if __name__ == "__main__":
    unittest.main()
