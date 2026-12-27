"""python test_rules.py  - built-in rules and the user's own rules live in two files (Phase 2, step 1).
An upgrade may replace the first one. It must never touch the second one."""
import testenv                                                      # first: keeps the tests away from real data
import csv, os, shutil, unittest
from unittest import mock

import app, monitor, parser, rules, scan_incidents, scanflow

testenv.use_temp_files()
HERE = os.path.dirname(os.path.abspath(__file__))
SEVEN = ["port", "service", "title", "meaning", "risk", "opens_incident", "action"]


def read(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def write(path, rows, columns=None):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, columns or list(rows[0]), extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def telnet_scan():
    scan = parser.empty_scan("192.168.1.30")
    scan.update(scan_type="Quick", scanned_ports="1-65535",
                ports=[{"port": 23, "protocol": "tcp", "service": "telnet", "product": "", "version": ""}])
    return scan


class Rules(unittest.TestCase):
    def setUp(self):
        testenv.clean()
        self.builtin = os.path.join(testenv.TMP, "builtin.csv")      # a copy, so the tests can "upgrade" it
        shutil.copy(os.path.join(HERE, "rules.csv"), self.builtin)
        self.old = os.path.join(testenv.TMP, "rules.csv")            # where version 4.2.0 kept the whole table
        if os.path.exists(self.old):
            os.remove(self.old)
        real = rules.BUILTIN_FILE
        rules.BUILTIN_FILE = self.builtin
        self.addCleanup(setattr, rules, "BUILTIN_FILE", real)
        rules.forget()

    def old_table(self, change=None):
        """The table of version 4.2.0, after change(rows by port) edited it."""
        rows = {r["port"]: r for r in read(os.path.join(HERE, "rules_v420.csv"))}
        if change:
            change(rows)
        write(self.old, list(rows.values()), SEVEN)
        rules.forget()

    def upload(self, **row):
        path = os.path.join(testenv.TMP, "upload.csv")
        write(path, [dict({"service": "X", "title": "My title", "meaning": "My text.", "risk": "Low",
                           "opens_incident": "no", "action": "My advice."}, **row)], SEVEN)
        return rules.merge_file(path)

    # ---- upgrades
    def test_upgrade_brings_new_rules_and_keeps_the_users_edit(self):
        self.upload(port="23")
        rows = read(self.builtin)
        for r in rows:
            if r["port"] in ("21", "23"):
                r["meaning"] = "Better text."
        write(self.builtin, rows + [dict(rows[0], port="60001", title="Brand new")])
        rules.forget()
        table = rules.load_rules()
        self.assertEqual((table[23]["meaning"], table[21]["meaning"]), ("My text.", "Better text."))
        self.assertEqual(table[60001]["title"], "Brand new")

    def test_an_unchanged_old_table_holds_no_edits(self):
        self.old_table()
        self.assertEqual(rules.load_rules()[23]["title"], "Telnet (remote login)")
        self.assertFalse(os.path.exists(rules.USER_FILE))
        self.assertFalse(os.path.exists(self.old))
        self.assertEqual(len(rules.list_backups()), 1, "the old table must be kept as a backup")

    def test_only_the_edited_rows_of_an_old_table_are_kept(self):
        def change(rows):
            rows["23"]["risk"] = "Low"
            rows["7777"] = dict(rows["23"], port="7777", title="My game")
        self.old_table(change)
        self.assertEqual((rules.load_rules()[23]["risk"], rules.load_rules()[7777]["title"]), ("Low", "My game"))
        self.assertEqual(sorted(r["port"] for r in read(rules.USER_FILE)), ["23", "7777"])

    def test_a_rule_the_user_deleted_does_not_open_incidents_again(self):
        self.old_table(lambda rows: rows.pop("23"))
        self.assertEqual(rules.load_rules()[23]["opens_incident"], "no")

    def test_a_bad_row_in_an_old_table_loses_only_that_row(self):
        def change(rows):
            rows["21"]["risk"] = "Terrible"
            rows["22"]["title"] = "My SSH"
        self.old_table(change)
        self.assertEqual((rules.load_rules()[22]["title"], rules.load_rules()[21]["risk"]), ("My SSH", "High"))
        self.assertTrue(any("port 21" in a for a in monitor.ALERTS), "the user must be told")

    def test_the_old_table_stays_when_the_edits_cannot_be_saved(self):
        self.old_table(lambda rows: rows["23"].update(risk="Low"))
        real, rules._write = rules._write, lambda *a: (_ for _ in ()).throw(PermissionError(13, "in use"))
        try:
            with self.assertRaises(rules.RulesError):
                rules.load_rules()
        finally:
            rules._write = real
        self.assertTrue(os.path.exists(self.old))
        self.assertEqual(rules.load_rules()[23]["risk"], "Low")

    # ---- upload and restore
    def test_uploading_a_built_in_rule_is_not_an_edit(self):
        self.upload(port="23")
        path = os.path.join(testenv.TMP, "same.csv")
        write(path, [r for r in read(self.builtin) if r["port"] == "23"], SEVEN)
        self.assertTrue(rules.merge_file(path)["ok"])
        self.assertEqual(read(rules.USER_FILE), [])

    def test_restoring_a_table_of_4_2_0_keeps_the_new_built_in_rules(self):
        self.old_table(lambda rows: rows["23"].update(title="Old edit"))
        rules.load_rules()
        backup = rules.list_backups()[-1]["path"]
        self.upload(port="8888")
        self.assertTrue(rules.restore(backup)["ok"])
        self.assertEqual([r["port"] for r in read(rules.USER_FILE)], ["23"])

    def test_undoing_the_first_upload(self):
        self.upload(port="7777")
        self.assertTrue(rules.restore(rules.list_backups()[-1]["path"])["ok"])
        self.assertNotIn(7777, rules.load_rules())

    def test_the_build_check_notices_a_missing_table(self):
        """build.bat runs this on the new exe. Without it, an exe without its rules would look fine."""
        out = os.path.join(testenv.TMP, "check.txt")
        self.assertEqual(app.check_build(out), 0, open(out, encoding="utf-8").read())
        with mock.patch.object(rules, "V420_FILE", os.path.join(testenv.TMP, "nowhere.csv")):
            self.assertEqual(app.check_build(out), 1)
        os.remove(self.builtin)
        self.assertEqual(app.check_build(out), 1)

    # ---- no table, no verdict
    def _broken(self, breakit):
        scan = telnet_scan()
        self.assertEqual(scanflow.build_result("dev", "192.168.1.30", scan)["risk"], "High")
        self.assertEqual(len(monitor.open_incidents("dev")), 1)
        breakit()
        rules.forget()
        result = scanflow.build_result("dev", "192.168.1.30", telnet_scan())
        self.assertEqual(len(monitor.open_incidents("dev")), 1, "an incident was closed without looking at any rule")
        self.assertTrue(result["problem"])
        self.assertNotIn(result["risk"], ("Low", "None found"), "must not look safe")
        scanflow.remember(result)
        self.assertFalse(scanflow.accept_baseline("dev", "Quick"))
        self.assertEqual(len(monitor.open_incidents("dev")), 1, "Accept as normal closed a risk nobody could judge")

    def test_a_missing_table_closes_nothing_and_is_reported(self):
        self._broken(lambda: os.remove(self.builtin))

    def test_a_mistake_in_my_rules_closes_nothing_and_is_reported(self):
        def breakit():
            with open(rules.USER_FILE, "w", encoding="utf-8") as f:
                f.write("port,service\n23,Telnet\n")
        self._broken(breakit)


if __name__ == "__main__":
    unittest.main()
