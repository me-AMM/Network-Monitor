"""python -m pytest test_kinds.py  - the kind of a device, and changing one device at a time. No network and no nmap."""
import testenv                                                      # first: keeps the tests away from real data
import csv, os, unittest
from unittest import mock

import device_ids, explain, kinds, shared, store
import engine_api, test_split
from test_split import ask


def scan(device_type, os_guess=""):
    return {"device_type": device_type, "scan": {"os_guess": os_guess, "scanned_at": "2026-12-28 10:00:00", "status": "ok"}, "scan_type": "Quick",
            "findings": [], "risk": "None found"}


class Guess(unittest.TestCase):
    def test_the_scan_gives_the_kind(self):
        for text, kind in (("Likely IP camera", "camera"), ("Likely network storage (NAS)", "server"), ("Likely router or access point", "network"),
                           ("Likely Windows computer", "computer"), ("Likely media device", "phone"), ("Likely printer", "printer"),
                           ("Unknown device", "other"), ("", "other"), (None, "other")):
            self.assertEqual(kinds.of_type(text), kind, text)

    def test_every_type_in_the_table_was_thought_of(self):
        """A new line in device_types.csv must not land in "other" without anybody noticing."""
        with open(explain.TYPES_FILE, newline="", encoding="utf-8-sig") as f:
            types = {r["device_type"] for r in csv.DictReader(f)}
        self.assertEqual({t for t in types if kinds.of_type(t) == "other"}, {"Likely smart home (IoT) device"})

    def test_the_deep_scan_comes_first_and_an_unknown_one_is_skipped(self):
        camera, printer, unknown = scan("Likely IP camera"), scan("Likely printer"), scan("Unknown device")
        self.assertEqual(kinds.guess({"Quick": camera, "Deep": printer}), "printer")
        self.assertEqual(kinds.guess({"Quick": camera, "Deep": unknown}), "camera")
        self.assertEqual(kinds.guess({"Quick": scan("Likely Windows computer", "Microsoft Windows Server 2022"), "Deep": None}), "server")
        self.assertEqual((kinds.guess(None), kinds.guess({"Quick": None})), ("other", "other"))


class OneDevice(unittest.TestCase):
    """Through the engine's door, as the web page does it."""
    setUp = test_split.Rights.setUp

    def rows(self):
        return {r["name"]: r for r in ask("overview", token=self.admin)["ok"]["rows"]}

    def edit(self, **args):
        return ask("edit_device", token=self.admin, **dict({"name": "cam", "new_name": "cam", "address": "10.0.0.1", "kind": ""}, **args))

    def test_the_admins_choice_wins_and_can_be_taken_back(self):
        with shared.LOCK:
            shared.STATE["scans"] = {"cam": {"Quick": scan("Likely IP camera"), "Deep": None}}
        self.assertEqual((self.rows()["cam"]["kind"], self.rows()["cam"]["chosen"]), ("camera", ""))
        self.assertIn("ok", self.edit(kind="printer"))
        self.assertEqual((self.rows()["cam"]["kind"], self.rows()["cam"]["chosen"]), ("printer", "printer"))
        self.assertIn("ok", self.edit(kind=""))
        self.assertEqual(self.rows()["cam"]["kind"], "camera")
        self.assertIn("error", self.edit(kind="toaster"))

    def test_only_the_kind_changes_nothing_else(self):
        """No new device ID and no new check of the whole list just for a drawing."""
        before = device_ids.load()
        svc = engine_api.API.svc
        with mock.patch.object(svc, "save_devices") as saved:
            self.edit(kind="server")
        self.assertFalse(saved.called)
        self.assertEqual(device_ids.load(), before)

    def test_the_choice_stays_with_a_new_name_and_a_new_address(self):
        self.edit(kind="server")
        self.assertIn("ok", self.edit(new_name="big one", address="10.0.0.9", kind="server"))
        self.assertEqual({n: (r["ip"], r["kind"]) for n, r in self.rows().items()}, {"big one": ("10.0.0.9", "server")})
        self.assertEqual(kinds.chosen(), {"big one": "server"})

    def test_add_and_remove(self):
        self.assertIn("ok", self.edit(name="", new_name="tv", address="10.0.0.7", kind="phone"))
        self.assertEqual([*self.rows()], ["cam", "tv"])
        for wrong in ({"new_name": "TV"}, {"new_name": "x" * 21}, {"new_name": "new", "address": "10.0.0.999"}):
            self.assertIn("error", self.edit(name="", **wrong))
        self.assertIn("error", self.edit(name="not there"))
        self.assertIn("ok", ask("remove_device", token=self.admin, name="cam"))
        self.assertEqual([*self.rows()], ["tv"])
        self.assertIn("ok", ask("remove_device", token=self.admin, name="tv"))                  # also the last one
        self.assertEqual(self.rows(), {})
        self.assertIn("error", ask("remove_device", token=self.admin, name="tv"))

    def test_a_saved_list_brings_the_kinds_back(self):
        self.edit(kind="printer")
        saved = ask("empty_devices", token=self.admin)["ok"]["saved"]
        ask("restore_device_list", token=self.admin, name=saved)
        self.assertEqual(self.rows()["cam"]["kind"], "printer")

    def test_a_viewer_sees_no_kind(self):
        self.edit(kind="printer")
        self.assertEqual(set(ask("overview", token=self.viewer)["ok"]["rows"][0]), {"name", "status", "time"})

    def test_a_database_without_kinds_still_works(self):
        """An older version never wrote the document, and it does not mind it either: no table was changed."""
        self.assertEqual(kinds.chosen(), {})
        self.assertEqual(self.rows()["cam"]["kind"], "other")
        self.assertEqual([r[1] for r in store.db.read("PRAGMA table_info(devices)")], ["position", "name", "ip"])


if __name__ == "__main__":
    unittest.main()
